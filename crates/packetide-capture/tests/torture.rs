use packetide_capture::dumpcap::{DumpcapController, DumpcapSpawnConfig, SyncPipeMessage};
#[cfg(unix)]
use packetide_capture::dumpcap::{run_dumpcap_list_interfaces, run_dumpcap_version};
use packetide_core::pcapng::{
    AuxBlockKind, BLOCK_TYPE_DARWIN_PIB, BLOCK_TYPE_DSB, BLOCK_TYPE_EPB, BLOCK_TYPE_IDB,
    BLOCK_TYPE_NRB, BLOCK_TYPE_SHB, BLOCK_TYPE_SPB, CaptureFormat, CaptureTailer, Endianness,
    FrameBlockKind, LiveRingTailer, SHB_BYTE_ORDER_MAGIC, read_frame_entry_at, read_frames_idx,
    read_sections_idx,
};
use packetide_core::positional_io::{DEFAULT_MAX_CACHE_BYTES, SlabCacheReader};
use std::fs::{File, OpenOptions};
use std::io::{Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

fn temp_dir(name: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "packetide_torture_{name}_{}_{nanos}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

struct DirGuard(PathBuf);
impl Drop for DirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn push_u16(buf: &mut Vec<u8>, endian: Endianness, v: u16) {
    match endian {
        Endianness::Little => buf.extend_from_slice(&v.to_le_bytes()),
        Endianness::Big => buf.extend_from_slice(&v.to_be_bytes()),
    }
}

fn push_u32(buf: &mut Vec<u8>, endian: Endianness, v: u32) {
    match endian {
        Endianness::Little => buf.extend_from_slice(&v.to_le_bytes()),
        Endianness::Big => buf.extend_from_slice(&v.to_be_bytes()),
    }
}

fn push_i64(buf: &mut Vec<u8>, endian: Endianness, v: i64) {
    match endian {
        Endianness::Little => buf.extend_from_slice(&v.to_le_bytes()),
        Endianness::Big => buf.extend_from_slice(&v.to_be_bytes()),
    }
}

fn build_shb(endian: Endianness) -> Vec<u8> {
    let mut b = Vec::with_capacity(28);
    push_u32(&mut b, endian, BLOCK_TYPE_SHB);
    push_u32(&mut b, endian, 28);
    push_u32(&mut b, endian, SHB_BYTE_ORDER_MAGIC);
    push_u16(&mut b, endian, 1);
    push_u16(&mut b, endian, 0);
    push_i64(&mut b, endian, -1);
    push_u32(&mut b, endian, 28);
    b
}

fn build_idb(
    endian: Endianness,
    link_type: u16,
    snaplen: u32,
    ts_resol: Option<u8>,
    ts_offset: Option<i64>,
    name: Option<&str>,
) -> Vec<u8> {
    let mut opts = Vec::new();
    if let Some(n) = name {
        let nb = n.as_bytes();
        let pad = (nb.len() + 3) & !3;
        push_u16(&mut opts, endian, 2);
        push_u16(&mut opts, endian, nb.len() as u16);
        opts.extend_from_slice(nb);
        opts.resize(opts.len() + (pad - nb.len()), 0);
    }
    if let Some(r) = ts_resol {
        push_u16(&mut opts, endian, 9);
        push_u16(&mut opts, endian, 1);
        opts.push(r);
        opts.extend_from_slice(&[0u8; 3]);
    }
    if let Some(off) = ts_offset {
        push_u16(&mut opts, endian, 14);
        push_u16(&mut opts, endian, 8);
        push_i64(&mut opts, endian, off);
    }
    if !opts.is_empty() {
        push_u16(&mut opts, endian, 0);
        push_u16(&mut opts, endian, 0);
    }

    let total_len = (20 + opts.len()) as u32;
    let mut b = Vec::with_capacity(total_len as usize);
    push_u32(&mut b, endian, BLOCK_TYPE_IDB);
    push_u32(&mut b, endian, total_len);
    push_u16(&mut b, endian, link_type);
    push_u16(&mut b, endian, 0);
    push_u32(&mut b, endian, snaplen);
    b.extend_from_slice(&opts);
    push_u32(&mut b, endian, total_len);
    b
}

fn build_epb(
    endian: Endianness,
    local_iface: u32,
    raw_ts: u64,
    payload: &[u8],
    orig_len: u32,
) -> Vec<u8> {
    let cap_len = payload.len() as u32;
    let padded_cap = (payload.len() + 3) & !3;
    let total_len = (32 + padded_cap) as u32;

    let mut b = Vec::with_capacity(total_len as usize);
    push_u32(&mut b, endian, BLOCK_TYPE_EPB);
    push_u32(&mut b, endian, total_len);
    push_u32(&mut b, endian, local_iface);
    push_u32(&mut b, endian, (raw_ts >> 32) as u32);
    push_u32(&mut b, endian, raw_ts as u32);
    push_u32(&mut b, endian, cap_len);
    push_u32(&mut b, endian, orig_len);
    b.extend_from_slice(payload);
    b.resize(b.len() + (padded_cap - payload.len()), 0);
    push_u32(&mut b, endian, total_len);
    b
}

fn build_spb(endian: Endianness, payload: &[u8], orig_len: u32) -> Vec<u8> {
    let padded_cap = (payload.len() + 3) & !3;
    let total_len = (16 + padded_cap) as u32;

    let mut b = Vec::with_capacity(total_len as usize);
    push_u32(&mut b, endian, BLOCK_TYPE_SPB);
    push_u32(&mut b, endian, total_len);
    push_u32(&mut b, endian, orig_len);
    b.extend_from_slice(payload);
    b.resize(b.len() + (padded_cap - payload.len()), 0);
    push_u32(&mut b, endian, total_len);
    b
}

fn build_generic_block(endian: Endianness, block_type: u32, body: &[u8]) -> Vec<u8> {
    let padded = (body.len() + 3) & !3;
    let total_len = (12 + padded) as u32;
    let mut b = Vec::with_capacity(total_len as usize);
    push_u32(&mut b, endian, block_type);
    push_u32(&mut b, endian, total_len);
    b.extend_from_slice(body);
    b.resize(b.len() + (padded - body.len()), 0);
    push_u32(&mut b, endian, total_len);
    b
}

/// Gate 1: Zero-filled 64 KB preallocated tail (`0 == 0` trap):
/// Must NOT hang or index phantom frames, and must resume cleanly when real EPB overwrites zeros.
#[test]
fn gate1_zero_filled_64kb_preallocated_tail_and_resume() {
    let dir = temp_dir("gate1_zero_tail");
    let _guard = DirGuard(dir.clone());
    let cap_path = dir.join("prealloc.pcapng");
    let sec_path = dir.join("sections.idx");
    let frm_path = dir.join("frames.idx");

    let shb = build_shb(Endianness::Little);
    let idb = build_idb(Endianness::Little, 1, 65535, Some(6), None, Some("eth0"));
    let p0 = b"frame_zero_before_prealloc_tail_0001".to_vec();
    let p1 = b"frame_one_before_prealloc_tail_00002".to_vec();
    let epb0 = build_epb(Endianness::Little, 0, 1_000_000, &p0, p0.len() as u32);
    let epb1 = build_epb(Endianness::Little, 0, 2_000_000, &p1, p1.len() as u32);

    let tail_offset = (shb.len() + idb.len() + epb0.len() + epb1.len()) as u64;

    {
        let mut f = File::create(&cap_path).unwrap();
        f.write_all(&shb).unwrap();
        f.write_all(&idb).unwrap();
        f.write_all(&epb0).unwrap();
        f.write_all(&epb1).unwrap();
        // 64 KB zero-filled preallocated tail
        let zeros = vec![0u8; 64 * 1024];
        f.write_all(&zeros).unwrap();
        f.sync_all().unwrap();
    }

    let mut tailer = CaptureTailer::open(&cap_path, &sec_path, &frm_path).unwrap();

    // Poll multiple times on the 64 KB zero tail: must not hang, must stay at tail_offset with 2 frames.
    for _ in 0..5 {
        let st = tailer.poll().unwrap();
        assert!(st.need_more_data);
        assert_eq!(tailer.committed_count(), 2);
        assert_eq!(tailer.cursor(), tail_offset);
    }

    // Now overwrite the zeros at `tail_offset` partially: header + payload only (footer_len still 0!).
    let p2 = b"overwritten_over_zeroed_tail_frame_2_abc".to_vec();
    let epb2 = build_epb(Endianness::Little, 0, 3_000_000, &p2, p2.len() as u32);

    {
        let mut f = OpenOptions::new().write(true).open(&cap_path).unwrap();
        f.seek(SeekFrom::Start(tail_offset)).unwrap();
        // Write everything except the last 4-byte footer_len
        f.write_all(&epb2[..epb2.len() - 4]).unwrap();
        f.flush().unwrap();
    }

    // Partial overwrite over preallocated zeros: hdr_len != footer_len (footer is still 0) -> must rewind & wait!
    let st_partial = tailer.poll().unwrap();
    assert!(st_partial.need_more_data);
    assert_eq!(tailer.committed_count(), 2);
    assert_eq!(tailer.cursor(), tail_offset);

    // Finish writing the 4-byte footer_len for epb2, then write epb3 after it.
    let p3 = b"second_overwritten_epb_in_zero_tail".to_vec();
    let epb3 = build_epb(Endianness::Little, 0, 4_000_000, &p3, p3.len() as u32);
    {
        let mut f = OpenOptions::new().write(true).open(&cap_path).unwrap();
        f.seek(SeekFrom::Start(tail_offset + (epb2.len() - 4) as u64))
            .unwrap();
        f.write_all(&epb2[epb2.len() - 4..]).unwrap();
        f.write_all(&epb3).unwrap();
        f.sync_all().unwrap();
    }

    let st_resumed = tailer.poll().unwrap();
    assert_eq!(st_resumed.frames_added, 2);
    assert_eq!(tailer.committed_count(), 4);
    assert_eq!(
        tailer.cursor(),
        tail_offset + epb2.len() as u64 + epb3.len() as u64
    );

    // Verify readback via frames.idx + SlabCacheReader
    let frames = read_frames_idx(&frm_path).unwrap();
    assert_eq!(frames.len(), 4);
    for (idx, expected) in [&p0, &p1, &p2, &p3].iter().enumerate() {
        let mut got = vec![0u8; frames[idx].cap_len as usize];
        tailer
            .slab_reader()
            .read_exact_at(frames[idx].packet_offset(), &mut got)
            .unwrap();
        assert_eq!(&got, *expected);
    }
    // Clean preallocated zero tail passes poll_final()
    tailer.poll_final().unwrap();
}

/// Gate 2: Concurrent multi-`write` partial-chunk writer streaming 250,000 EPBs
/// in fragmented unaligned chunks while tailer reads live -> 0 drops, 0 corruption,
/// exact byte-for-byte payload readback via SlabCacheReader.
#[test]
fn gate2_concurrent_250k_epbs_fragmented_live_tail() {
    const TOTAL_FRAMES: usize = 250_000;

    let dir = temp_dir("gate2_250k");
    let _guard = DirGuard(dir.clone());
    let cap_path = dir.join("stream_250k.pcapng");
    let sec_path = dir.join("sections.idx");
    let frm_path = dir.join("frames.idx");

    // Pre-create empty file so tailer can open it immediately.
    File::create(&cap_path).unwrap();

    let mut tailer = CaptureTailer::open(&cap_path, &sec_path, &frm_path).unwrap();
    let committed = tailer.committed_frames();
    let writer_done = Arc::new(AtomicBool::new(false));
    let writer_done_c = Arc::clone(&writer_done);
    let cap_path_w = cap_path.clone();

    let writer_handle = std::thread::spawn(move || {
        let mut f = OpenOptions::new().write(true).open(&cap_path_w).unwrap();
        let shb = build_shb(Endianness::Little);
        let idb = build_idb(Endianness::Little, 1, 65535, Some(6), None, Some("eth0"));
        // Fragment even the SHB + IDB across unaligned writes.
        f.write_all(&shb[..11]).unwrap();
        f.flush().unwrap();
        f.write_all(&shb[11..]).unwrap();
        f.write_all(&idb[..7]).unwrap();
        f.flush().unwrap();
        f.write_all(&idb[7..]).unwrap();
        f.flush().unwrap();

        let mut payload = [0u8; 96];
        for seq in 0..TOTAL_FRAMES {
            // Unaligned payload length 53..=81 exercises 0..3 byte alignment padding.
            let plen = 53 + (seq % 29);
            let p = &mut payload[..plen];
            p[0..4].copy_from_slice(&(seq as u32).to_le_bytes());
            for (j, b) in p[4..].iter_mut().enumerate() {
                *b = ((seq.wrapping_mul(31) + j * 13 + 5) & 0xFF) as u8;
            }
            let epb = build_epb(
                Endianness::Little,
                0,
                1_700_000_000_000_000 + (seq as u64) * 10,
                p,
                plen as u32,
            );

            // Split every EPB across multiple unaligned write() calls.
            // Every 500 packets, flush mid-EPB to force live tailer partial-block rewinds!
            let cut1 = 13;
            let cut2 = 28 + plen / 2;
            let cut3 = epb.len() - 2;

            f.write_all(&epb[..cut1]).unwrap();
            if seq % 500 == 0 {
                f.flush().unwrap();
            }
            f.write_all(&epb[cut1..cut2]).unwrap();
            if seq % 500 == 17 {
                f.flush().unwrap();
            }
            f.write_all(&epb[cut2..cut3]).unwrap();
            if seq % 500 == 33 {
                f.flush().unwrap();
            }
            f.write_all(&epb[cut3..]).unwrap();
            if seq % 256 == 255 {
                f.flush().unwrap();
            }
        }
        f.flush().unwrap();
        f.sync_all().unwrap();
        writer_done_c.store(true, Ordering::Release);
    });

    // Concurrent consumer thread checking committed_frames watermark invariant in real time.
    let frm_path_c = frm_path.clone();
    let committed_c = Arc::clone(&committed);
    let tailer_done = Arc::new(AtomicBool::new(false));
    let tailer_done_c = Arc::clone(&tailer_done);
    let verifier_handle = std::thread::spawn(move || {
        let mut last_seen = 0u64;
        while !tailer_done_c.load(Ordering::Acquire) {
            let n = committed_c.load(Ordering::Acquire);
            if n > last_seen {
                // Every frame below Acquire watermark MUST already be flushed in frames.idx!
                let idx_len = std::fs::metadata(&frm_path_c).unwrap().len();
                assert!(
                    idx_len >= n * 32,
                    "frames.idx len {idx_len} < committed {n} * 32"
                );
                assert_eq!(idx_len % 32, 0);
                // Spot-check newly committed boundary entry.
                let entry = read_frame_entry_at(&frm_path_c, n - 1).unwrap();
                assert!(entry.has_ts());
                assert!(entry.cap_len >= 53 && entry.cap_len <= 81);
                last_seen = n;
            } else {
                std::thread::yield_now();
            }
        }
    });

    let start = Instant::now();
    loop {
        tailer.poll().unwrap();
        let count = tailer.committed_count();
        if count == TOTAL_FRAMES as u64 {
            break;
        }
        if writer_done.load(Ordering::Acquire) {
            // One final poll after writer_done must reach TOTAL_FRAMES.
            tailer.poll().unwrap();
            assert_eq!(tailer.committed_count(), TOTAL_FRAMES as u64);
            break;
        }
        if start.elapsed() > Duration::from_secs(60) {
            panic!(
                "timed out tailing 250k EPBs; committed={}",
                tailer.committed_count()
            );
        }
        std::thread::sleep(Duration::from_micros(50));
    }

    tailer_done.store(true, Ordering::Release);
    writer_handle.join().unwrap();
    verifier_handle.join().unwrap();

    // Verify exact 32-byte alignment and all 250,000 payloads byte-for-byte via SlabCacheReader!
    let frames = read_frames_idx(&frm_path).unwrap();
    assert_eq!(frames.len(), TOTAL_FRAMES);
    assert_eq!(
        std::fs::metadata(&frm_path).unwrap().len(),
        (TOTAL_FRAMES * 32) as u64
    );

    let slab_reader = SlabCacheReader::open(&cap_path).unwrap();
    let mut read_buf = [0u8; 96];
    for (seq, entry) in frames.iter().enumerate() {
        let expected_len = 53 + (seq % 29);
        assert_eq!(entry.cap_len as usize, expected_len);
        assert_eq!(entry.orig_len as usize, expected_len);
        slab_reader
            .read_exact_at(entry.packet_offset(), &mut read_buf[..expected_len])
            .unwrap();
        assert_eq!(
            u32::from_le_bytes(read_buf[0..4].try_into().unwrap()),
            seq as u32
        );
        for (j, &b) in read_buf[4..expected_len].iter().enumerate() {
            let exp = ((seq.wrapping_mul(31) + j * 13 + 5) & 0xFF) as u8;
            assert_eq!(b, exp, "payload mismatch at frame {seq} byte {}", j + 4);
        }
    }

    let stats = slab_reader.stats();
    assert!(
        stats.cached_bytes <= DEFAULT_MAX_CACHE_BYTES,
        "LRU cache exceeded 64 MB bound: {}",
        stats.cached_bytes
    );
}

/// Gate 3: Multi-section mixed-endian `.pcapng` (LE section + BE section) with
/// `SPB` (`snaplen=0`), decimal (`10^-6`, `10^-9`) and binary (`2^-30`) `if_tsresol`,
/// non-zero `if_tsoffset`, and EOF `DSB` + `NRB` + Darwin PIB, plus classic `.pcap` (LE us & BE ns).
#[test]
fn gate3_mixed_endian_pcapng_and_classic_pcap() {
    let dir = temp_dir("gate3_mixed");
    let _guard = DirGuard(dir.clone());

    // --- Part A: Mixed-endian multi-section .pcapng ---
    let ng_path = dir.join("mixed.pcapng");
    let sec_path = dir.join("sections.idx");
    let frm_path = dir.join("frames.idx");

    let mut ng_bytes = Vec::new();

    // Section 0: Little Endian
    let shb0_off = 0u64;
    ng_bytes.extend_from_slice(&build_shb(Endianness::Little));
    // IDB 0: snaplen=0 (-> u32::MAX), 10^-6, offset +1000
    ng_bytes.extend_from_slice(&build_idb(
        Endianness::Little,
        1,
        0,
        Some(6),
        Some(1000),
        Some("le_eth0"),
    ));
    // IDB 1: snaplen=1500, 10^-9, offset -500
    ng_bytes.extend_from_slice(&build_idb(
        Endianness::Little,
        1,
        1500,
        Some(9),
        Some(-500),
        Some("le_eth1"),
    ));

    // SPB on Section 0 local iface 0 (snaplen=0 -> u32::MAX -> full 70B payload, !has_ts)
    let p_spb0: Vec<u8> = (0..70u8).map(|i| i ^ 0xA5).collect();
    ng_bytes.extend_from_slice(&build_spb(Endianness::Little, &p_spb0, 70));

    // EPB on Section 0 local iface 1 (10^-9, offset -500)
    let p_epb0: Vec<u8> = (0..45u8).map(|i| i.wrapping_add(11)).collect();
    ng_bytes.extend_from_slice(&build_epb(
        Endianness::Little,
        1,
        2_000_000_789,
        &p_epb0,
        45,
    ));

    // Section 1: Big Endian (mid-file endianness switch!)
    let shb1_off = ng_bytes.len() as u64;
    ng_bytes.extend_from_slice(&build_shb(Endianness::Big));
    // IDB 0 in Section 1 -> global_iface_id 2: snaplen=64, binary 2^-30, offset +42
    ng_bytes.extend_from_slice(&build_idb(
        Endianness::Big,
        1,
        64,
        Some(0x80 | 30),
        Some(42),
        Some("be_eth0"),
    ));

    // SPB in Section 1: orig_len = 100, effective snaplen = 64 -> cap_len = 64, !has_ts
    let p_spb1: Vec<u8> = (0..64u8).map(|i| i.wrapping_mul(3)).collect();
    ng_bytes.extend_from_slice(&build_spb(Endianness::Big, &p_spb1, 100));

    // EPB in Section 1: binary 2^-30, raw_ts = 5.5s -> (5 << 30) + (1 << 29), offset +42 -> 47s + 500_000_000ns
    let p_epb1: Vec<u8> = (0..50u8).map(|i| 0xFF - i).collect();
    let raw_bin_ts = (5u64 << 30) + (1u64 << 29);
    ng_bytes.extend_from_slice(&build_epb(Endianness::Big, 0, raw_bin_ts, &p_epb1, 50));

    // EOF DSB, NRB, and Darwin PIB blocks in Section 1
    let dsb_off = ng_bytes.len() as u64;
    let dsb_block = build_generic_block(
        Endianness::Big,
        BLOCK_TYPE_DSB,
        &[0x54, 0x4C, 0x53, 0x4B, 1, 2, 3, 4],
    );
    let dsb_len = dsb_block.len() as u32;
    ng_bytes.extend_from_slice(&dsb_block);

    let nrb_off = ng_bytes.len() as u64;
    let nrb_block = build_generic_block(Endianness::Big, BLOCK_TYPE_NRB, &[0, 0, 0, 0]);
    let nrb_len = nrb_block.len() as u32;
    ng_bytes.extend_from_slice(&nrb_block);

    let pib_off = ng_bytes.len() as u64;
    let pib_block = build_generic_block(
        Endianness::Big,
        BLOCK_TYPE_DARWIN_PIB,
        &[1, 0, 0, 0, b'p', b'k', b't', 0],
    );
    let pib_len = pib_block.len() as u32;
    ng_bytes.extend_from_slice(&pib_block);

    std::fs::write(&ng_path, &ng_bytes).unwrap();

    let mut tailer = CaptureTailer::open(&ng_path, &sec_path, &frm_path).unwrap();
    let st = tailer.poll().unwrap();
    assert_eq!(st.frames_added, 4);
    assert_eq!(tailer.committed_count(), 4);

    let sec_idx = read_sections_idx(&sec_path).unwrap();
    assert_eq!(sec_idx.sections.len(), 2);
    assert_eq!(sec_idx.sections[0].section_id, 0);
    assert_eq!(sec_idx.sections[0].endianness, Endianness::Little);
    assert_eq!(sec_idx.sections[0].file_offset, shb0_off);
    assert_eq!(sec_idx.sections[1].section_id, 1);
    assert_eq!(sec_idx.sections[1].endianness, Endianness::Big);
    assert_eq!(sec_idx.sections[1].file_offset, shb1_off);

    assert_eq!(sec_idx.interfaces.len(), 3);
    assert_eq!(sec_idx.interfaces[0].global_iface_id, 0);
    assert_eq!(sec_idx.interfaces[0].snaplen, u32::MAX);
    assert_eq!(sec_idx.interfaces[0].name.as_deref(), Some("le_eth0"));
    assert_eq!(sec_idx.interfaces[1].global_iface_id, 1);
    assert_eq!(sec_idx.interfaces[1].ts_offset, -500);
    assert_eq!(sec_idx.interfaces[2].global_iface_id, 2);
    assert_eq!(sec_idx.interfaces[2].section_id, 1);
    assert_eq!(sec_idx.interfaces[2].local_iface_id, 0);
    assert_eq!(sec_idx.interfaces[2].ts_resol_raw, 0x80 | 30);

    assert_eq!(sec_idx.aux_blocks.len(), 3);
    assert_eq!(sec_idx.aux_blocks[0].kind, AuxBlockKind::Dsb);
    assert_eq!(sec_idx.aux_blocks[0].file_offset, dsb_off);
    assert_eq!(sec_idx.aux_blocks[0].block_len, dsb_len);
    assert_eq!(sec_idx.aux_blocks[1].kind, AuxBlockKind::Nrb);
    assert_eq!(sec_idx.aux_blocks[1].file_offset, nrb_off);
    assert_eq!(sec_idx.aux_blocks[1].block_len, nrb_len);
    assert_eq!(sec_idx.aux_blocks[2].kind, AuxBlockKind::CustomOrPib);
    assert_eq!(sec_idx.aux_blocks[2].block_type, BLOCK_TYPE_DARWIN_PIB);
    assert_eq!(sec_idx.aux_blocks[2].file_offset, pib_off);
    assert_eq!(sec_idx.aux_blocks[2].block_len, pib_len);

    let frames = read_frames_idx(&frm_path).unwrap();
    assert_eq!(frames.len(), 4);

    // Frame 0: SPB in section 0 (snaplen=0 -> u32::MAX, !has_ts)
    assert!(!frames[0].has_ts());
    assert_eq!(frames[0].block_kind(), FrameBlockKind::Spb);
    assert_eq!(frames[0].cap_len, 70);
    assert_eq!(frames[0].orig_len, 70);
    assert_eq!(frames[0].global_iface_id(), 0);
    assert_eq!(frames[0].section_id(), 0);

    // Frame 1: EPB in section 0 (10^-9, offset -500 -> 2 - 500 = -498s, 789ns)
    assert!(frames[1].has_ts());
    assert_eq!(frames[1].block_kind(), FrameBlockKind::Epb);
    assert_eq!(frames[1].ts_secs, -498);
    assert_eq!(frames[1].nsecs(), 789);
    assert_eq!(frames[1].global_iface_id(), 1);

    // Frame 2: SPB in section 1 (BE, snaplen=64, orig_len=100 -> cap_len=64, !has_ts)
    assert!(!frames[2].has_ts());
    assert_eq!(frames[2].cap_len, 64);
    assert_eq!(frames[2].orig_len, 100);
    assert_eq!(frames[2].global_iface_id(), 2);
    assert_eq!(frames[2].section_id(), 1);

    // Frame 3: EPB in section 1 (BE, 2^-30, offset +42 -> 47s, 500_000_000ns)
    assert!(frames[3].has_ts());
    assert_eq!(frames[3].ts_secs, 47);
    assert_eq!(frames[3].nsecs(), 500_000_000);
    assert_eq!(frames[3].global_iface_id(), 2);

    // Exact payload readback for all 4 frames
    for (idx, expected) in [&p_spb0, &p_epb0, &p_spb1, &p_epb1].iter().enumerate() {
        let mut got = vec![0u8; frames[idx].cap_len as usize];
        tailer
            .slab_reader()
            .read_exact_at(frames[idx].packet_offset(), &mut got)
            .unwrap();
        assert_eq!(&got, *expected);
    }

    // --- Part B: Classic .pcap (LE microseconds & BE nanoseconds) ---
    for (is_be, is_ns) in [(false, false), (true, true)] {
        let tag = format!(
            "classic_{}_{}",
            if is_be { "be" } else { "le" },
            if is_ns { "ns" } else { "us" }
        );
        let pcap_path = dir.join(format!("{tag}.pcap"));
        let p_sec = dir.join(format!("{tag}_sec.idx"));
        let p_frm = dir.join(format!("{tag}_frm.idx"));
        let endian = if is_be {
            Endianness::Big
        } else {
            Endianness::Little
        };

        let mut pcap = Vec::new();
        let magic: [u8; 4] = match (is_be, is_ns) {
            (false, false) => [0xD4, 0xC3, 0xB2, 0xA1],
            (true, false) => [0xA1, 0xB2, 0xC3, 0xD4],
            (false, true) => [0x4D, 0x3C, 0xB2, 0xA1],
            (true, true) => [0xA1, 0xB2, 0x3C, 0x4D],
        };
        pcap.extend_from_slice(&magic);
        push_u16(&mut pcap, endian, 2);
        push_u16(&mut pcap, endian, 4);
        push_u32(&mut pcap, endian, 0);
        push_u32(&mut pcap, endian, 0);
        push_u32(&mut pcap, endian, 65535);
        push_u32(&mut pcap, endian, 1);

        let pkt0 = b"classic_pcap_packet_zero".to_vec();
        let pkt1 = b"classic_pcap_packet_one_longer".to_vec();

        // Packet 0
        push_u32(&mut pcap, endian, 1700000000);
        push_u32(&mut pcap, endian, if is_ns { 123_456_789 } else { 250_000 });
        push_u32(&mut pcap, endian, pkt0.len() as u32);
        push_u32(&mut pcap, endian, pkt0.len() as u32);
        pcap.extend_from_slice(&pkt0);

        // Write partial file first (cutting mid-pkt1)
        let pkt1_hdr_start = pcap.len();
        push_u32(&mut pcap, endian, 1700000001);
        push_u32(&mut pcap, endian, if is_ns { 987_654_321 } else { 750_000 });
        push_u32(&mut pcap, endian, pkt1.len() as u32);
        push_u32(&mut pcap, endian, pkt1.len() as u32);
        pcap.extend_from_slice(&pkt1);

        let split = pkt1_hdr_start + 18; // header + 2 bytes of pkt1
        std::fs::write(&pcap_path, &pcap[..split]).unwrap();

        let mut p_tailer = CaptureTailer::open(&pcap_path, &p_sec, &p_frm).unwrap();
        let st1 = p_tailer.poll().unwrap();
        assert_eq!(st1.frames_added, 1);
        assert!(st1.need_more_data);
        assert_eq!(
            p_tailer.format(),
            CaptureFormat::ClassicPcap { is_ns, endian }
        );

        // Append remainder of pkt1
        {
            let mut f = OpenOptions::new().append(true).open(&pcap_path).unwrap();
            f.write_all(&pcap[split..]).unwrap();
            f.sync_all().unwrap();
        }
        let st2 = p_tailer.poll().unwrap();
        assert_eq!(st2.frames_added, 1);
        assert_eq!(p_tailer.committed_count(), 2);

        let p_frames = read_frames_idx(&p_frm).unwrap();
        assert_eq!(p_frames.len(), 2);
        assert_eq!(p_frames[0].ts_secs, 1700000000);
        assert_eq!(
            p_frames[0].nsecs(),
            if is_ns { 123_456_789 } else { 250_000_000 }
        );
        assert_eq!(p_frames[1].ts_secs, 1700000001);
        assert_eq!(
            p_frames[1].nsecs(),
            if is_ns { 987_654_321 } else { 750_000_000 }
        );

        for (i, exp) in [&pkt0, &pkt1].iter().enumerate() {
            let mut got = vec![0u8; p_frames[i].cap_len as usize];
            p_tailer
                .slab_reader()
                .read_exact_at(p_frames[i].packet_offset(), &mut got)
                .unwrap();
            assert_eq!(&got, *exp);
        }
    }
}

/// Gate 4: Simulated `-b` 3-file ring rotation via `mock_dumpcap` emitting
/// `SP_FILE` / `SP_PACKET_COUNT` / `SP_DROPS` while `LiveRingTailer` tails
/// concurrently across multiple `-b` files, followed by clean `SP_QUIT`/`SIGINT`
/// shutdown writing trailing `ISB` with 0 orphaned processes.
#[test]
fn gate4_mock_dumpcap_ring_rotation_and_clean_isb_shutdown() {
    let mock_bin = Path::new(env!("CARGO_BIN_EXE_mock_dumpcap"));
    let dir = temp_dir("gate4_ring");
    let _guard = DirGuard(dir.clone());
    let base_cap = dir.join("capture.pcapng");
    let ring_idx_dir = dir.join("ring_idx");
    let mut ring_tailer = LiveRingTailer::new(&ring_idx_dir).unwrap();

    let mut ctrl = DumpcapController::spawn(DumpcapSpawnConfig {
        executable: mock_bin.to_path_buf(),
        args: vec![
            "-i".to_string(),
            "mock0".to_string(),
            "-w".to_string(),
            base_cap.to_string_lossy().into_owned(),
            "-b".to_string(),
            "filesize:8".to_string(),
            "-b".to_string(),
            "files:3".to_string(),
            "--payload-size".to_string(),
            "128".to_string(),
            "--batch-notify".to_string(),
            "5".to_string(),
            "--drops".to_string(),
            "2".to_string(),
            "--interval-us".to_string(),
            "250".to_string(),
        ],
        working_dir: dir.clone(),
    })
    .unwrap();

    let child_pid = ctrl.pid().expect("child pid should exist");
    let mut ring_files: Vec<PathBuf> = Vec::new();
    let mut total_pkt_notices = 0u64;

    let wait_start = Instant::now();
    while ring_files.len() < 4 || total_pkt_notices < 120 {
        if wait_start.elapsed() > Duration::from_secs(15) {
            panic!(
                "timed out waiting for ring rotations: files={:?}, pkts={total_pkt_notices}",
                ring_files
            );
        }
        match ctrl.receiver().recv_timeout(Duration::from_millis(20)) {
            Ok(Ok(msg)) => {
                match &msg {
                    SyncPipeMessage::File(path) => ring_files.push(PathBuf::from(path)),
                    SyncPipeMessage::PacketCount(n) => total_pkt_notices += *n,
                    _ => {}
                }
                ring_tailer.on_sync_message(&msg).unwrap();
                while let Ok(res) = ctrl.receiver().try_recv() {
                    let msg = res.unwrap();
                    match &msg {
                        SyncPipeMessage::File(path) => ring_files.push(PathBuf::from(path)),
                        SyncPipeMessage::PacketCount(n) => total_pkt_notices += *n,
                        _ => {}
                    }
                    ring_tailer.on_sync_message(&msg).unwrap();
                }
            }
            Ok(Err(e)) => panic!("sync_pipe read error: {e}"),
            Err(_) => {
                let _ = ring_tailer.poll().unwrap();
            }
        }
    }

    // Stop gracefully and ensure fast stop (SIGINT + SP_QUIT) without 2s timeout stall.
    let stop_start = Instant::now();
    let exit_status = ctrl.stop().unwrap().expect("child exit status");
    let stop_elapsed = stop_start.elapsed();
    assert!(
        stop_elapsed < Duration::from_secs(1),
        "graceful stop took too long: {stop_elapsed:?}"
    );
    #[cfg(unix)]
    assert!(
        exit_status.success(),
        "mock_dumpcap exited non-zero: {exit_status:?}"
    );
    #[cfg(windows)]
    assert_eq!(exit_status, 0);

    // Drain remaining sync_pipe messages after stop into LiveRingTailer.
    let mut saw_drops = false;
    let mut saw_quit = false;
    while let Ok(msg_res) = ctrl.receiver().try_recv() {
        let msg = msg_res.unwrap();
        match &msg {
            SyncPipeMessage::File(p) => ring_files.push(PathBuf::from(p)),
            SyncPipeMessage::PacketCount(n) => total_pkt_notices += *n,
            SyncPipeMessage::Drops { count, interface } => {
                assert_eq!(*count, 2);
                assert_eq!(interface.as_deref(), Some("mock0"));
                saw_drops = true;
            }
            SyncPipeMessage::Quit => saw_quit = true,
            _ => {}
        }
        ring_tailer.on_sync_message(&msg).unwrap();
    }
    ring_tailer.finish().unwrap();

    assert!(saw_drops, "expected SP_DROPS on clean shutdown");
    assert!(
        !saw_quit,
        "upstream dumpcap.c never sends SP_QUIT parent-ward"
    );
    assert!(total_pkt_notices > 0);
    assert_eq!(ring_tailer.reported_packets(), total_pkt_notices);
    assert_eq!(
        ring_tailer.total_frames_indexed(),
        total_pkt_notices,
        "LiveRingTailer must recover 100% of emitted packets across all rotated files"
    );
    assert_eq!(ring_tailer.completed_files().len(), ring_files.len());

    // Verify EVERY rotated ring file was drained cleanly with a trailing ISB and contiguous frames!
    let mut total_verified_frames = 0u64;
    for comp in ring_tailer.completed_files() {
        assert!(
            comp.sections_snapshot
                .aux_blocks
                .iter()
                .any(|b| b.kind == AuxBlockKind::Isb),
            "expected trailing ISB in rotated ring file {:?}; aux={:?}",
            comp.capture_path,
            comp.sections_snapshot.aux_blocks
        );
        let frames = read_frames_idx(&comp.frames_idx_path).unwrap();
        assert_eq!(frames.len() as u64, comp.frames_count);
        if comp.capture_path.exists() {
            let slab = SlabCacheReader::open(&comp.capture_path).unwrap();
            let mut payload = [0u8; 128];
            for (local_i, entry) in frames.iter().enumerate() {
                assert_eq!(entry.cap_len, 128);
                slab.read_exact_at(entry.packet_offset(), &mut payload)
                    .unwrap();
                let seq = u32::from_le_bytes(payload[0..4].try_into().unwrap());
                assert_eq!(seq as u64, total_verified_frames + local_i as u64);
            }
        }
        total_verified_frames += comp.frames_count;
    }
    assert_eq!(total_verified_frames, total_pkt_notices);

    // Verify ring buffer kept at most 3 files on disk.
    let remaining_pcapngs: Vec<PathBuf> = std::fs::read_dir(&dir)
        .unwrap()
        .filter_map(|e| e.ok().map(|de| de.path()))
        .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("pcapng"))
        .collect();
    assert!(
        !remaining_pcapngs.is_empty() && remaining_pcapngs.len() <= 3,
        "expected 1..=3 ring files on disk, got {:?}",
        remaining_pcapngs
    );

    // Verify 0 orphaned processes.
    #[cfg(unix)]
    {
        let rc = unsafe { libc::kill(child_pid as libc::pid_t, 0) };
        if rc == 0 {
            panic!("orphaned mock_dumpcap process {child_pid} still alive!");
        }
        let err = std::io::Error::last_os_error();
        assert_eq!(err.raw_os_error(), Some(libc::ESRCH));
    }
    #[cfg(not(unix))]
    let _ = child_pid;

    // Also verify SP_BAD_FILTER and nested Npcap Admin-only SP_ERROR_MSG handling via controller.
    let mut bad_ctrl = DumpcapController::spawn(DumpcapSpawnConfig {
        executable: mock_bin.to_path_buf(),
        args: vec!["--bad-filter".to_string(), "invalid bpf".to_string()],
        working_dir: dir.clone(),
    })
    .unwrap();
    let mut saw_bad_filter = false;
    while let Ok(res) = bad_ctrl.receiver().recv_timeout(Duration::from_secs(2)) {
        if let Ok(SyncPipeMessage::BadFilter {
            interface_index,
            message,
        }) = res
        {
            assert_eq!(interface_index, Some(0));
            assert_eq!(message, "invalid bpf");
            saw_bad_filter = true;
            break;
        }
    }
    assert!(saw_bad_filter);
    let _ = bad_ctrl.stop();

    let mut acl_ctrl = DumpcapController::spawn(DumpcapSpawnConfig {
        executable: mock_bin.to_path_buf(),
        args: vec!["--npcap-error".to_string()],
        working_dir: dir.clone(),
    })
    .unwrap();
    let mut saw_npcap_acl = false;
    while let Ok(res) = acl_ctrl.receiver().recv_timeout(Duration::from_secs(2)) {
        if let Ok(SyncPipeMessage::ErrorMsg {
            is_npcap_admin_only,
            ..
        }) = res
        {
            assert!(is_npcap_admin_only);
            saw_npcap_acl = is_npcap_admin_only;
            break;
        }
    }
    assert!(saw_npcap_acl);
    let _ = acl_ctrl.stop();
}

/// Leaves a test out where dumpcap can't be used; CI sets PACKETIDE_REQUIRE_DUMPCAP so that
/// none is left out there unseen.
#[cfg(unix)]
fn skip(why: &str) {
    assert!(
        std::env::var_os("PACKETIDE_REQUIRE_DUMPCAP").is_none(),
        "{why}"
    );
    eprintln!("skipped: {why}");
}

/// Gate 5: Real `/usr/bin/dumpcap -v` and `/usr/bin/dumpcap -D -M` invocation test.
#[cfg(unix)]
#[test]
fn gate5_real_dumpcap_version_and_interfaces() {
    let dumpcap = Path::new("/usr/bin/dumpcap");
    if !dumpcap.exists() {
        skip("no dumpcap");
        return;
    }

    let version_out = run_dumpcap_version(dumpcap).unwrap();
    assert!(
        version_out.contains("Dumpcap"),
        "unexpected dumpcap -v output: {version_out}"
    );

    let ifaces = run_dumpcap_list_interfaces(dumpcap).unwrap();
    assert!(
        !ifaces.is_empty(),
        "expected non-empty interface list from dumpcap -D -M"
    );
    assert!(
        ifaces.iter().any(|i| i.name == "lo"),
        "expected loopback 'lo' in interfaces: {ifaces:?}"
    );
}

/// Regression test: spawning DumpcapController from a short-lived thread that exits immediately
/// must NOT trigger PR_SET_PDEATHSIG(SIGKILL) on Linux; the child must remain alive until stop().
#[test]
fn gate6_short_lived_spawner_thread_keeps_dumpcap_alive() {
    let mock_bin = Path::new(env!("CARGO_BIN_EXE_mock_dumpcap"));
    let dir = temp_dir("gate6_pdeathsig");
    let _guard = DirGuard(dir.clone());
    let cap_path = dir.join("pdeathsig.pcapng");

    let cfg = DumpcapSpawnConfig {
        executable: mock_bin.to_path_buf(),
        args: vec![
            "-i".to_string(),
            "mock0".to_string(),
            "-w".to_string(),
            cap_path.to_string_lossy().into_owned(),
            "--packets".to_string(),
            "10".to_string(),
            "--wait-stop".to_string(),
            "--batch-notify".to_string(),
            "1".to_string(),
        ],
        working_dir: dir.clone(),
    };

    // Spawn inside a short-lived thread and join it so the spawning thread exits immediately!
    let mut ctrl = std::thread::spawn(move || DumpcapController::spawn(cfg).unwrap())
        .join()
        .unwrap();

    let child_pid = ctrl.pid().expect("child pid should exist");

    // Wait briefly so any premature PR_SET_PDEATHSIG would have killed the child.
    std::thread::sleep(Duration::from_millis(150));

    #[cfg(unix)]
    {
        let rc = unsafe { libc::kill(child_pid as libc::pid_t, 0) };
        assert_eq!(
            rc,
            0,
            "child {child_pid} died prematurely after spawner thread exited: {:?}",
            std::io::Error::last_os_error()
        );
    }
    #[cfg(not(unix))]
    let _ = child_pid;

    // Verify we receive SP_FILE and SP_PACKET_COUNT messages while child is alive.
    let mut saw_file = false;
    let mut total_pkts = 0u64;
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline && (!saw_file || total_pkts < 10) {
        if let Ok(Ok(msg)) = ctrl.receiver().recv_timeout(Duration::from_millis(50)) {
            match msg {
                SyncPipeMessage::File(_) => saw_file = true,
                SyncPipeMessage::PacketCount(n) => total_pkts += n,
                _ => {}
            }
        }
    }
    assert!(saw_file, "expected SP_FILE from live child");
    assert_eq!(total_pkts, 10, "expected all 10 packets from live child");

    let status = ctrl.stop().unwrap().expect("exit status");
    #[cfg(unix)]
    assert!(status.success(), "expected clean exit, got {status:?}");
    #[cfg(windows)]
    assert_eq!(status, 0);
}
