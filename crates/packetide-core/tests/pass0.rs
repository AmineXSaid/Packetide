use packetide_core::cache::{file_stamp, index_dir_for, open_or_scan};
use packetide_core::frames::FrameIndex;
use packetide_core::pass0::{self, Pass0Progress};
use packetide_core::pcapng::{CaptureFormat, Endianness, FrameBlockKind};
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;

struct TempDir(PathBuf);
impl TempDir {
    fn new(tag: &str) -> Self {
        let p = std::env::temp_dir().join(format!(
            "packetide_core_{tag}_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&p).unwrap();
        Self(p)
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// pcapng: SHB + IDB(linktype 1, tsresol default µs) + `n` EPBs; returns (bytes, epb offsets).
fn pcapng(n: u32) -> (Vec<u8>, Vec<u64>) {
    let mut b = Vec::new();
    let w = |b: &mut Vec<u8>, v: u32| b.extend_from_slice(&v.to_le_bytes());
    for v in [0x0A0D_0D0A, 28, 0x1A2B_3C4D, 1, u32::MAX, u32::MAX, 28] {
        w(&mut b, v);
    }
    for v in [1, 20, 1, 0, 20] {
        w(&mut b, v);
    }
    let mut offs = Vec::new();
    for i in 0..n {
        offs.push(b.len() as u64);
        let len = 60 + (i % 7);
        let pad = (4 - len % 4) % 4;
        let total = 32 + len + pad;
        let ts = 1_700_000_000_000_000u64 + i as u64 * 10;
        for v in [6, total, 0, (ts >> 32) as u32, ts as u32, len, len] {
            w(&mut b, v);
        }
        b.extend(std::iter::repeat_n(i as u8, (len + pad) as usize));
        w(&mut b, total);
    }
    (b, offs)
}

fn classic_pcap_ns_be(n: u32) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(&[0xA1, 0xB2, 0x3C, 0x4D]);
    b.extend_from_slice(&2u16.to_be_bytes());
    b.extend_from_slice(&4u16.to_be_bytes());
    b.extend_from_slice(&[0; 8]);
    b.extend_from_slice(&65535u32.to_be_bytes());
    b.extend_from_slice(&1u32.to_be_bytes());
    for i in 0..n {
        for v in [1_700_000_000 + i, 123_456_789, 64, 64] {
            b.extend_from_slice(&v.to_be_bytes());
        }
        b.extend_from_slice(&[0x5A; 64]);
    }
    b
}

fn write(dir: &Path, name: &str, bytes: &[u8]) -> PathBuf {
    let p = dir.join(name);
    std::fs::write(&p, bytes).unwrap();
    p
}

#[test]
fn pcapng_pass0_indexes_every_frame_at_exact_offsets() {
    let t = TempDir::new("pcapng");
    let (bytes, offs) = pcapng(10_000);
    let cap = write(&t.0, "a.pcapng", &bytes);
    let progress = Pass0Progress::default();
    let r = pass0::run(&cap, &t.0.join("idx"), &progress).unwrap();
    assert_eq!(r.format, CaptureFormat::Pcapng);
    assert_eq!(r.frames, 10_000);
    assert_eq!(r.blake3, *blake3::hash(&bytes).as_bytes());
    assert_eq!(progress.frames.load(Ordering::Relaxed), 10_000);
    assert_eq!(
        progress.indexed_bytes.load(Ordering::Relaxed),
        bytes.len() as u64
    );
    assert_eq!(r.sections.sections.len(), 1);
    assert_eq!(r.sections.interfaces.len(), 1);
    assert_eq!(r.sections.interfaces[0].link_type, 1);

    let idx = FrameIndex::open(&r.frames_idx_path).unwrap();
    assert_eq!(idx.len().unwrap(), 10_000);
    for i in [0u64, 1, 4_095, 4_096, 9_999] {
        let e = idx.get(i).unwrap();
        assert_eq!(e.block_offset(), offs[i as usize]);
        assert_eq!(e.block_kind(), FrameBlockKind::Epb);
        assert_eq!(e.cap_len, 60 + (i as u32 % 7));
        assert!(e.has_ts());
        assert_eq!(e.ts_secs, 1_700_000_000);
        assert_eq!(e.nsecs(), (i as u32 * 10) * 1_000);
    }
    let mut v = Vec::new();
    assert_eq!(idx.read_range(9_990, 100, &mut v).unwrap(), 10);
    assert_eq!(v[9].block_offset(), offs[9_999]);
}

#[test]
fn classic_pcap_big_endian_nanosecond() {
    let t = TempDir::new("pcap");
    let bytes = classic_pcap_ns_be(500);
    let cap = write(&t.0, "a.pcap", &bytes);
    let r = pass0::run(&cap, &t.0.join("idx"), &Pass0Progress::default()).unwrap();
    assert_eq!(
        r.format,
        CaptureFormat::ClassicPcap {
            is_ns: true,
            endian: Endianness::Big
        }
    );
    assert_eq!(r.frames, 500);
    let idx = FrameIndex::open(&r.frames_idx_path).unwrap();
    let e = idx.get(499).unwrap();
    assert_eq!(e.ts_secs, 1_700_000_499);
    assert_eq!(e.nsecs(), 123_456_789);
    assert_eq!(e.block_offset(), 24 + 499 * 80);
}

#[test]
fn cache_reuses_unchanged_capture_and_rescans_changed_one() {
    let t = TempDir::new("cache");
    let root = t.0.join("cache");
    let (bytes, _) = pcapng(2_000);
    let cap = write(&t.0, "a.pcapng", &bytes);

    let first = open_or_scan(&cap, &root, &Pass0Progress::default()).unwrap();
    assert!(!first.reused);
    let second = open_or_scan(&cap, &root, &Pass0Progress::default()).unwrap();
    assert!(second.reused);
    assert_eq!(second.result.frames, 2_000);
    assert_eq!(second.result.blake3, first.result.blake3);
    assert_eq!(second.result.format, CaptureFormat::Pcapng);
    assert_eq!(second.result.sections, first.result.sections);

    // Append frames: size + mtime change, so the stale index must not be reused.
    std::thread::sleep(std::time::Duration::from_millis(20));
    let (more, _) = pcapng(2_500);
    std::fs::write(&cap, &more).unwrap();
    let third = open_or_scan(&cap, &root, &Pass0Progress::default()).unwrap();
    assert!(!third.reused);
    assert_eq!(third.result.frames, 2_500);
}

#[test]
fn cache_rejects_truncated_frames_idx_and_missing_meta() {
    let t = TempDir::new("cache_corrupt");
    let root = t.0.join("cache");
    let (bytes, _) = pcapng(1_000);
    let cap = write(&t.0, "a.pcapng", &bytes);
    open_or_scan(&cap, &root, &Pass0Progress::default()).unwrap();
    let dir = index_dir_for(&root, &cap).unwrap();

    let f = std::fs::OpenOptions::new()
        .write(true)
        .open(dir.join("frames.idx"))
        .unwrap();
    f.set_len(999 * 32).unwrap();
    drop(f);
    let r = open_or_scan(&cap, &root, &Pass0Progress::default()).unwrap();
    assert!(!r.reused, "torn frames.idx must force a rescan");
    assert_eq!(r.result.frames, 1_000);

    std::fs::remove_file(dir.join("pass0.meta")).unwrap();
    assert!(
        !open_or_scan(&cap, &root, &Pass0Progress::default())
            .unwrap()
            .reused
    );
    assert!(file_stamp(&cap).unwrap().len == bytes.len() as u64);
}

#[test]
fn cancel_stops_scan_without_stamping_cache() {
    let t = TempDir::new("cancel");
    let root = t.0.join("cache");
    let (bytes, _) = pcapng(5_000);
    let cap = write(&t.0, "a.pcapng", &bytes);
    let p = Pass0Progress::default();
    p.cancel.store(true, Ordering::Relaxed);
    let err = open_or_scan(&cap, &root, &p).unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::Interrupted);
    assert!(
        !index_dir_for(&root, &cap)
            .unwrap()
            .join("pass0.meta")
            .exists()
    );
}

#[test]
fn garbage_file_is_rejected() {
    let t = TempDir::new("garbage");
    let cap = write(&t.0, "x.pcapng", &[0x42; 4096]);
    assert!(pass0::run(&cap, &t.0.join("idx"), &Pass0Progress::default()).is_err());
}

/// Differential check vs `tshark` (skipped when tshark is not installed): every frame's
/// cap_len, orig_len and timestamp must match what Wireshark reads.
#[test]
fn tshark_parity_on_frame_index() {
    let Ok(out) = std::process::Command::new("tshark").arg("-v").output() else {
        eprintln!("tshark not installed; skipping parity check");
        return;
    };
    assert!(out.status.success());
    let t = TempDir::new("tshark");
    let (ng, _) = pcapng(3_000);
    for (name, bytes) in [("a.pcapng", ng), ("b.pcap", classic_pcap_ns_be(700))] {
        let cap = write(&t.0, name, &bytes);
        let r = pass0::run(
            &cap,
            &t.0.join(format!("idx_{name}")),
            &Pass0Progress::default(),
        )
        .unwrap();
        let out = std::process::Command::new("tshark")
            .args(["-r"])
            .arg(&cap)
            .args([
                "-T",
                "fields",
                "-e",
                "frame.time_epoch",
                "-e",
                "frame.cap_len",
                "-e",
                "frame.len",
            ])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let lines: Vec<String> = String::from_utf8(out.stdout)
            .unwrap()
            .lines()
            .map(str::to_owned)
            .collect();
        assert_eq!(lines.len() as u64, r.frames, "{name}: frame count");
        let idx = FrameIndex::open(&r.frames_idx_path).unwrap();
        for (i, line) in lines.iter().enumerate() {
            let f: Vec<&str> = line.split('\t').collect();
            let e = idx.get(i as u64).unwrap();
            let (s, ns) = f[0].split_once('.').unwrap();
            assert_eq!(
                s.parse::<i64>().unwrap(),
                e.ts_secs,
                "{name} frame {i} secs"
            );
            assert_eq!(
                format!("{ns:0<9}")[..9].parse::<u32>().unwrap(),
                e.nsecs(),
                "{name} frame {i} nsecs"
            );
            assert_eq!(
                f[1].parse::<u32>().unwrap(),
                e.cap_len,
                "{name} frame {i} cap_len"
            );
            assert_eq!(
                f[2].parse::<u32>().unwrap(),
                e.orig_len,
                "{name} frame {i} orig_len"
            );
        }
    }
}

#[test]
fn a_capture_cut_short_mid_packet_keeps_its_complete_packets() {
    let t = TempDir::new("cut_short");
    for (name, bytes) in [
        ("a.pcapng", pcapng(100).0),
        ("a.pcap", classic_pcap_ns_be(100)),
    ] {
        let cap = write(&t.0, name, &bytes[..bytes.len() - 10]);
        let o = open_or_scan(&cap, &t.0.join("cache"), &Pass0Progress::default()).unwrap();
        assert_eq!(o.result.frames, 99, "{name}");
        let o = open_or_scan(&cap, &t.0.join("cache"), &Pass0Progress::default()).unwrap();
        assert!(o.reused && o.result.frames == 99, "{name}");
    }
}
