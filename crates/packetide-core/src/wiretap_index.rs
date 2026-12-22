//! The frame index of a capture in a format Pass 0 doesn't parse (any other format
//! libwiretap reads: text logs, vendor formats, MIME files), built by the dissection
//! worker's `--index-only` mode. Its entries hold libwiretap's own record offsets, which
//! the worker seeks to; the packet bytes come from the worker, not from the file.

use crate::pass0::{Pass0Progress, Pass0Result, hash_file};
use crate::pcapng::{
    CaptureFormat, Endianness, FrameBlockKind, FrameIndexEntry, InterfaceRecord,
    SECTIONS_IDX_MAGIC, SectionRecord, SectionsIndexSnapshot, encode_interface_record,
    encode_section_record,
};
use crate::pcapng::{NON_PACKET_IFACE, NON_PACKET_NS_IFACE};
use std::collections::HashMap;
use std::io::{self, BufWriter, Read, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::Ordering;
use std::time::Instant;

const MAGIC: &[u8; 8] = b"PIIDX001";
const RECORD: usize = 40;
/// [`InterfaceRecord::local_iface_id`] of packets that name no interface.
pub const NO_IFACE: u32 = u32::MAX;

/// Indexes `capture` with `worker` into `index_dir` (`frames.idx`, `sections.idx`). `hash`
/// is the file's BLAKE3 if it is known already.
pub fn run(
    worker: &Path,
    capture: &Path,
    index_dir: &Path,
    progress: &Pass0Progress,
    hash: Option<[u8; 32]>,
) -> io::Result<Pass0Result> {
    let started = Instant::now();
    std::fs::create_dir_all(index_dir)?;
    let file_len = std::fs::metadata(capture)?.len();
    progress.total_bytes.store(file_len, Ordering::Relaxed);
    progress.indexed_bytes.store(0, Ordering::Relaxed);
    let mut cmd = Command::new(worker);
    cmd.arg("--serve")
        .arg(capture)
        .arg("--index-only")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    // The worker finds its libraries and data next to itself.
    if let Some(dir) = worker.parent() {
        cmd.current_dir(dir);
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    let mut child = cmd.spawn()?;
    let mut stderr = child.stderr.take().expect("piped");
    let errors = std::thread::spawn(move || {
        let mut s = String::new();
        let _ = stderr.read_to_string(&mut s);
        s
    });
    let mut out = io::BufReader::with_capacity(1 << 20, child.stdout.take().expect("piped"));
    let result = (|| -> io::Result<(u64, Vec<InterfaceRecord>)> {
        let mut head = [0u8; 8];
        if out.read_exact(&mut head).is_err() {
            return Ok((0, Vec::new()));
        }
        if &head != MAGIC {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "the worker's index has an unknown layout",
            ));
        }
        let mut frames = BufWriter::with_capacity(
            1 << 20,
            std::fs::File::create(index_dir.join("frames.idx"))?,
        );
        let mut ifaces: HashMap<(u32, i32, u8), u16> = HashMap::new();
        let mut records = Vec::new();
        let mut n = 0u64;
        let mut r = [0u8; RECORD];
        loop {
            match out.read_exact(&mut r) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => break,
                Err(e) => return Err(e),
            }
            if progress.cancel.load(Ordering::Relaxed) {
                return Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "pass 0 cancelled",
                ));
            }
            let u32_at = |i: usize| u32::from_le_bytes(r[i..i + 4].try_into().unwrap());
            let offset = u64::from_le_bytes(r[0..8].try_into().unwrap());
            let secs = i64::from_le_bytes(r[8..16].try_into().unwrap());
            let (nsecs, cap, len, iface) = (
                u32_at(16),
                u32_at(20),
                u32_at(24),
                if r[36] & 4 != 0 { u32_at(28) } else { NO_IFACE },
            );
            let link = u32_at(32) as i32;
            let (has_ts, packet) = (r[36] & 1 != 0, r[36] & 2 == 0);
            let global = if packet {
                let next = ifaces.len();
                if next >= NON_PACKET_NS_IFACE as usize
                    && !ifaces.contains_key(&(iface, link, r[37]))
                {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "the capture has too many interfaces",
                    ));
                }
                *ifaces.entry((iface, link, r[37])).or_insert_with(|| {
                    records.push(InterfaceRecord {
                        global_iface_id: next as u16,
                        section_id: 0,
                        local_iface_id: iface,
                        link_type: u16::try_from(link).unwrap_or(u16::MAX),
                        raw_link_type_flags: 0,
                        ts_resol_raw: r[37],
                        snaplen: 0,
                        ts_offset: 0,
                        file_offset: 0,
                        name: None,
                    });
                    next as u16
                })
            } else {
                match r[37] {
                    0..=6 => NON_PACKET_IFACE,
                    _ => NON_PACKET_NS_IFACE,
                }
            };
            let e = FrameIndexEntry::new(
                offset,
                global,
                // libwiretap keeps a fraction over a second as it is in the file; an entry
                // can't, and the moment is the same.
                secs + i64::from(nsecs / 1_000_000_000),
                nsecs % 1_000_000_000,
                has_ts,
                false,
                cap,
                len,
                0,
                0,
                FrameBlockKind::Epb,
            )?;
            frames.write_all(&e.to_le_bytes())?;
            n += 1;
            progress
                .indexed_bytes
                .store(offset.min(file_len), Ordering::Relaxed);
        }
        frames
            .into_inner()
            .map_err(|e| e.into_error())?
            .sync_all()?;
        Ok((n, records))
    })();
    if result.is_err() {
        let _ = child.kill();
    }
    let status = child.wait()?;
    let message = errors.join().unwrap_or_default();
    // The read error, if any; the rest of the worker's log only matters if nothing was read.
    let mut damage = message
        .lines()
        .find_map(|l| l.strip_prefix("index error: "))
        .map(str::to_string);
    let message = damage.clone().unwrap_or_else(|| {
        message
            .lines()
            .rfind(|l| !l.trim().is_empty() && !l.starts_with("Running as user"))
            .unwrap_or("")
            .trim()
            .to_string()
    });
    let (frames, interfaces) = result?;
    // Like tshark: a read error after some records keeps them; none means no capture.
    if frames == 0 && (!status.success() || damage.is_some()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            if message.is_empty() {
                format!("the worker couldn't index the file ({status})")
            } else {
                message
            },
        ));
    }
    if !status.success() && damage.is_none() {
        damage = Some(format!("the worker stopped reading the file ({status})"));
    }
    let sections = SectionsIndexSnapshot {
        sections: vec![SectionRecord {
            section_id: 0,
            endianness: Endianness::Little,
            is_classic_pcap: false,
            major_version: 0,
            minor_version: 0,
            file_offset: 0,
            block_len: 0,
        }],
        interfaces,
        aux_blocks: Vec::new(),
    };
    let mut s = SECTIONS_IDX_MAGIC.to_vec();
    s.extend(encode_section_record(&sections.sections[0]));
    for i in &sections.interfaces {
        s.extend(encode_interface_record(i));
    }
    std::fs::write(index_dir.join("sections.idx"), s)?;
    let blake3 = match hash {
        Some(h) => h,
        None => hash_file(capture, progress)?,
    };
    progress.indexed_bytes.store(file_len, Ordering::Relaxed);
    Ok(Pass0Result {
        capture_path: capture.to_path_buf(),
        sections_idx_path: index_dir.join("sections.idx"),
        frames_idx_path: index_dir.join("frames.idx"),
        file_len,
        frames,
        format: CaptureFormat::Unknown,
        sections,
        blake3,
        damage,
        foreign: false,
        elapsed: started.elapsed(),
    })
}
