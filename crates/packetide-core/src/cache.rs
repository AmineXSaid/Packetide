//! Pass 0 cache: per-capture index folders plus a `pass0.meta` stamp that makes reopening an
//! unchanged capture skip the scan entirely.
//!
//! Reuse key: `(file_len, file identity, change time, mtime)` read cheaply from file metadata,
//! plus the streaming BLAKE3 recorded by the scan that produced the indexes. `pass0.meta` is
//! written last via an atomic rename, so a crash mid-scan never leaves a reusable stamp.

use crate::pass0::{self, Pass0Progress, Pass0Result};
use crate::pcapng::{CaptureFormat, Endianness, FrameIndexEntry, read_sections_idx};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::time::Instant;

/// Bump when `frames.idx` / `sections.idx` / `pass0.meta` layout or Pass 0 semantics change.
pub const INDEX_FORMAT_VERSION: u32 = 1;
const META_MAGIC: &str = "packetide-pass0";

/// Cheap file stamp. Any change to size, identity, ctime or mtime invalidates the cache.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileStamp {
    pub len: u64,
    pub id_hi: u64,
    pub id_lo: u64,
    pub change_time: i128,
    pub mtime: i128,
}

#[cfg(unix)]
pub fn file_stamp(path: &Path) -> io::Result<FileStamp> {
    use std::os::unix::fs::MetadataExt;
    let m = std::fs::metadata(path)?;
    Ok(FileStamp {
        len: m.len(),
        id_hi: m.dev(),
        id_lo: m.ino(),
        change_time: m.ctime() as i128 * 1_000_000_000 + m.ctime_nsec() as i128,
        mtime: m.mtime() as i128 * 1_000_000_000 + m.mtime_nsec() as i128,
    })
}

#[cfg(windows)]
pub fn file_stamp(path: &Path) -> io::Result<FileStamp> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_BASIC_INFO, FILE_ID_INFO, FileBasicInfo, FileIdInfo, GetFileInformationByHandleEx,
    };
    let f = std::fs::File::open(path)?;
    let h = f.as_raw_handle() as windows_sys::Win32::Foundation::HANDLE;
    let mut id: FILE_ID_INFO = unsafe { std::mem::zeroed() };
    let mut basic: FILE_BASIC_INFO = unsafe { std::mem::zeroed() };
    unsafe {
        if GetFileInformationByHandleEx(
            h,
            FileIdInfo,
            &mut id as *mut _ as _,
            size_of::<FILE_ID_INFO>() as u32,
        ) == 0
            || GetFileInformationByHandleEx(
                h,
                FileBasicInfo,
                &mut basic as *mut _ as _,
                size_of::<FILE_BASIC_INFO>() as u32,
            ) == 0
        {
            return Err(io::Error::last_os_error());
        }
    }
    let fid = u128::from_le_bytes(id.FileId.Identifier);
    Ok(FileStamp {
        len: f.metadata()?.len(),
        id_hi: id.VolumeSerialNumber ^ (fid >> 64) as u64,
        id_lo: fid as u64,
        change_time: basic.ChangeTime as i128,
        mtime: basic.LastWriteTime as i128,
    })
}

/// Default cache root: `%LOCALAPPDATA%\Packetide\cache` on Windows, XDG cache elsewhere.
pub fn default_cache_root() -> PathBuf {
    #[cfg(windows)]
    let base = std::env::var_os("LOCALAPPDATA").map(PathBuf::from);
    #[cfg(not(windows))]
    let base = std::env::var_os("XDG_CACHE_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".cache")));
    base.unwrap_or_else(std::env::temp_dir)
        .join("Packetide")
        .join("cache")
}

/// Short per-capture folder name (keeps Win32 paths far from `MAX_PATH`).
pub fn index_dir_for(cache_root: &Path, capture: &Path) -> io::Result<PathBuf> {
    let canon = std::fs::canonicalize(capture)?;
    let h = blake3::hash(canon.as_os_str().as_encoded_bytes());
    Ok(cache_root.join(&h.to_hex()[..20]))
}

fn format_to_str(f: CaptureFormat) -> String {
    match f {
        CaptureFormat::Unknown => "unknown".into(),
        CaptureFormat::Pcapng => "pcapng".into(),
        CaptureFormat::ClassicPcap { is_ns, endian } => format!(
            "pcap-{}-{}",
            if is_ns { "ns" } else { "us" },
            if endian == Endianness::Big {
                "be"
            } else {
                "le"
            }
        ),
    }
}

fn format_from_str(s: &str) -> Option<CaptureFormat> {
    Some(match s {
        "pcapng" => CaptureFormat::Pcapng,
        "pcap-us-le" => CaptureFormat::ClassicPcap {
            is_ns: false,
            endian: Endianness::Little,
        },
        "pcap-us-be" => CaptureFormat::ClassicPcap {
            is_ns: false,
            endian: Endianness::Big,
        },
        "pcap-ns-le" => CaptureFormat::ClassicPcap {
            is_ns: true,
            endian: Endianness::Little,
        },
        "pcap-ns-be" => CaptureFormat::ClassicPcap {
            is_ns: true,
            endian: Endianness::Big,
        },
        _ => return None,
    })
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex32(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}

fn render_meta(stamp: &FileStamp, r: &Pass0Result) -> String {
    format!(
        "{META_MAGIC}\nversion={INDEX_FORMAT_VERSION}\nlen={}\nid={:016x}{:016x}\nctime={}\nmtime={}\nformat={}\nframes={}\nblake3={}\n",
        stamp.len,
        stamp.id_hi,
        stamp.id_lo,
        stamp.change_time,
        stamp.mtime,
        format_to_str(r.format),
        r.frames,
        hex(&r.blake3)
    )
}

/// Returns `(frames, format, blake3)` when `meta` matches `stamp` exactly.
fn parse_meta(meta: &str, stamp: &FileStamp) -> Option<(u64, CaptureFormat, [u8; 32])> {
    let mut lines = meta.lines();
    if lines.next()? != META_MAGIC {
        return None;
    }
    let kv: std::collections::HashMap<&str, &str> =
        lines.filter_map(|l| l.split_once('=')).collect();
    let want_id = format!("{:016x}{:016x}", stamp.id_hi, stamp.id_lo);
    let ok = kv.get("version")?.parse::<u32>().ok()? == INDEX_FORMAT_VERSION
        && kv.get("len")?.parse::<u64>().ok()? == stamp.len
        && *kv.get("id")? == want_id
        && kv.get("ctime")?.parse::<i128>().ok()? == stamp.change_time
        && kv.get("mtime")?.parse::<i128>().ok()? == stamp.mtime;
    if !ok {
        return None;
    }
    Some((
        kv.get("frames")?.parse().ok()?,
        format_from_str(kv.get("format")?)?,
        unhex32(kv.get("blake3")?)?,
    ))
}

#[derive(Debug, Clone)]
pub struct Opened {
    pub result: Pass0Result,
    /// `true` when the indexes were reused and no scan ran.
    pub reused: bool,
}

/// Reuses a valid cached index for `capture`, or runs Pass 0 and stamps the result.
pub fn open_or_scan(
    capture: &Path,
    cache_root: &Path,
    progress: &Pass0Progress,
) -> io::Result<Opened> {
    let started = Instant::now();
    let dir = index_dir_for(cache_root, capture)?;
    let stamp = file_stamp(capture)?;
    let meta_path = dir.join("pass0.meta");
    let sections_idx_path = dir.join("sections.idx");
    let frames_idx_path = dir.join("frames.idx");

    if let Ok(meta) = std::fs::read_to_string(&meta_path)
        && let Some((frames, format, blake3)) = parse_meta(&meta, &stamp)
    {
        let idx_len = std::fs::metadata(&frames_idx_path)
            .map(|m| m.len())
            .unwrap_or(u64::MAX);
        if idx_len == frames * FrameIndexEntry::RECORD_SIZE as u64
            && let Ok(sections) = read_sections_idx(&sections_idx_path)
        {
            progress
                .total_bytes
                .store(stamp.len, std::sync::atomic::Ordering::Relaxed);
            progress
                .indexed_bytes
                .store(stamp.len, std::sync::atomic::Ordering::Relaxed);
            progress
                .hashed_bytes
                .store(stamp.len, std::sync::atomic::Ordering::Relaxed);
            progress
                .frames
                .store(frames, std::sync::atomic::Ordering::Relaxed);
            return Ok(Opened {
                result: Pass0Result {
                    capture_path: capture.to_path_buf(),
                    sections_idx_path,
                    frames_idx_path,
                    file_len: stamp.len,
                    frames,
                    format,
                    sections,
                    blake3,
                    elapsed: started.elapsed(),
                },
                reused: true,
            });
        }
    }

    let _ = std::fs::remove_file(&meta_path);
    let result = pass0::run(capture, &dir, progress)?;
    // The file must not have changed underneath the scan, or the stamp would lie.
    if file_stamp(capture)? != stamp {
        return Err(io::Error::other(
            "capture changed during Pass 0; reopen to rescan",
        ));
    }
    std::fs::File::open(&frames_idx_path)?.sync_all()?;
    std::fs::File::open(&sections_idx_path)?.sync_all()?;
    let tmp = dir.join("pass0.meta.tmp");
    {
        let mut f = std::fs::File::create(&tmp)?;
        f.write_all(render_meta(&stamp, &result).as_bytes())?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp, &meta_path)?;
    Ok(Opened {
        result,
        reused: false,
    })
}
