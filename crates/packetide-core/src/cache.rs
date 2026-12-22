//! Pass 0 cache: per-capture index folders plus a `pass0.meta` stamp that makes reopening an
//! unchanged capture skip the scan entirely.
//!
//! Reuse key: `(file_len, file identity, change time, mtime)` read cheaply from file metadata,
//! plus the streaming BLAKE3 recorded by the scan that produced the indexes. `pass0.meta` is
//! written last via an atomic rename, so a crash mid-scan never leaves a reusable stamp.

use crate::pass0::{self, IndexFiles, Pass0Progress, Pass0Result};
use crate::pcapng::{CaptureFormat, Endianness, FrameIndexEntry, read_sections_idx};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::time::Instant;

/// Bump when `frames.idx` / `sections.idx` / `pass0.meta` layout or Pass 0 semantics change.
pub const INDEX_FORMAT_VERSION: u32 = 2;
const META_MAGIC: &str = "packetide-pass0";

/// A compressed capture (as libwiretap reads them) is decompressed into its index folder
/// under this name, and Pass 0 and the packet bytes read that copy.
pub const DECOMPRESSED: &str = "capture.decompressed";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Compression {
    Gzip,
    Zstd,
    Lz4,
}

/// The compression `capture` is stored with, from its first bytes.
pub fn compression(capture: &Path) -> io::Result<Option<Compression>> {
    use std::io::Read;
    let mut m = [0u8; 4];
    let mut f = std::fs::File::open(capture)?;
    let mut n = 0;
    while n < 4 {
        match f.read(&mut m[n..])? {
            0 => break,
            k => n += k,
        }
    }
    Ok(match m {
        [0x1f, 0x8b, ..] => Some(Compression::Gzip),
        [0x28, 0xb5, 0x2f, 0xfd] => Some(Compression::Zstd),
        [0x04, 0x22, 0x4d, 0x18] => Some(Compression::Lz4),
        _ => None,
    })
}

/// Streams `capture` through its decompressor into `out` (written aside, then renamed).
/// Returns the decompressed length, and what went wrong if the data stopped making sense: the
/// part before it is kept.
fn decompress(
    capture: &Path,
    kind: Compression,
    out: &Path,
    progress: &Pass0Progress,
) -> io::Result<(u64, Option<String>)> {
    use std::io::Read;
    use std::sync::atomic::Ordering;
    struct Counted<'a, R>(R, &'a Pass0Progress);
    impl<R: Read> Read for Counted<'_, R> {
        fn read(&mut self, b: &mut [u8]) -> io::Result<usize> {
            if self.1.cancel.load(Ordering::Relaxed) {
                return Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "pass 0 cancelled",
                ));
            }
            let n = self.0.read(b)?;
            self.1.indexed_bytes.fetch_add(n as u64, Ordering::Relaxed);
            Ok(n)
        }
    }
    let file = std::fs::File::open(capture)?;
    progress
        .total_bytes
        .store(file.metadata()?.len(), Ordering::Relaxed);
    progress.indexed_bytes.store(0, Ordering::Relaxed);
    let input = io::BufReader::with_capacity(1 << 20, Counted(file, progress));
    let mut dec: Box<dyn Read> = match kind {
        Compression::Gzip => Box::new(flate2::read::MultiGzDecoder::new(input)),
        Compression::Zstd => match ruzstd::decoding::StreamingDecoder::new(input) {
            Ok(d) => Box::new(d),
            Err(e) => {
                std::fs::File::create(out)?;
                return Ok((0, Some(e.to_string())));
            }
        },
        Compression::Lz4 => Box::new(lz4_flex::frame::FrameDecoder::new(input)),
    };
    let tmp = out.with_extension("tmp");
    let (n, bad) = {
        let mut w = io::BufWriter::with_capacity(1 << 20, std::fs::File::create(&tmp)?);
        let mut buf = vec![0u8; 1 << 16];
        let mut n = 0u64;
        let bad = loop {
            match dec.read(&mut buf) {
                Ok(0) => break None,
                Ok(k) => {
                    w.write_all(&buf[..k])?;
                    n += k as u64;
                }
                Err(_) if progress.cancel.load(Ordering::Relaxed) => {
                    return Err(io::Error::new(
                        io::ErrorKind::Interrupted,
                        "pass 0 cancelled",
                    ));
                }
                Err(e) if e.raw_os_error().is_some() => return Err(e),
                Err(e) => break Some(format!("the compressed data is damaged: {e}")),
            }
        };
        w.into_inner().map_err(|e| e.into_error())?.sync_all()?;
        (n, bad)
    };
    std::fs::rename(&tmp, out)?;
    Ok((n, bad))
}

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
        "unknown" => CaptureFormat::Unknown,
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

fn file_len(p: &Path) -> Option<u64> {
    std::fs::metadata(p).ok().map(|m| m.len())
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

#[derive(Debug)]
pub struct Opened {
    pub result: Pass0Result,
    /// `true` when the indexes were reused and no scan ran.
    pub reused: bool,
    /// Keeps the index folder from being tidied away; hold it while reading the index.
    pub hold: std::fs::File,
}

/// Reuses a valid cached index for `capture`, or runs Pass 0 and stamps the result.
pub fn open_or_scan(
    capture: &Path,
    cache_root: &Path,
    progress: &Pass0Progress,
) -> io::Result<Opened> {
    open_or_scan_with(capture, cache_root, progress, None)
}

/// As [`open_or_scan`]; a file in a format Pass 0 doesn't parse, or a damaged one, is indexed
/// by `worker` through libwiretap instead (see [`crate::wiretap_index`]), so that the packets
/// are the ones Wireshark lists. Their bytes then come from the worker: the index's offsets
/// are libwiretap's, not byte positions.
pub fn open_or_scan_with(
    capture: &Path,
    cache_root: &Path,
    progress: &Pass0Progress,
    worker: Option<&Path>,
) -> io::Result<Opened> {
    open_or_scan_in(
        capture,
        &index_dir_for(cache_root, capture)?,
        progress,
        worker,
    )
}

const FOLDER_PREFIX: &str = "index_";

/// Creates an index folder of its own in `dir` and locks it: two windows that open the same
/// new file at once each write their own files, and `pass0.meta` names the finished ones.
fn new_index_folder(dir: &Path) -> io::Result<(PathBuf, std::fs::File)> {
    static N: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    for _ in 0..100 {
        let t = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let folder = dir.join(format!("{FOLDER_PREFIX}{t:x}_{}_{n}", std::process::id()));
        std::fs::create_dir_all(&folder)?;
        std::fs::File::create(folder.join("lock"))?;
        // Another window tidying up may have taken it in between.
        if let Some(hold) = hold_folder(&folder)? {
            return Ok((folder, hold));
        }
    }
    Err(io::Error::other("no index folder could be created"))
}

/// Holds `folder` against tidying up; None if it is gone or going.
fn hold_folder(folder: &Path) -> io::Result<Option<std::fs::File>> {
    let lock = folder.join("lock");
    let f = match std::fs::File::open(&lock) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    match f.try_lock_shared() {
        Ok(()) => Ok(lock.exists().then_some(f)),
        Err(std::fs::TryLockError::WouldBlock) => Ok(None),
        Err(std::fs::TryLockError::Error(e)) => Err(e),
    }
}

/// Removes index folders nobody holds, except `keep`, and files older versions left in
/// `dir`. Best effort.
fn remove_stale_folders(dir: &Path, keep: &Path) {
    for f in ["frames.idx", "sections.idx", DECOMPRESSED] {
        let _ = std::fs::remove_file(dir.join(f));
    }
    for e in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        let folder = e.path();
        if folder == keep || !e.file_name().to_string_lossy().starts_with(FOLDER_PREFIX) {
            continue;
        }
        if let Ok(f) = std::fs::File::open(folder.join("lock"))
            && f.try_lock().is_ok()
        {
            let _ = std::fs::remove_dir_all(&folder);
        }
    }
}

/// A fingerprint of an index: all of `sections.idx`, and the length and both ends of
/// `frames.idx` (hashing gigabytes of it would take longer than the reopen may).
fn index_sum(folder: &Path) -> io::Result<String> {
    use std::io::{Read, Seek, SeekFrom};
    const END: u64 = 64 * 1024;
    let mut h = blake3::Hasher::new();
    h.update(&std::fs::read(folder.join("sections.idx"))?);
    let mut f = std::fs::File::open(folder.join("frames.idx"))?;
    let len = f.metadata()?.len();
    h.update(&len.to_le_bytes());
    let mut buf = Vec::new();
    (&mut f).take(END).read_to_end(&mut buf)?;
    f.seek(SeekFrom::Start(len.saturating_sub(END)))?;
    f.take(END).read_to_end(&mut buf)?;
    h.update(&buf);
    Ok(h.finalize().to_hex().to_string())
}

/// The BLAKE3 the finished index in `dir` recorded, if it is for `capture` as it is now.
pub fn recorded_hash(capture: &Path, dir: &Path) -> Option<String> {
    let meta = std::fs::read_to_string(dir.join("pass0.meta")).ok()?;
    let (_, _, h) = parse_meta(&meta, &file_stamp(capture).ok()?)?;
    Some(hex(&h))
}

/// The finished index `meta` describes, if it is this capture's, whole and still there.
fn reuse(
    capture: &Path,
    dir: &Path,
    stamp: &FileStamp,
    have_worker: bool,
    started: Instant,
) -> Option<Opened> {
    let meta = std::fs::read_to_string(dir.join("pass0.meta")).ok()?;
    let (frames, format, blake3) = parse_meta(&meta, stamp)?;
    let value = |k: &str| {
        meta.lines()
            .find_map(|l| l.strip_prefix(k)?.strip_prefix('='))
    };
    let damage = value("damage").map(str::to_string);
    // Damaged, and indexed without a worker: with one the index follows libwiretap's.
    if damage.is_some() && format != CaptureFormat::Unknown && have_worker {
        return None;
    }
    let name = value("folder")?;
    if !name.starts_with(FOLDER_PREFIX) || name.contains(['/', '\\']) {
        return None;
    }
    let folder = dir.join(name);
    let hold = hold_folder(&folder).ok()??;
    let frames_idx_path = folder.join("frames.idx");
    let sections_idx_path = folder.join("sections.idx");
    let source = match value("decompressed") {
        Some(n) => {
            let copy = folder.join(DECOMPRESSED);
            (file_len(&copy) == n.parse().ok()).then_some(copy)?
        }
        None => capture.to_path_buf(),
    };
    if file_len(&frames_idx_path)? != frames * FrameIndexEntry::RECORD_SIZE as u64
        || index_sum(&folder).ok()? != value("sum")?
    {
        return None;
    }
    Some(Opened {
        result: Pass0Result {
            capture_path: source,
            sections: read_sections_idx(&sections_idx_path).ok()?,
            sections_idx_path,
            frames_idx_path,
            file_len: stamp.len,
            frames,
            format,
            blake3,
            damage,
            elapsed: started.elapsed(),
        },
        reused: true,
        hold,
    })
}

/// As [`open_or_scan_with`], with the index folder given rather than derived from a cache
/// root.
pub fn open_or_scan_in(
    capture: &Path,
    dir: &Path,
    progress: &Pass0Progress,
    worker: Option<&Path>,
) -> io::Result<Opened> {
    use std::sync::atomic::Ordering;
    let started = Instant::now();
    let stamp = file_stamp(capture)?;
    if let Some(o) = reuse(capture, dir, &stamp, worker.is_some(), started) {
        for n in [
            &progress.total_bytes,
            &progress.indexed_bytes,
            &progress.hashed_bytes,
        ] {
            n.store(stamp.len, Ordering::Relaxed);
        }
        *progress.files.lock().unwrap() = Some(IndexFiles {
            frames_idx: o.result.frames_idx_path.clone(),
            source: o.result.capture_path.clone(),
        });
        progress.frames.store(o.result.frames, Ordering::Release);
        return Ok(o);
    }

    std::fs::create_dir_all(dir)?;
    let (folder, hold) = new_index_folder(dir)?;
    let r = scan(capture, dir, &folder, &stamp, progress, worker);
    match r {
        Ok(result) => {
            remove_stale_folders(dir, &folder);
            Ok(Opened {
                result,
                reused: false,
                hold,
            })
        }
        Err(e) => {
            drop(hold);
            let _ = std::fs::remove_dir_all(&folder);
            Err(e)
        }
    }
}

/// Indexes `capture` into the new `folder` and names it in `pass0.meta`.
fn scan(
    capture: &Path,
    dir: &Path,
    folder: &Path,
    stamp: &FileStamp,
    progress: &Pass0Progress,
    worker: Option<&Path>,
) -> io::Result<Pass0Result> {
    let is_cancel = |e: &io::Error| e.kind() == io::ErrorKind::Interrupted;
    let copy = folder.join(DECOMPRESSED);
    let unpacked = match compression(capture)? {
        Some(kind) => Some(decompress(capture, kind, &copy, progress)?),
        None => None,
    };
    let source = if unpacked.is_some() { &copy } else { capture };
    // The compressed data itself is damaged, or in a variant only libwiretap reads.
    let bad_copy = unpacked.as_ref().and_then(|(_, e)| e.clone());
    let own = match (&bad_copy, worker) {
        (Some(why), Some(_)) => Err(io::Error::new(io::ErrorKind::InvalidData, why.clone())),
        _ => pass0::run(source, folder, progress).map(|mut r| {
            r.damage = r.damage.or(bad_copy.clone());
            r
        }),
    };
    let result = match (own, worker) {
        (Ok(r), None) => r,
        (Ok(r), Some(_)) if r.damage.is_none() => r,
        (Err(e), _) if is_cancel(&e) => return Err(e),
        // Another format, or damage: libwiretap decides which packets there are, as it does
        // for the dissection. It reads the original (compressed or not) itself.
        (own, Some(worker)) => {
            let at = folder.join("wiretap");
            let hash = own.as_ref().ok().filter(|_| unpacked.is_none());
            match crate::wiretap_index::run(worker, capture, &at, progress, hash.map(|r| r.blake3))
            {
                Ok(mut r) => {
                    // The rows shown so far were Pass 0's: replace the files only now.
                    for (f, p) in [
                        ("frames.idx", &mut r.frames_idx_path),
                        ("sections.idx", &mut r.sections_idx_path),
                    ] {
                        let to = folder.join(f);
                        std::fs::rename(at.join(f), &to)?;
                        *p = to;
                    }
                    r
                }
                Err(e) if is_cancel(&e) => return Err(e),
                // The worker couldn't start: what Pass 0 found is better than nothing.
                Err(e) if e.kind() != io::ErrorKind::InvalidData => own.map_err(|_| e)?,
                Err(e) => return Err(e),
            }
        }
        (Err(e), None) => return Err(e),
    };
    let from_copy = result.capture_path == copy;
    if !from_copy {
        let _ = std::fs::remove_file(&copy);
    }
    let _ = std::fs::remove_dir(folder.join("wiretap"));
    // The file must not have changed underneath the scan, or the stamp would lie.
    if file_stamp(capture)? != *stamp {
        return Err(io::Error::other(
            "capture changed during Pass 0; reopen to rescan",
        ));
    }
    std::fs::File::open(&result.frames_idx_path)?.sync_all()?;
    std::fs::File::open(&result.sections_idx_path)?.sync_all()?;
    let name = folder.file_name().unwrap_or_default().to_string_lossy();
    // Written aside under a name of its own, then renamed over the old record.
    let tmp = folder.join("pass0.meta.tmp");
    {
        let mut f = std::fs::File::create(&tmp)?;
        f.write_all(render_meta(stamp, &result).as_bytes())?;
        writeln!(f, "folder={name}\nsum={}", index_sum(folder)?)?;
        if let Some((n, _)) = unpacked.filter(|_| from_copy) {
            writeln!(f, "decompressed={n}")?;
        }
        if let Some(d) = &result.damage {
            writeln!(f, "damage={}", d.replace(['\n', '\r'], " "))?;
        }
        f.sync_all()?;
    }
    std::fs::rename(&tmp, dir.join("pass0.meta"))?;
    Ok(result)
}
