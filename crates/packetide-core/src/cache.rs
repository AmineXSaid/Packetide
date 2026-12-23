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

fn decoder<'a>(
    kind: Compression,
    input: impl io::BufRead + 'a,
) -> Result<Box<dyn io::Read + 'a>, String> {
    Ok(match kind {
        Compression::Gzip => Box::new(flate2::read::MultiGzDecoder::new(input)),
        Compression::Zstd => {
            Box::new(ruzstd::decoding::StreamingDecoder::new(input).map_err(|e| e.to_string())?)
        }
        Compression::Lz4 => Box::new(lz4_flex::frame::FrameDecoder::new(input)),
    })
}

/// Whether what `capture` unpacks to begins like a pcap or pcapng file. Anything else is the
/// worker's to read, which unpacks as it goes: no need to write it all out first.
fn holds_a_capture(capture: &Path, kind: Compression) -> io::Result<bool> {
    use crate::pcapng::{PCAP_MAGIC_NS_BE, PCAP_MAGIC_NS_LE, PCAP_MAGIC_US_BE, PCAP_MAGIC_US_LE};
    use std::io::Read;
    let input = io::BufReader::new(std::fs::File::open(capture)?);
    let mut m = [0u8; 4];
    let read = decoder(kind, input).is_ok_and(|mut d| d.read_exact(&mut m).is_ok());
    Ok(read
        && [
            [0x0A, 0x0D, 0x0D, 0x0A],
            PCAP_MAGIC_US_LE,
            PCAP_MAGIC_US_BE,
            PCAP_MAGIC_NS_LE,
            PCAP_MAGIC_NS_BE,
        ]
        .contains(&m))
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
    let mut dec = match decoder(kind, input) {
        Ok(d) => d,
        Err(e) => {
            std::fs::File::create(out)?;
            return Ok((0, Some(e)));
        }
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
    replace_file(&tmp, out)?;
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

const CHANGED: &str = "the file changed while it was being read; reload it once it is complete";

/// Another program wrote to the capture while [`open_or_scan_with`] read it.
pub fn is_changed(e: &io::Error) -> bool {
    e.get_ref().is_some_and(|e| e.to_string() == CHANGED)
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
        BY_HANDLE_FILE_INFORMATION, FILE_BASIC_INFO, FILE_ID_INFO, FileBasicInfo, FileIdInfo,
        GetFileInformationByHandle, GetFileInformationByHandleEx,
    };
    let f = std::fs::File::open(path)?;
    let h = f.as_raw_handle() as windows_sys::Win32::Foundation::HANDLE;
    let mut id: FILE_ID_INFO = unsafe { std::mem::zeroed() };
    let mut old: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    let mut basic: FILE_BASIC_INFO = unsafe { std::mem::zeroed() };
    unsafe {
        // FAT32, exFAT and some network shares have no 128-bit ids: the older 64-bit one, or
        // none at all, and then the size and the times must do.
        if GetFileInformationByHandleEx(
            h,
            FileIdInfo,
            &mut id as *mut _ as _,
            size_of::<FILE_ID_INFO>() as u32,
        ) == 0
            && GetFileInformationByHandle(h, &mut old) != 0
        {
            id.VolumeSerialNumber = old.dwVolumeSerialNumber.into();
            let index = u64::from(old.nFileIndexHigh) << 32 | u64::from(old.nFileIndexLow);
            id.FileId.Identifier = u128::from(index).to_le_bytes();
        }
        if GetFileInformationByHandleEx(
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

/// Another window removed a folder while we were making it or a file in it: it is missing,
/// or was there a moment ago and isn't a folder now. Windows says "access denied" (5) or
/// "delete pending" (303) until its last handle is closed.
pub fn removed_meanwhile(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::NotFound | io::ErrorKind::AlreadyExists
    ) || cfg!(windows) && matches!(e.raw_os_error(), Some(5 | 303))
}

/// Renames `from` over `to`. Windows refuses while anyone has `to` open in a way that
/// doesn't allow it (another window reading it, a virus scanner), which passes in a moment.
pub fn replace_file(from: impl AsRef<Path>, to: impl AsRef<Path>) -> io::Result<()> {
    let started = Instant::now();
    loop {
        match std::fs::rename(&from, &to) {
            // Access denied, or a sharing violation.
            Err(e)
                if cfg!(windows)
                    && matches!(e.raw_os_error(), Some(5 | 32))
                    && started.elapsed().as_secs() < 2 =>
            {
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            r => return r,
        }
    }
}

const FOLDER_PREFIX: &str = "index_";

/// Creates an index folder of its own in `dir` and locks it: two windows that open the same
/// new file at once each write their own files, and `pass0.meta` names the finished ones.
fn new_index_folder(dir: &Path) -> io::Result<(PathBuf, std::fs::File)> {
    static N: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    let mut why = io::Error::other("no index folder could be created");
    for _ in 0..100 {
        let t = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let folder = dir.join(format!("{FOLDER_PREFIX}{t:x}_{}_{n}", std::process::id()));
        std::fs::create_dir_all(&folder)?;
        // Another window tidying up may take it before it is locked.
        let made = std::fs::File::create(folder.join("lock")).and_then(|_| hold_folder(&folder));
        match made {
            Ok(Some(hold)) => return Ok((folder, hold)),
            Ok(None) => {}
            Err(e) if removed_meanwhile(&e) => why = e,
            Err(e) => return Err(e),
        }
    }
    Err(why)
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

/// How many packets the finished index in `dir` holds, if it is for `capture` as it is now.
pub fn recorded_frames(capture: &Path, dir: &Path) -> Option<u64> {
    let meta = std::fs::read_to_string(dir.join("pass0.meta")).ok()?;
    parse_meta(&meta, &file_stamp(capture).ok()?).map(|(n, _, _)| n)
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
    let foreign = value("foreign").is_some();
    // Indexed without a worker though it is damaged or unusual: with one the index follows
    // libwiretap's.
    if (damage.is_some() || foreign) && format != CaptureFormat::Unknown && have_worker {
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
            foreign,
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

    index(capture, dir, &stamp, progress, worker, false)
}

/// Indexes `capture` again, through `worker` alone: the dissection found other packets in it
/// than Pass 0 did (damage Pass 0 doesn't notice), and the list must be the dissection's.
/// `InvalidData`: libwiretap refuses the file.
pub fn reindex(
    capture: &Path,
    dir: &Path,
    progress: &Pass0Progress,
    worker: &Path,
) -> io::Result<Opened> {
    index(
        capture,
        dir,
        &file_stamp(capture)?,
        progress,
        Some(worker),
        true,
    )
}

fn index(
    capture: &Path,
    dir: &Path,
    stamp: &FileStamp,
    progress: &Pass0Progress,
    worker: Option<&Path>,
    by_worker: bool,
) -> io::Result<Opened> {
    std::fs::create_dir_all(dir).map_err(|e| {
        let what = format!("the cache folder {} can't be created: {e}", dir.display());
        io::Error::new(e.kind(), what)
    })?;
    let (folder, hold) = new_index_folder(dir)?;
    let r = scan(capture, dir, &folder, stamp, progress, worker, by_worker);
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

fn unchanged(capture: &Path, stamp: &FileStamp) -> io::Result<()> {
    if file_stamp(capture)? == *stamp {
        return Ok(());
    }
    Err(io::Error::other(CHANGED))
}

/// Indexes `capture` into the new `folder` and names it in `pass0.meta`.
fn scan(
    capture: &Path,
    dir: &Path,
    folder: &Path,
    stamp: &FileStamp,
    progress: &Pass0Progress,
    worker: Option<&Path>,
    by_worker: bool,
) -> io::Result<Pass0Result> {
    let is_cancel = |e: &io::Error| e.kind() == io::ErrorKind::Interrupted;
    let copy = folder.join(DECOMPRESSED);
    let packed = compression(capture)?;
    // Nothing for Pass 0 to do: the worker reads the file, packed or not.
    let by_worker = by_worker
        || match packed {
            Some(kind) if worker.is_some() => !holds_a_capture(capture, kind)?,
            _ => false,
        };
    let unpacked = match packed {
        Some(kind) if !by_worker => Some(decompress(capture, kind, &copy, progress)?),
        _ => None,
    };
    let source = if unpacked.is_some() { &copy } else { capture };
    // The compressed data itself is damaged, or in a variant only libwiretap reads.
    let bad_copy = unpacked.as_ref().and_then(|(_, e)| e.clone());
    let own = match (&bad_copy, worker) {
        _ if by_worker => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "not a format this app reads by itself",
        )),
        (Some(why), Some(_)) => Err(io::Error::new(io::ErrorKind::InvalidData, why.clone())),
        _ => pass0::run(source, folder, progress).map(|mut r| {
            r.damage = r.damage.or(bad_copy.clone());
            r
        }),
    };
    let result = match (own, worker) {
        (Ok(r), None) => r,
        (Ok(r), Some(_)) if r.damage.is_none() && !r.foreign => r,
        (Err(e), _) if is_cancel(&e) => return Err(e),
        // Another format, or damage: libwiretap decides which packets there are, as it does
        // for the dissection. It reads the original (compressed or not) itself.
        (own, Some(worker)) => {
            // Still being written: all of it is to be read again anyway.
            unchanged(capture, stamp)?;
            let at = folder.join("wiretap");
            let hash = match &own {
                Ok(r) if unpacked.is_none() => Some(r.blake3),
                // The hash an earlier index of the same file recorded.
                _ => std::fs::read_to_string(dir.join("pass0.meta"))
                    .ok()
                    .and_then(|m| parse_meta(&m, stamp))
                    .map(|(_, _, h)| h),
            };
            match crate::wiretap_index::run(worker, capture, &at, progress, hash) {
                Ok(mut r) => {
                    // The rows shown so far were Pass 0's: replace the files only now.
                    for (f, p) in [
                        ("frames.idx", &mut r.frames_idx_path),
                        ("sections.idx", &mut r.sections_idx_path),
                    ] {
                        let to = folder.join(f);
                        replace_file(at.join(f), &to)?;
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
    unchanged(capture, stamp)?;
    // Windows flushes only a file opened for writing.
    for p in [&result.frames_idx_path, &result.sections_idx_path] {
        std::fs::File::options().write(true).open(p)?.sync_all()?;
    }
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
        if result.foreign {
            writeln!(f, "foreign=1")?;
        }
        f.sync_all()?;
    }
    replace_file(&tmp, dir.join("pass0.meta"))?;
    Ok(result)
}

/// Written to a capture's folder each time it is opened, so that [`prune`] knows which were
/// used last.
const USED: &str = "used";
/// Folders used more recently than this are left alone: an open that is just beginning
/// hasn't locked its files yet.
const RECENT: std::time::Duration = std::time::Duration::from_secs(600);

/// Notes that the folder of a capture is being used.
pub fn mark_used(dir: &Path) {
    let _ = std::fs::create_dir_all(dir);
    let _ = std::fs::write(dir.join(USED), b"");
}

fn size_of_tree(dir: &Path) -> u64 {
    let entries = std::fs::read_dir(dir).into_iter().flatten().flatten();
    entries
        .map(|e| match e.metadata() {
            Ok(m) if m.is_dir() => size_of_tree(&e.path()),
            Ok(m) => m.len(),
            Err(_) => 0,
        })
        .sum()
}

/// How long ago `dir` was used last.
fn idle(dir: &Path) -> std::time::Duration {
    [dir.join(USED), dir.join("pass0.meta"), dir.to_path_buf()]
        .iter()
        .find_map(|p| std::fs::metadata(p).ok()?.modified().ok())
        .and_then(|t| t.elapsed().ok())
        .unwrap_or_default()
}

/// Locks every index and session folder in `dir`; None if one is in use.
fn lock_all(dir: &Path) -> Option<Vec<std::fs::File>> {
    let mut held = Vec::new();
    for e in std::fs::read_dir(dir).ok()?.flatten() {
        if let Ok(f) = std::fs::File::open(e.path().join("lock")) {
            f.try_lock().ok()?;
            held.push(f);
        }
    }
    Some(held)
}

/// Keeps the cache at `root` under `limit` bytes: removes the folders of the captures opened
/// longest ago (what is in them is made again when the capture is opened), and what is left
/// of live captures' dissections. The live captures themselves are never touched: they may be
/// the only copy. Best effort; folders in use stay.
pub fn prune(root: &Path, limit: u64) {
    prune_older(root, limit, RECENT)
}

fn prune_older(root: &Path, limit: u64, recent: std::time::Duration) {
    let folders = |d: &Path| -> Vec<PathBuf> {
        let entries = std::fs::read_dir(d).into_iter().flatten().flatten();
        entries
            .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
            .map(|e| e.path())
            .collect()
    };
    // A live capture is opened again as any other file, with a folder of its own.
    for dir in folders(&root.join("live")) {
        if idle(&dir) < recent {
            continue;
        }
        let Some(held) = lock_all(&dir) else { continue };
        // Windows won't delete an open file.
        #[cfg(windows)]
        drop(held);
        for e in std::fs::read_dir(&dir).into_iter().flatten().flatten() {
            let p = e.path();
            let name = e.file_name();
            let name = name.to_string_lossy();
            if name.starts_with("session_") {
                let _ = std::fs::remove_dir_all(&p);
            } else if ["frames.idx", "sections.idx", "session", USED].contains(&&*name) {
                let _ = std::fs::remove_file(&p);
            }
        }
        // Goes only if it is empty: a capture that never got a file.
        let _ = std::fs::remove_dir(&dir);
        #[cfg(not(windows))]
        drop(held);
    }
    let mut dirs: Vec<(std::time::Duration, u64, PathBuf)> = folders(root)
        .into_iter()
        .filter(|d| {
            // Only folders named as index_dir_for names them.
            let n = d.file_name().unwrap_or_default().to_string_lossy();
            n.len() == 20 && n.bytes().all(|b| b.is_ascii_hexdigit())
        })
        .map(|d| (idle(&d), size_of_tree(&d), d))
        .collect();
    let mut total: u64 = dirs.iter().map(|d| d.1).sum();
    dirs.sort_by_key(|d| std::cmp::Reverse(d.0));
    for (age, size, dir) in dirs {
        if total <= limit || age < recent {
            break;
        }
        let Some(held) = lock_all(&dir) else { continue };
        #[cfg(windows)]
        drop(held);
        if std::fs::remove_dir_all(&dir).is_ok() {
            total -= size;
        }
        #[cfg(not(windows))]
        drop(held);
    }
}

#[cfg(test)]
mod prune_tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn the_oldest_folders_go_and_captures_stay() {
        let root = std::env::temp_dir().join(format!("pi-prune-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let dir = |c: char| root.join(c.to_string().repeat(20));
        for c in ['a', 'b', 'c', 'd'] {
            let i = dir(c).join("index_1");
            std::fs::create_dir_all(&i).unwrap();
            std::fs::write(i.join("lock"), b"").unwrap();
            std::fs::write(i.join("frames.idx"), [0; 1000]).unwrap();
            mark_used(&dir(c));
            std::thread::sleep(Duration::from_millis(20));
        }
        std::fs::create_dir_all(root.join("mine")).unwrap();
        let live = root.join("live").join("1");
        std::fs::create_dir_all(live.join("session_1")).unwrap();
        std::fs::write(live.join("capture-1.pcapng"), b"x").unwrap();
        std::fs::write(live.join("frames.idx"), b"x").unwrap();
        std::fs::create_dir_all(root.join("live").join("2")).unwrap();

        // Everything is recent: nothing goes.
        prune(&root, 0);
        assert!(dir('a').exists() && live.join("frames.idx").exists());

        // b is open.
        let hold = hold_folder(&dir('b').join("index_1")).unwrap().unwrap();
        prune_older(&root, 2500, Duration::ZERO);
        assert!(!dir('a').exists() && dir('b').exists());
        assert!(!dir('c').exists() && dir('d').exists());
        assert!(root.join("mine").exists());
        assert!(live.join("capture-1.pcapng").exists());
        assert!(!live.join("frames.idx").exists() && !live.join("session_1").exists());
        assert!(!root.join("live").join("2").exists());
        drop(hold);
        let _ = std::fs::remove_dir_all(&root);
    }
}
