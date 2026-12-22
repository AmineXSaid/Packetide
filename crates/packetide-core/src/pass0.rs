//! Pass 0: one linear scan of an offline capture that builds `sections.idx` + `frames.idx`
//! (via [`CaptureTailer`]) and the streaming BLAKE3 content hash used in the cache key.

use crate::pcapng::{CaptureFormat, CaptureTailer, SectionsIndexSnapshot};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

/// Live counters a UI can read at any time without blocking the scan.
///
/// `frames` is the committed `frames.idx` watermark: rows below it can be read while the
/// scan is still running.
#[derive(Debug, Default)]
pub struct Pass0Progress {
    pub total_bytes: AtomicU64,
    pub indexed_bytes: Arc<AtomicU64>,
    pub hashed_bytes: AtomicU64,
    pub frames: Arc<AtomicU64>,
    pub cancel: AtomicBool,
    /// Where the rows counted by `frames` are, once there can be any.
    pub files: std::sync::Mutex<Option<IndexFiles>>,
}

/// The files behind a capture's rows.
#[derive(Debug, Clone)]
pub struct IndexFiles {
    pub frames_idx: PathBuf,
    /// Packet bytes are read from here: the capture, or its decompressed copy.
    pub source: PathBuf,
}

#[derive(Debug, Clone)]
pub struct Pass0Result {
    pub capture_path: PathBuf,
    pub sections_idx_path: PathBuf,
    pub frames_idx_path: PathBuf,
    pub file_len: u64,
    pub frames: u64,
    pub format: CaptureFormat,
    pub sections: SectionsIndexSnapshot,
    pub blake3: [u8; 32],
    /// The file is damaged from here on: `frames` are the good ones before it.
    pub damage: Option<String>,
    /// See [`CaptureTailer::is_foreign`].
    pub foreign: bool,
    pub elapsed: Duration,
}

pub const HASH_CHUNK: usize = 8 * 1024 * 1024;

fn cancelled() -> io::Error {
    io::Error::new(io::ErrorKind::Interrupted, "pass 0 cancelled")
}

/// How far the sequential reader may run ahead of the indexer. Bounded so the indexer's
/// reads stay in the OS cache and the file is pulled from disk only once.
pub const MAX_READ_LEAD: u64 = 64 * 1024 * 1024;

/// Streams the whole file through BLAKE3 with an 8 MB double buffer (reader thread + hasher).
pub fn hash_file(path: &Path, progress: &Pass0Progress) -> io::Result<[u8; 32]> {
    hash_paced(path, progress, HASH_CHUNK, &Pacing::default())
}

/// Coordination between the sequential reader and the indexer.
#[derive(Default)]
struct Pacing {
    /// Bytes the reader has pulled from the file (the indexer may look at this many).
    read: Arc<AtomicU64>,
    /// Set by the indexer when it is waiting for `read` to grow.
    indexer_starved: AtomicBool,
    /// Set when the reader stopped on an error: `read` will never grow again.
    reader_failed: AtomicBool,
    /// Set when the indexer failed: the reader and hasher stop. (Not `progress.cancel`,
    /// which is the user's, and which a caller trying something else next would inherit.)
    indexer_failed: AtomicBool,
    /// Indexer position to pace against, or `None` to read freely.
    indexed: Option<Arc<AtomicU64>>,
    max_lead: u64,
    /// The file's size at the start: what a program still writing it adds is not waited for.
    limit: Option<u64>,
}

fn hash_paced(
    path: &Path,
    progress: &Pass0Progress,
    chunk: usize,
    pacing: &Pacing,
) -> io::Result<[u8; 32]> {
    use std::io::Read;
    let (tx_full, rx_full) = std::sync::mpsc::sync_channel::<(Vec<u8>, usize)>(1);
    let (tx_empty, rx_empty) = std::sync::mpsc::sync_channel::<Vec<u8>>(2);
    tx_empty.send(vec![0u8; chunk]).unwrap();
    tx_empty.send(vec![0u8; chunk]).unwrap();
    std::thread::scope(|s| {
        let reader = s.spawn(move || -> io::Result<()> {
            let r = read_all(path, progress, pacing, &rx_empty, &tx_full);
            if r.is_err() {
                // Release an indexer waiting for bytes that will never come.
                pacing.reader_failed.store(true, Ordering::Release);
            }
            r
        });
        fn read_all(
            path: &Path,
            progress: &Pass0Progress,
            pacing: &Pacing,
            rx_empty: &std::sync::mpsc::Receiver<Vec<u8>>,
            tx_full: &std::sync::mpsc::SyncSender<(Vec<u8>, usize)>,
        ) -> io::Result<()> {
            // Opened on this thread so the Linux idle I/O class applies to it.
            let mut file = crate::positional_io::open_sequential_low(path)?;
            let mut total = 0u64;
            while let Ok(mut buf) = rx_empty.recv() {
                if let Some(indexed) = &pacing.indexed {
                    while total.saturating_sub(indexed.load(Ordering::Acquire)) > pacing.max_lead
                        && !pacing.indexer_starved.load(Ordering::Acquire)
                        && !progress.cancel.load(Ordering::Relaxed)
                        && !pacing.indexer_failed.load(Ordering::Relaxed)
                    {
                        std::thread::sleep(Duration::from_micros(200));
                    }
                }
                let mut n = 0;
                while n < buf.len() {
                    match file.read(&mut buf[n..]) {
                        Ok(0) => break,
                        Ok(k) => n += k,
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                        Err(e) => return Err(e),
                    }
                }
                total += n as u64;
                pacing.read.store(total, Ordering::Release);
                let eof = n < buf.len() || pacing.limit.is_some_and(|l| total >= l);
                if tx_full.send((buf, n)).is_err() || eof {
                    break;
                }
            }
            // Let a waiting indexer see the true end of file.
            pacing.read.store(u64::MAX, Ordering::Release);
            Ok(())
        }
        let mut hasher = blake3::Hasher::new();
        while let Ok((buf, n)) = rx_full.recv() {
            if progress.cancel.load(Ordering::Relaxed)
                || pacing.indexer_failed.load(Ordering::Relaxed)
            {
                break;
            }
            hasher.update(&buf[..n]);
            progress.hashed_bytes.fetch_add(n as u64, Ordering::Relaxed);
            let _ = tx_empty.send(buf);
        }
        drop(tx_empty);
        drop(rx_full);
        reader.join().expect("pass 0 reader panicked")?;
        if progress.cancel.load(Ordering::Relaxed) {
            return Err(cancelled());
        }
        Ok(*hasher.finalize().as_bytes())
    })
}

/// Runs Pass 0 over `capture`, writing `sections.idx` / `frames.idx` into `index_dir`.
///
/// The file is read from disk once: a sequential, low-priority reader feeds BLAKE3 in 8 MB
/// buffers, and the indexer only parses bytes that reader has already pulled into the OS
/// cache, never more than [`MAX_READ_LEAD`] behind it.
pub fn run(capture: &Path, index_dir: &Path, progress: &Pass0Progress) -> io::Result<Pass0Result> {
    run_with(capture, index_dir, progress, HASH_CHUNK, MAX_READ_LEAD)
}

/// `e` is damage inside a capture whose start was fine, not a file of another kind.
fn is_damage(tailer: &CaptureTailer, e: &io::Error) -> bool {
    e.kind() == io::ErrorKind::InvalidData && tailer.has_section()
}

pub(crate) fn run_with(
    capture: &Path,
    index_dir: &Path,
    progress: &Pass0Progress,
    chunk: usize,
    max_lead: u64,
) -> io::Result<Pass0Result> {
    let started = Instant::now();
    std::fs::create_dir_all(index_dir)?;
    let sections_idx_path = index_dir.join("sections.idx");
    let frames_idx_path = index_dir.join("frames.idx");
    let file_len = std::fs::metadata(capture)?.len();
    progress.total_bytes.store(file_len, Ordering::Relaxed);
    let pacing = Pacing {
        read: Arc::new(AtomicU64::new(0)),
        indexer_starved: AtomicBool::new(false),
        reader_failed: AtomicBool::new(false),
        indexer_failed: AtomicBool::new(false),
        indexed: Some(Arc::clone(&progress.indexed_bytes)),
        max_lead,
        limit: Some(file_len),
    };
    progress.indexed_bytes.store(0, Ordering::Release);

    let (index, hash) = std::thread::scope(|s| {
        let hasher = s.spawn(|| hash_paced(capture, progress, chunk, &pacing));
        let index = (|| -> io::Result<(CaptureTailer, u64, Option<String>)> {
            let reader = crate::positional_io::SlabCacheReader::open(capture)?
                .with_len_limit(Arc::clone(&pacing.read));
            let _ = reader.set_io_priority_low();
            let mut tailer =
                CaptureTailer::with_reader(Arc::new(reader), &sections_idx_path, &frames_idx_path)?;
            tailer.set_finished();
            progress.frames.store(0, Ordering::Release);
            *progress.files.lock().unwrap() = Some(IndexFiles {
                frames_idx: frames_idx_path.clone(),
                source: capture.to_path_buf(),
            });
            tailer.set_progress_counters(
                Arc::clone(&progress.frames),
                Arc::clone(&progress.indexed_bytes),
            );
            let mut damage = None;
            loop {
                if progress.cancel.load(Ordering::Relaxed) {
                    return Err(cancelled());
                }
                let seen = pacing.read.load(Ordering::Acquire);
                let stats = match tailer.poll() {
                    Ok(s) => s,
                    Err(e) if is_damage(&tailer, &e) => {
                        damage = Some(e.to_string());
                        break;
                    }
                    Err(e) => return Err(e),
                };
                progress
                    .indexed_bytes
                    .store(stats.cursor, Ordering::Release);
                if seen >= file_len {
                    // This poll could see the whole file; poll_final settles any partial tail.
                    break;
                }
                if stats.need_more_data {
                    // Starved: wait for the reader to pull more of the file in.
                    pacing.indexer_starved.store(true, Ordering::Release);
                    while pacing.read.load(Ordering::Acquire) == seen
                        && !progress.cancel.load(Ordering::Relaxed)
                    {
                        if pacing.reader_failed.load(Ordering::Acquire) {
                            // The reader's own error is what gets reported.
                            return Err(io::Error::other("capture read failed"));
                        }
                        std::thread::sleep(Duration::from_micros(200));
                    }
                    pacing.indexer_starved.store(false, Ordering::Release);
                }
            }
            if damage.is_none() {
                match tailer.poll_final() {
                    // Cut short in the middle of a packet (a capture stopped abruptly): the
                    // complete packets before it are indexed, as tshark shows them; Pass 1
                    // reports the cut.
                    Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => {}
                    Err(e) if is_damage(&tailer, &e) => damage = Some(e.to_string()),
                    r => {
                        r?;
                    }
                }
            }
            if damage.is_some() {
                // The frames before the damage are good. The rest is still read, for the hash.
                tailer.commit_parsed()?;
                pacing.indexer_starved.store(true, Ordering::Release);
            }
            let n = tailer.committed_count();
            progress
                .indexed_bytes
                .store(tailer.cursor(), Ordering::Relaxed);
            Ok((tailer, n, damage))
        })();
        // Done, one way or the other: the reader has nobody to keep pace with.
        pacing.indexer_starved.store(true, Ordering::Release);
        if index.is_err() {
            pacing.indexer_failed.store(true, Ordering::Relaxed);
        }
        (index, hasher.join().expect("hasher panicked"))
    });
    // A read error is the cause of anything the indexer then reports.
    let blake3 = match (&index, hash) {
        (Err(_), Err(e)) if pacing.reader_failed.load(Ordering::Acquire) => return Err(e),
        (_, h) => h,
    };
    let (tailer, frames, damage) = index?;
    let blake3 = blake3?;
    Ok(Pass0Result {
        capture_path: capture.to_path_buf(),
        sections_idx_path,
        frames_idx_path,
        file_len,
        frames,
        format: tailer.format(),
        sections: tailer.snapshot_sections(),
        blake3,
        damage,
        foreign: tailer.is_foreign(),
        elapsed: started.elapsed(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Little-endian pcapng: SHB, IDB, then EPBs of varying size (some larger than the lead).
    fn capture(frames: usize) -> Vec<u8> {
        let mut v = Vec::new();
        let block = |v: &mut Vec<u8>, kind: u32, body: &[u8]| {
            let len = 12 + body.len() as u32;
            v.extend_from_slice(&kind.to_le_bytes());
            v.extend_from_slice(&len.to_le_bytes());
            v.extend_from_slice(body);
            v.extend_from_slice(&len.to_le_bytes());
        };
        let mut shb = Vec::new();
        shb.extend_from_slice(&0x1A2B3C4Du32.to_le_bytes());
        shb.extend_from_slice(&1u16.to_le_bytes());
        shb.extend_from_slice(&0u16.to_le_bytes());
        shb.extend_from_slice(&(-1i64).to_le_bytes());
        block(&mut v, 0x0A0D0D0A, &shb);
        let mut idb = Vec::new();
        idb.extend_from_slice(&1u16.to_le_bytes());
        idb.extend_from_slice(&0u16.to_le_bytes());
        idb.extend_from_slice(&0u32.to_le_bytes());
        block(&mut v, 1, &idb);
        for i in 0..frames {
            let cap = if i % 97 == 0 { 20_000 } else { 60 + (i % 1400) };
            let pad = cap.div_ceil(4) * 4;
            let mut epb = Vec::new();
            epb.extend_from_slice(&0u32.to_le_bytes());
            epb.extend_from_slice(&0u32.to_le_bytes());
            epb.extend_from_slice(&(i as u32).to_le_bytes());
            epb.extend_from_slice(&(cap as u32).to_le_bytes());
            epb.extend_from_slice(&(cap as u32).to_le_bytes());
            epb.extend((0..pad).map(|b| (b ^ i) as u8));
            block(&mut v, 6, &epb);
        }
        v
    }

    #[test]
    fn paced_single_read_matches_reference_and_never_deadlocks() {
        let dir = std::env::temp_dir().join(format!("pi-pass0-paced-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let bytes = capture(3_000);
        let path = dir.join("c.pcapng");
        std::fs::write(&path, &bytes).unwrap();
        let reference = *blake3::hash(&bytes).as_bytes();

        // Tiny buffers and a lead smaller than the 20 KB blocks exercise the starvation path.
        for (chunk, lead) in [
            (4096usize, 8192u64),
            (65_536, 4096),
            (HASH_CHUNK, MAX_READ_LEAD),
        ] {
            let p = Pass0Progress::default();
            let r = run_with(
                &path,
                &dir.join(format!("idx-{chunk}-{lead}")),
                &p,
                chunk,
                lead,
            )
            .unwrap();
            assert_eq!(r.frames, 3_000, "chunk {chunk} lead {lead}");
            assert_eq!(r.blake3, reference, "chunk {chunk} lead {lead}");
            assert_eq!(p.hashed_bytes.load(Ordering::Relaxed), bytes.len() as u64);
            assert_eq!(p.indexed_bytes.load(Ordering::Relaxed), bytes.len() as u64);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A read error (here: the path is a folder) ends Pass 0 with that error, not a hang.
    #[cfg(unix)]
    #[test]
    fn a_growing_file_is_read_to_where_it_ended() {
        use std::io::Write;
        let dir = std::env::temp_dir().join(format!("pi-pass0-grow-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("c.pcapng");
        let bytes = capture(3_000);
        std::fs::write(&path, &bytes).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let (p, s) = (path.clone(), Arc::clone(&stop));
        let writer = std::thread::spawn(move || {
            let mut f = std::fs::OpenOptions::new().append(true).open(p).unwrap();
            while !s.load(Ordering::Relaxed) {
                f.write_all(&[0; 65_536]).unwrap();
                std::thread::sleep(Duration::from_millis(1));
            }
        });
        let (tx, rx) = std::sync::mpsc::channel();
        let (p, d) = (path.clone(), dir.clone());
        std::thread::spawn(move || {
            let r = run_with(&p, &d.join("idx"), &Pass0Progress::default(), 4096, 8192);
            let _ = tx.send(r.map(|r| r.frames));
        });
        let r = rx.recv_timeout(Duration::from_secs(20));
        stop.store(true, Ordering::Relaxed);
        writer.join().unwrap();
        assert_eq!(r.expect("Pass 0 hung on a growing file").unwrap(), 3_000);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_read_error_fails_instead_of_hanging() {
        let dir = std::env::temp_dir().join(format!("pi-pass0-eio-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("not-a-file")).unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        let d = dir.clone();
        std::thread::spawn(move || {
            let p = Pass0Progress::default();
            let _ = tx.send(run(&d.join("not-a-file"), &d.join("idx"), &p).map(|r| r.frames));
        });
        let r = rx
            .recv_timeout(Duration::from_secs(20))
            .expect("Pass 0 hung on a read error");
        assert!(r.is_err(), "{r:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
