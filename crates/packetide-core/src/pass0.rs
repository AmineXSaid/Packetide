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
    pub elapsed: Duration,
}

pub const HASH_CHUNK: usize = 8 * 1024 * 1024;

fn cancelled() -> io::Error {
    io::Error::new(io::ErrorKind::Interrupted, "pass 0 cancelled")
}

/// Streams the whole file through BLAKE3 with an 8 MB double buffer (reader thread + hasher).
pub fn hash_file(path: &Path, progress: &Pass0Progress) -> io::Result<[u8; 32]> {
    use std::io::Read;
    let mut file = std::fs::File::open(path)?;
    let (tx_full, rx_full) = std::sync::mpsc::sync_channel::<(Vec<u8>, usize)>(1);
    let (tx_empty, rx_empty) = std::sync::mpsc::sync_channel::<Vec<u8>>(2);
    tx_empty.send(vec![0u8; HASH_CHUNK]).unwrap();
    tx_empty.send(vec![0u8; HASH_CHUNK]).unwrap();
    std::thread::scope(|s| {
        let reader = s.spawn(move || -> io::Result<()> {
            while let Ok(mut buf) = rx_empty.recv() {
                let mut n = 0;
                while n < buf.len() {
                    match file.read(&mut buf[n..]) {
                        Ok(0) => break,
                        Ok(k) => n += k,
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                        Err(e) => return Err(e),
                    }
                }
                let eof = n < buf.len();
                if tx_full.send((buf, n)).is_err() || eof {
                    break;
                }
            }
            Ok(())
        });
        let mut hasher = blake3::Hasher::new();
        while let Ok((buf, n)) = rx_full.recv() {
            if progress.cancel.load(Ordering::Relaxed) {
                break;
            }
            hasher.update(&buf[..n]);
            progress.hashed_bytes.fetch_add(n as u64, Ordering::Relaxed);
            let _ = tx_empty.send(buf);
        }
        drop(tx_empty);
        reader.join().expect("hash reader panicked")?;
        if progress.cancel.load(Ordering::Relaxed) {
            return Err(cancelled());
        }
        Ok(*hasher.finalize().as_bytes())
    })
}

/// Runs Pass 0 over `capture`, writing `sections.idx` / `frames.idx` into `index_dir`.
pub fn run(capture: &Path, index_dir: &Path, progress: &Pass0Progress) -> io::Result<Pass0Result> {
    let started = Instant::now();
    std::fs::create_dir_all(index_dir)?;
    let sections_idx_path = index_dir.join("sections.idx");
    let frames_idx_path = index_dir.join("frames.idx");
    let file_len = std::fs::metadata(capture)?.len();
    progress.total_bytes.store(file_len, Ordering::Relaxed);

    let (index, hash) = std::thread::scope(|s| {
        let hasher = s.spawn(|| hash_file(capture, progress));
        let index = (|| -> io::Result<(CaptureTailer, u64)> {
            let mut tailer = CaptureTailer::open(capture, &sections_idx_path, &frames_idx_path)?;
            let _ = tailer.slab_reader().set_io_priority_low();
            progress.frames.store(0, Ordering::Release);
            tailer.set_progress_counters(
                Arc::clone(&progress.frames),
                Arc::clone(&progress.indexed_bytes),
            );
            loop {
                if progress.cancel.load(Ordering::Relaxed) {
                    return Err(cancelled());
                }
                let stats = tailer.poll()?;
                progress.indexed_bytes.store(stats.cursor, Ordering::Relaxed);
                if stats.need_more_data || stats.cursor >= file_len {
                    break;
                }
            }
            tailer.poll_final()?;
            let n = tailer.committed_count();
            progress.indexed_bytes.store(tailer.cursor(), Ordering::Relaxed);
            Ok((tailer, n))
        })();
        if index.is_err() {
            progress.cancel.store(true, Ordering::Relaxed);
        }
        (index, hasher.join().expect("hasher panicked"))
    });
    let (tailer, frames) = index?;
    let blake3 = hash?;
    Ok(Pass0Result {
        capture_path: capture.to_path_buf(),
        sections_idx_path,
        frames_idx_path,
        file_len,
        frames,
        format: tailer.format(),
        sections: tailer.snapshot_sections(),
        blake3,
        elapsed: started.elapsed(),
    })
}
