//! The UI's view of one open capture.
//!
//! Nothing here does file I/O on the UI thread. Rows come from `frames.idx` in blocks of
//! [`BLOCK_ROWS`] loaded by a background thread; the UI asks for blocks while painting and is
//! woken through an async channel when they land. Rows below the committed watermark
//! (`frames`) are always valid, even while Pass 0 or a live capture is still writing.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use packetide_capture::dumpcap::{
    DumpcapController, DumpcapSpawnConfig, SyncPipeMessage, dumpcap_too_old,
};
use packetide_core::cache::{self, Opened};
use packetide_core::frames::FrameIndex;
use packetide_core::pass0::{IndexFiles, Pass0Progress};
use packetide_core::pcapng::CaptureTailer;
use packetide_core::pcapng::{
    FrameBlockKind, FrameIndexEntry, InterfaceRecord, SectionsIndexSnapshot,
};
use packetide_core::positional_io::PositionalReader;
use packetide_core::reltime::RelTime;

use packetide_engine::Pass1State;

use crate::dissect::{self, Dissection};

pub const BLOCK_ROWS: u64 = 4096;
/// 96 blocks x 4096 rows x 32 B = 12 MiB of row metadata at most.
const MAX_BLOCKS: usize = 96;

/// One loaded block of index entries. `entries.len()` can be short at the live tail.
pub struct Block {
    pub entries: Vec<FrameIndexEntry>,
}

/// Blocks kept by when they were last on screen. What the last two frames painted is never
/// dropped, however many blocks a sparse filter spreads its rows over: dropping it would leave
/// blank rows and load them again for ever.
pub struct BlockCache<T> {
    blocks: HashMap<u64, (Arc<T>, u64)>,
    now: u64,
    max: usize,
}

impl<T> BlockCache<T> {
    pub fn new(max: usize) -> Self {
        Self {
            blocks: HashMap::new(),
            now: 0,
            max,
        }
    }

    /// Another frame is being painted.
    pub fn next_frame(&mut self) {
        self.now += 1;
    }

    pub fn get(&mut self, k: u64) -> Option<Arc<T>> {
        let (b, used) = self.blocks.get_mut(&k)?;
        *used = self.now;
        Some(Arc::clone(b))
    }

    pub fn insert(&mut self, k: u64, b: Arc<T>) {
        self.blocks.insert(k, (b, self.now));
        while self.blocks.len() > self.max {
            let Some((&old, _)) = self
                .blocks
                .iter()
                .filter(|(_, (_, used))| used + 1 < self.now)
                .min_by_key(|(_, (_, used))| *used)
            else {
                return;
            };
            self.blocks.remove(&old);
        }
    }

    pub fn clear(&mut self) {
        self.blocks.clear();
    }
}

struct BlockTable {
    blocks: BlockCache<Block>,
    pending: HashSet<u64>,
    /// Blocks whose last read failed, with the committed frame count at that time. They are
    /// not asked for again until more frames are committed, so a bad read can't loop.
    failed: HashMap<u64, u64>,
    /// The most recent row-load failure, shown in the status bar.
    last_error: Option<String>,
    /// Bumped when blocks read before are of no use.
    epoch: u64,
}

impl Default for BlockTable {
    fn default() -> Self {
        Self {
            blocks: BlockCache::new(MAX_BLOCKS),
            pending: HashSet::new(),
            failed: HashMap::new(),
            last_error: None,
            epoch: 0,
        }
    }
}

enum LoaderMsg {
    Block(u64),
}

/// Shared between the UI and the loader thread.
struct Shared {
    table: Mutex<BlockTable>,
    frames: Arc<AtomicU64>,
    /// Pass 0 says where the rows and the packet bytes are.
    progress: Arc<Pass0Progress>,
    index: Mutex<Option<Arc<FrameIndex>>>,
    /// Keeps the index folder while the capture is open.
    hold: Mutex<Option<std::fs::File>>,
}

impl Shared {
    fn files(&self) -> std::io::Result<IndexFiles> {
        self.progress.files.lock().unwrap().clone().ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "the capture isn't indexed yet",
            )
        })
    }

    fn index(&self) -> std::io::Result<Arc<FrameIndex>> {
        let mut g = self.index.lock().unwrap();
        if g.is_none() {
            *g = Some(Arc::new(FrameIndex::open(&self.files()?.frames_idx)?));
        }
        Ok(g.clone().unwrap())
    }
}

#[derive(Clone)]
pub struct LiveInfo {
    pub iface: String,
    /// dumpcap's interface name, for restarting the capture elevated.
    pub iface_name: String,
    stop: Arc<AtomicBool>,
    pub drops: Arc<AtomicU64>,
    /// Set when Npcap refused the capture because it is installed in admin-only mode.
    pub admin_only: Arc<AtomicBool>,
}

/// What Pass 0 / open produced once it finishes.
pub enum OpenState {
    Indexing,
    #[allow(dead_code)] // shown by the status bar once timings are surfaced
    Ready {
        reused: bool,
        elapsed_ms: u128,
    },
    Failed(String),
    /// Another program was still writing the file.
    Changed,
    Cancelled,
}

pub struct Capture {
    pub path: PathBuf,
    pub file_len: u64,
    pub progress: Arc<Pass0Progress>,
    pub state: Arc<Mutex<OpenState>>,
    pub sections: Arc<Mutex<SectionsIndexSnapshot>>,
    shared: Arc<Shared>,
    tx: mpsc::Sender<LoaderMsg>,
    /// Opened on first use: a live capture file may not exist yet.
    bytes: Mutex<Option<Arc<PositionalReader>>>,
    /// False for a format only libwiretap reads: its packet bytes come from the worker.
    raw_bytes: Arc<AtomicBool>,
    pub live: Option<LiveInfo>,
    /// The first time in the file, which the Time column counts from.
    first_ts: Mutex<FirstTime>,
    /// The file is damaged after the packets listed.
    pub damage: Arc<Mutex<Option<String>>>,
    done_flag: Arc<AtomicBool>,
    /// Pass 1 and everything the worker answers; None until started (live: once the file
    /// exists) or if there is no worker.
    dissect: Arc<Mutex<Option<Arc<Dissection>>>>,
    /// Why there is no dissection, for the status bar.
    pub dissect_error: Arc<Mutex<Option<String>>>,
}

#[derive(Default)]
struct FirstTime {
    at: Option<(i64, u32)>,
    /// Frames before this one have no time.
    searched: u64,
}

/// `p` without Windows' `\\\\?\\` prefix, which canonical paths have there and neither Explorer
/// nor people expect. Paths too long to go without it keep it.
pub fn plain_path(p: PathBuf) -> PathBuf {
    let Some(rest) = p.to_str().and_then(|s| s.strip_prefix(r"\\?\")) else {
        return p;
    };
    let plain = match rest.strip_prefix(r"UNC\") {
        Some(share) => format!(r"\\{share}"),
        None if rest.as_bytes().get(1) == Some(&b':') => rest.to_string(),
        None => return p,
    };
    if plain.len() < 260 { plain.into() } else { p }
}

/// Why the capture ended, when dumpcap wasn't asked to stop or couldn't start: its exit
/// status, and what it printed if anything.
fn exit_failure(status: Option<i64>, asked: bool, printed: &str) -> Option<String> {
    match status {
        Some(0) => return None,
        // Killed or given up on after it was asked to stop: what it wrote is kept.
        None | Some(1) if asked => return None,
        _ => {}
    }
    let printed = printed.trim();
    Some(match (printed.is_empty(), status) {
        (false, _) => printed.to_string(),
        (true, Some(n)) => format!("dumpcap stopped unexpectedly (exit code {n})."),
        (true, None) => "dumpcap was stopped by another program.".into(),
    })
}

/// Starts the engine into `slot`, or records why it couldn't start.
fn start_dissection(
    capture: &Path,
    dir: &Path,
    live: bool,
    wake: &Arc<dyn Fn() + Send + Sync>,
    slot: &Mutex<Option<Arc<Dissection>>>,
    err: &Mutex<Option<String>>,
) {
    let r = dissect::worker().and_then(|w| {
        Dissection::start(w, capture, dir, live, Arc::clone(wake))
            .map_err(|e| format!("The dissection worker couldn't start: {e}"))
    });
    match r {
        Ok(d) => *slot.lock().unwrap() = Some(d),
        Err(e) => *err.lock().unwrap() = Some(e),
    }
    wake();
}

/// What the index cache may take on disk. (Live captures' own files don't count and are never
/// removed.)
const CACHE_LIMIT: u64 = 10 << 30;

/// Where an index just made or found is put to use.
#[derive(Clone)]
struct IndexSlots {
    shared: Arc<Shared>,
    damage: Arc<Mutex<Option<String>>>,
    sections: Arc<Mutex<SectionsIndexSnapshot>>,
    raw_bytes: Arc<AtomicBool>,
    dissect: Arc<Mutex<Option<Arc<Dissection>>>>,
}

impl IndexSlots {
    fn put(&self, o: Opened) {
        let (result, progress) = (o.result, &self.shared.progress);
        *self.damage.lock().unwrap() = result.damage;
        let d: Option<Arc<Dissection>> = self.dissect.lock().unwrap().clone();
        if let Some(d) = d {
            d.engine.pass0_done();
        }
        // Before any row shows: decides where its bytes come from.
        self.raw_bytes.store(
            result.format != packetide_core::pcapng::CaptureFormat::Unknown,
            Ordering::Release,
        );
        *self.sections.lock().unwrap() = result.sections;
        // The worker may have indexed the file again: drop the handle and the blocks read so
        // far, under the table's lock so that no old block lands afterwards.
        let mut t = self.shared.table.lock().unwrap();
        *progress.files.lock().unwrap() = Some(IndexFiles {
            frames_idx: result.frames_idx_path,
            source: result.capture_path,
        });
        *self.shared.index.lock().unwrap() = None;
        *self.shared.hold.lock().unwrap() = Some(o.hold);
        t.epoch += 1;
        t.blocks.clear();
        progress.frames.store(result.frames, Ordering::Release);
    }

    /// The file is no capture after all: no row of it may stay.
    fn empty(&self) {
        let mut t = self.shared.table.lock().unwrap();
        t.epoch += 1;
        t.blocks.clear();
        self.shared.progress.frames.store(0, Ordering::Release);
    }

    /// Waits for the dissection to have read the whole file, and compares: a damaged file can
    /// have fewer packets for libwiretap than Pass 0 found, or none. Then the list is made
    /// again from what libwiretap finds. Returns what became of the capture if it changed.
    fn follow_the_dissection(&self, path: &Path, dir: &Path, worker: &Path) -> Option<OpenState> {
        let progress = &self.shared.progress;
        let found = loop {
            if progress.cancel.load(Ordering::Relaxed) {
                return None;
            }
            let d = self.dissect.lock().unwrap().clone()?;
            if let Some(n) = d.engine.file_packets() {
                break n;
            }
            if matches!(d.state(), Pass1State::Failed(_)) && !d.is_busy() {
                return None;
            }
            drop(d);
            std::thread::sleep(std::time::Duration::from_millis(50));
        };
        if found == Ok(progress.frames.load(Ordering::Acquire)) {
            return None;
        }
        let started = Instant::now();
        match cache::reindex(path, dir, &Pass0Progress::default(), worker) {
            Ok(o) => {
                self.put(o);
                Some(OpenState::Ready {
                    reused: false,
                    elapsed_ms: started.elapsed().as_millis(),
                })
            }
            // libwiretap doesn't take it for a capture.
            Err(e) if e.kind() == std::io::ErrorKind::InvalidData && found.is_err() => {
                self.empty();
                Some(OpenState::Failed(e.to_string()))
            }
            // Better the list there is than none.
            Err(_) => None,
        }
    }
}

impl Capture {
    /// Starts opening `path` in the background. `wake` is called (from any thread) whenever
    /// something the UI shows has changed: a block arrived or the open finished.
    pub fn open(
        path: &Path,
        wake: impl Fn() + Send + Sync + 'static,
    ) -> std::io::Result<Arc<Self>> {
        if std::fs::metadata(path)?.is_dir() {
            return Err(std::io::ErrorKind::IsADirectory.into());
        }
        let path = plain_path(std::fs::canonicalize(path)?);
        let file_len = std::fs::metadata(&path)?.len();
        let root = cache::default_cache_root();
        let dir = cache::index_dir_for(&root, &path)?;
        cache::mark_used(&dir);
        let progress = Arc::new(Pass0Progress::default());
        progress.total_bytes.store(file_len, Ordering::Relaxed);
        let shared = Arc::new(Shared {
            table: Mutex::new(BlockTable::default()),
            frames: Arc::clone(&progress.frames),
            progress: Arc::clone(&progress),
            index: Mutex::new(None),
            hold: Mutex::new(None),
        });
        let wake: Arc<dyn Fn() + Send + Sync> = Arc::new(wake);
        let (tx, rx) = mpsc::channel();
        spawn_loader(Arc::clone(&shared), rx, Arc::clone(&wake));

        let dissect_slot = Arc::new(Mutex::new(None));
        let dissect_error = Arc::new(Mutex::new(None));
        // Pass 1 runs alongside Pass 0: it reads the capture itself.
        start_dissection(&path, &dir, false, &wake, &dissect_slot, &dissect_error);

        let state = Arc::new(Mutex::new(OpenState::Indexing));
        let sections = Arc::new(Mutex::new(SectionsIndexSnapshot::default()));
        let done_flag = Arc::new(AtomicBool::new(false));
        let raw_bytes = Arc::new(AtomicBool::new(true));
        let damage = Arc::new(Mutex::new(None));
        {
            let slots = IndexSlots {
                shared: Arc::clone(&shared),
                damage: Arc::clone(&damage),
                sections: Arc::clone(&sections),
                raw_bytes: Arc::clone(&raw_bytes),
                dissect: Arc::clone(&dissect_slot),
            };
            let (path, progress, state, wake, done_flag) = (
                path.clone(),
                Arc::clone(&progress),
                Arc::clone(&state),
                Arc::clone(&wake),
                Arc::clone(&done_flag),
            );
            std::thread::Builder::new()
                .name("pass0".into())
                .spawn(move || {
                    let started = Instant::now();
                    let worker = dissect::worker().ok();
                    let r = cache::open_or_scan_with(&path, &root, &progress, worker.as_deref());
                    let next = match r {
                        Ok(o) => {
                            let reused = o.reused;
                            slots.put(o);
                            OpenState::Ready {
                                reused,
                                elapsed_ms: started.elapsed().as_millis(),
                            }
                        }
                        Err(e) if progress.cancel.load(Ordering::Relaxed) => {
                            let _ = e;
                            OpenState::Cancelled
                        }
                        Err(e) if cache::is_changed(&e) => OpenState::Changed,
                        Err(e) => {
                            // What Pass 0 had found, before the worker refused the file.
                            if e.kind() == std::io::ErrorKind::InvalidData {
                                slots.empty();
                            }
                            OpenState::Failed(e.to_string())
                        }
                    };
                    let ready = matches!(next, OpenState::Ready { .. });
                    *state.lock().unwrap() = next;
                    done_flag.store(true, Ordering::Release);
                    wake();
                    if ready
                        && let Some(w) = worker
                        && let Some(next) = slots.follow_the_dissection(&path, &dir, &w)
                    {
                        *state.lock().unwrap() = next;
                        wake();
                    }
                    // Holding nothing of the capture, which may be closed by now.
                    drop(slots);
                    cache::prune(&root, CACHE_LIMIT);
                })?;
        }

        Ok(Arc::new(Self {
            path,
            file_len,
            progress,
            state,
            sections,
            shared,
            tx,
            bytes: Mutex::new(None),
            raw_bytes,
            live: None,
            first_ts: Mutex::default(),
            damage,
            done_flag,
            dissect: dissect_slot,
            dissect_error,
        }))
    }

    /// Starts dumpcap on `iface`, writing to a new file under the cache root, and tails it.
    /// The capture stays "indexing" until [`Capture::stop_live`] (or dumpcap exits).
    pub fn open_live(
        dumpcap: &Path,
        iface: &str,
        iface_label: &str,
        wake: impl Fn() + Send + Sync + 'static,
    ) -> std::io::Result<Arc<Self>> {
        if let Some(why) = dumpcap_too_old(dumpcap) {
            return Err(std::io::Error::other(why));
        }
        let root = cache::default_cache_root();
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis();
        let dir = root.join("live").join(format!("{stamp}"));
        std::fs::create_dir_all(&dir).map_err(|e| {
            let what = format!("the folder {} can't be created: {e}", dir.display());
            std::io::Error::new(e.kind(), what)
        })?;
        let path = dir.join(format!("capture-{stamp}.pcapng"));
        let progress = Arc::new(Pass0Progress::default());
        let shared = Arc::new(Shared {
            table: Mutex::new(BlockTable::default()),
            frames: Arc::clone(&progress.frames),
            progress: Arc::clone(&progress),
            index: Mutex::new(None),
            hold: Mutex::new(None),
        });
        *progress.files.lock().unwrap() = Some(IndexFiles {
            frames_idx: dir.join("frames.idx"),
            source: path.clone(),
        });
        let wake: Arc<dyn Fn() + Send + Sync> = Arc::new(wake);
        let (tx, rx) = mpsc::channel();
        spawn_loader(Arc::clone(&shared), rx, Arc::clone(&wake));
        let state = Arc::new(Mutex::new(OpenState::Indexing));
        let sections = Arc::new(Mutex::new(SectionsIndexSnapshot::default()));
        let done_flag = Arc::new(AtomicBool::new(false));
        let info = LiveInfo {
            iface: iface_label.to_string(),
            iface_name: iface.to_string(),
            stop: Arc::new(AtomicBool::new(false)),
            drops: Arc::new(AtomicU64::new(0)),
            admin_only: Arc::new(AtomicBool::new(false)),
        };

        let dissect_slot: Arc<Mutex<Option<Arc<Dissection>>>> = Arc::new(Mutex::new(None));
        let dissect_error = Arc::new(Mutex::new(None));

        let mut ctrl = DumpcapController::spawn(DumpcapSpawnConfig {
            executable: dumpcap.to_path_buf(),
            args: vec![
                "-i".into(),
                iface.into(),
                "-w".into(),
                path.to_string_lossy().into_owned(),
            ],
            // plan.md §M1: dumpcap runs from its own folder (its DLLs live there), never ours.
            working_dir: dumpcap.parent().map(Path::to_path_buf).unwrap_or_default(),
        })?;
        {
            let (path, dir, progress, state, sections, wake, done_flag, info) = (
                path.clone(),
                dir.clone(),
                Arc::clone(&progress),
                Arc::clone(&state),
                Arc::clone(&sections),
                Arc::clone(&wake),
                Arc::clone(&done_flag),
                info.clone(),
            );
            let (dslot, derr) = (Arc::clone(&dissect_slot), Arc::clone(&dissect_error));
            std::thread::Builder::new()
                .name("live-capture".into())
                .spawn(move || {
                    let mut tailer: Option<CaptureTailer> = None;
                    let mut failed: Option<String> = None;
                    let open_tailer = |p: &Path| -> std::io::Result<CaptureTailer> {
                        let mut t = CaptureTailer::open(
                            p,
                            dir.join("sections.idx"),
                            dir.join("frames.idx"),
                        )?;
                        t.set_progress_counters(
                            Arc::clone(&progress.frames),
                            Arc::clone(&progress.indexed_bytes),
                        );
                        Ok(t)
                    };
                    // What dumpcap says; gives back whether to look at the file now.
                    let hear = |m: std::io::Result<SyncPipeMessage>,
                                failed: &mut Option<String>| {
                        let why = match m {
                            Ok(SyncPipeMessage::PacketCount(_)) => return true,
                            Ok(SyncPipeMessage::Drops { count, .. }) => {
                                info.drops.store(count, Ordering::Relaxed);
                                return false;
                            }
                            Ok(SyncPipeMessage::ErrorMsg {
                                primary,
                                secondary,
                                is_npcap_admin_only,
                            }) => {
                                info.admin_only
                                    .store(is_npcap_admin_only, Ordering::Relaxed);
                                match secondary {
                                    Some(s) if !s.is_empty() => format!("{primary}\n{s}"),
                                    _ => primary,
                                }
                            }
                            Ok(SyncPipeMessage::BadFilter { message, .. }) => message,
                            Ok(_) => return false,
                            Err(e) => e.to_string(),
                        };
                        failed.get_or_insert(why);
                        false
                    };
                    let mut last_poll = Instant::now();
                    loop {
                        if info.stop.load(Ordering::Relaxed) {
                            break;
                        }
                        let msg = ctrl
                            .receiver()
                            .recv_timeout(std::time::Duration::from_millis(100));
                        let mut poll = last_poll.elapsed() > std::time::Duration::from_millis(250);
                        match msg {
                            Ok(m) => poll |= hear(m, &mut failed),
                            Err(mpsc::RecvTimeoutError::Timeout) => {}
                            Err(mpsc::RecvTimeoutError::Disconnected) => break,
                        }
                        if failed.is_some() {
                            break;
                        }
                        // Don't rely on SP_FILE: some dumpcap builds never send it for a single -w file.
                        // Wait for the section header block to be fully written before tailing.
                        if tailer.is_none() && std::fs::metadata(&path).is_ok_and(|m| m.len() >= 28)
                        {
                            match open_tailer(&path) {
                                Ok(t) => {
                                    tailer = Some(t);
                                    poll = true;
                                }
                                Err(e) => failed = Some(e.to_string()),
                            }
                        }
                        if poll && let Some(t) = tailer.as_mut() {
                            last_poll = Instant::now();
                            match t.poll() {
                                Ok(_) => {
                                    *sections.lock().unwrap() = t.snapshot_sections();
                                    let frames = progress.frames.load(Ordering::Acquire);
                                    if frames > 0
                                        && dslot.lock().unwrap().is_none()
                                        && derr.lock().unwrap().is_none()
                                    {
                                        start_dissection(&path, &dir, true, &wake, &dslot, &derr);
                                    }
                                    if let Some(d) = dslot.lock().unwrap().as_ref() {
                                        d.advance(frames);
                                    }
                                    wake();
                                }
                                // A malformed or unreadable file ends the capture with the reason shown;
                                // the frames indexed so far stay usable.
                                Err(e) => {
                                    failed = Some(format!("reading the capture file failed: {e}"));
                                    break;
                                }
                            }
                        }
                    }
                    let asked = info.stop.load(Ordering::Relaxed);
                    let status = ctrl.stop();
                    // It counts dropped packets only at the end.
                    while let Ok(m) = ctrl.receiver().try_recv() {
                        hear(m, &mut failed);
                    }
                    if failed.is_none() {
                        #[cfg(windows)]
                        let code = |s: u32| Some(i64::from(s));
                        #[cfg(not(windows))]
                        let code = |s: std::process::ExitStatus| s.code().map(i64::from);
                        failed = match status {
                            Ok(Some(s)) => exit_failure(code(s), asked, &ctrl.stderr_text()),
                            Ok(None) => None,
                            Err(e) => Some(e.to_string()),
                        };
                    }
                    if failed.is_none() && !path.exists() {
                        failed = Some("dumpcap didn't write a capture file.".into());
                    }
                    if tailer.is_none() && path.exists() {
                        tailer = open_tailer(&path).ok();
                    }
                    if let Some(mut t) = tailer {
                        if let Err(e) = t.poll_final()
                            && failed.is_none()
                        {
                            failed = Some(e.to_string());
                        }
                        *sections.lock().unwrap() = t.snapshot_sections();
                    }
                    let frames = progress.frames.load(Ordering::Acquire);
                    if frames > 0
                        && dslot.lock().unwrap().is_none()
                        && derr.lock().unwrap().is_none()
                    {
                        start_dissection(&path, &dir, true, &wake, &dslot, &derr);
                    }
                    // The file is final: let Pass 1 finish it and seal the sidecars.
                    if let Some(d) = dslot.lock().unwrap().as_ref() {
                        d.advance(frames);
                        d.engine.run_to_end();
                    }
                    *state.lock().unwrap() = match failed {
                        Some(f) => OpenState::Failed(f),
                        None => OpenState::Ready {
                            reused: false,
                            elapsed_ms: 0,
                        },
                    };
                    done_flag.store(true, Ordering::Release);
                    wake();
                })?;
        }

        Ok(Arc::new(Self {
            raw_bytes: Arc::new(AtomicBool::new(true)),
            path,
            file_len: 0,
            progress,
            state,
            sections,
            shared,
            tx,
            bytes: Mutex::new(None),
            live: Some(info),
            first_ts: Mutex::default(),
            damage: Arc::default(),
            done_flag,
            dissect: dissect_slot,
            dissect_error,
        }))
    }

    /// The dissection starts later: a live capture's does with its first packets.
    pub fn dissection_pending(&self) -> bool {
        self.live.is_some()
            && self.is_indexing()
            && self.dissection().is_none()
            && self.dissect_error.lock().unwrap().is_none()
    }

    pub fn dissection(&self) -> Option<Arc<Dissection>> {
        self.dissect.lock().unwrap().clone()
    }

    /// Stops the dissection and frees its cache folder now, whoever else still holds it.
    pub fn close_dissection(&self) {
        if let Some(d) = self.dissection() {
            d.engine.close();
        }
    }

    pub fn stop_live(&self) {
        if let Some(l) = &self.live {
            l.stop.store(true, Ordering::Relaxed);
        }
    }

    pub fn file_name(&self) -> String {
        self.path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default()
    }

    /// Rows that can be shown now.
    pub fn frame_count(&self) -> u64 {
        self.shared.frames.load(Ordering::Acquire)
    }

    pub fn is_indexing(&self) -> bool {
        !self.done_flag.load(Ordering::Acquire)
    }

    pub fn indexed_fraction(&self) -> f32 {
        if self.live.is_some() {
            return 0.0;
        }
        if self.file_len == 0 {
            return 1.0;
        }
        (self.progress.indexed_bytes.load(Ordering::Relaxed) as f64 / self.file_len as f64)
            .clamp(0.0, 1.0) as f32
    }

    pub fn cancel(&self) {
        self.progress.cancel.store(true, Ordering::Relaxed);
    }

    /// The packet list is about to paint: blocks it doesn't ask for again may be dropped.
    pub fn next_frame(&self) {
        self.shared.table.lock().unwrap().blocks.next_frame();
    }

    /// Returns the entry for `frame` (0-based) if its block is loaded; otherwise asks for it.
    pub fn entry(&self, frame: u64) -> Option<FrameIndexEntry> {
        let block = frame / BLOCK_ROWS;
        let b = self.block(block)?;
        b.entries.get((frame % BLOCK_ROWS) as usize).copied()
    }

    /// Loads `frame`'s block synchronously. Background tasks only.
    pub fn entry_blocking(&self, frame: u64) -> Option<FrameIndexEntry> {
        if frame >= self.frame_count() {
            return None;
        }
        let block = frame / BLOCK_ROWS;
        let start = block * BLOCK_ROWS;
        let want = (self.frame_count() - start).min(BLOCK_ROWS) as usize;
        let mut buf = Vec::new();
        let n = self
            .shared
            .index()
            .ok()?
            .read_range(start, want, &mut buf)
            .ok()?;
        buf.truncate(n);
        let e = buf.get((frame - start) as usize).copied();
        let mut t = self.shared.table.lock().unwrap();
        t.blocks.insert(block, Arc::new(Block { entries: buf }));
        e
    }

    /// The loaded block, requesting a (re)load if missing or short of the committed tail.
    pub fn block(&self, block: u64) -> Option<Arc<Block>> {
        let committed = self.frame_count();
        let start = block * BLOCK_ROWS;
        if start >= committed {
            return None;
        }
        let want = (committed - start).min(BLOCK_ROWS) as usize;
        let mut t = self.shared.table.lock().unwrap();
        let have = t.blocks.get(block);
        let stale = have.as_ref().is_none_or(|b| b.entries.len() < want);
        let gave_up = t.failed.get(&block).is_some_and(|&at| at == committed);
        if stale && !gave_up && t.pending.insert(block) {
            let _ = self.tx.send(LoaderMsg::Block(block));
        }
        have
    }

    /// Why rows are missing, if a block read failed (shown in the status bar).
    pub fn load_error(&self) -> Option<String> {
        self.shared.table.lock().unwrap().last_error.clone()
    }

    /// Time since the first packet that has one, Wireshark's default Time column.
    pub fn relative_time(&self, e: &FrameIndexEntry) -> Option<RelTime> {
        if !e.has_ts() {
            return None;
        }
        let mut first = self.first_ts.lock().unwrap();
        while first.at.is_none() {
            let block = self.block(first.searched / BLOCK_ROWS)?;
            let from = (first.searched % BLOCK_ROWS) as usize;
            let rest = block.entries.get(from..).unwrap_or_default();
            match rest.iter().find(|e| e.has_ts()) {
                Some(f) => first.at = Some((f.ts_secs, f.nsecs())),
                None if rest.is_empty() => return None,
                None => first.searched += rest.len() as u64,
            }
        }
        let (s0, n0) = first.at?;
        Some(RelTime::between((s0, n0), e, self.time_digits(e)))
    }

    /// Time from `a` to `b`: the Delta column. None if either has no time.
    pub fn time_between(&self, a: &FrameIndexEntry, b: &FrameIndexEntry) -> Option<RelTime> {
        RelTime::since(a, b, self.time_digits(b))
    }

    /// Digits after the point in `e`'s time: as many as its clock had, as in Wireshark.
    pub fn time_digits(&self, e: &FrameIndexEntry) -> usize {
        // While Pass 0 runs its interfaces aren't here yet; most clocks count microseconds.
        e.time_digits(&self.sections.lock().unwrap()).unwrap_or(6)
    }

    /// Where the preview worker can read `e` on its own: None if the file describes its
    /// interface only after the first packet, which that worker hasn't read.
    pub fn peek_offset(&self, e: &FrameIndexEntry) -> Option<u64> {
        let off = Some(e.block_offset());
        // Nor a later section, which that worker hasn't got to: its byte order and its
        // interfaces are its own.
        if e.section_id() != 0 {
            return None;
        }
        if e.global_iface_id() == 0 {
            return off;
        }
        let first = self.entry(0)?.block_offset();
        let i = self.interface(e.global_iface_id())?;
        (i.section_id == 0 && i.file_offset <= first).then_some(off?)
    }

    /// `frame.interface_id`: only pcapng packets have one, counted from 0 in each section.
    pub fn interface_id(&self, e: &FrameIndexEntry) -> Option<u32> {
        if e.is_non_packet() || e.block_kind() == FrameBlockKind::ClassicPcap {
            return None;
        }
        let i = self.interface(e.global_iface_id())?;
        (i.local_iface_id != packetide_core::wiretap_index::NO_IFACE).then_some(i.local_iface_id)
    }

    pub fn interface(&self, global_id: u16) -> Option<InterfaceRecord> {
        self.sections
            .lock()
            .unwrap()
            .interfaces
            .iter()
            .find(|i| i.global_iface_id == global_id)
            .cloned()
    }

    /// Reads the captured bytes of one frame. Call from a background task.
    pub fn read_packet(&self, e: &FrameIndexEntry) -> std::io::Result<Vec<u8>> {
        if !self.raw_bytes.load(Ordering::Acquire) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "this format's packet bytes come from the dissection worker",
            ));
        }
        let reader = {
            let mut g = self.bytes.lock().unwrap();
            if g.is_none() {
                *g = Some(Arc::new(PositionalReader::open(
                    &self.shared.files()?.source,
                )?));
            }
            Arc::clone(g.as_ref().unwrap())
        };
        let mut buf = vec![0u8; e.cap_len as usize];
        let n = reader.read_at(e.packet_offset(), &mut buf)?;
        buf.truncate(n);
        Ok(buf)
    }

    /// Reads the committed entries from frame `at` on in order, for filters, and returns the
    /// frame after the last one. Call from a background task.
    pub fn scan_entries(
        &self,
        mut at: u64,
        mut f: impl FnMut(u64, &FrameIndexEntry) -> bool,
    ) -> std::io::Result<u64> {
        let total = self.frame_count();
        if at >= total {
            return Ok(at);
        }
        let index = self.shared.index()?;
        let mut buf = Vec::with_capacity(BLOCK_ROWS as usize);
        while at < total {
            let n = index.read_range(at, (total - at).min(BLOCK_ROWS) as usize, &mut buf)?;
            if n == 0 {
                break;
            }
            for (i, e) in buf.iter().enumerate() {
                if !f(at + i as u64, e) {
                    return Ok(at + i as u64);
                }
            }
            at += n as u64;
        }
        Ok(at)
    }
}

impl Drop for Capture {
    fn drop(&mut self) {
        self.cancel();
        self.stop_live();
    }
}

fn spawn_loader(
    shared: Arc<Shared>,
    rx: mpsc::Receiver<LoaderMsg>,
    wake: Arc<dyn Fn() + Send + Sync>,
) {
    std::thread::Builder::new()
        .name("row-blocks".into())
        .spawn(move || {
            let mut buf = Vec::new();
            while let Ok(LoaderMsg::Block(block)) = rx.recv() {
                let epoch = shared.table.lock().unwrap().epoch;
                let committed = shared.frames.load(Ordering::Acquire);
                let start = block * BLOCK_ROWS;
                let want = committed.saturating_sub(start).min(BLOCK_ROWS) as usize;
                let loaded: Result<Option<Arc<Block>>, String> = if want == 0 {
                    Ok(None)
                } else {
                    match shared.index() {
                        Err(e) => Err(format!("frame index can't be opened: {e}")),
                        Ok(index) => match index.read_range(start, want, &mut buf) {
                            Ok(n) => {
                                buf.truncate(n);
                                Ok(Some(Arc::new(Block {
                                    entries: std::mem::take(&mut buf),
                                })))
                            }
                            Err(e) => Err(format!(
                                "rows {}–{} can't be read: {e}",
                                start + 1,
                                start + want as u64
                            )),
                        },
                    }
                };
                let mut t = shared.table.lock().unwrap();
                t.pending.remove(&block);
                if t.epoch != epoch {
                    // Read from an index that has been replaced since: ask again.
                    drop(t);
                    wake();
                    continue;
                }
                if let Err(e) = &loaded {
                    t.failed.insert(block, committed);
                    t.last_error = Some(e.clone());
                } else if t.failed.remove(&block).is_some() && t.failed.is_empty() {
                    t.last_error = None;
                }
                if let Ok(Some(b)) = loaded {
                    t.blocks.insert(block, b);
                }
                drop(t);
                wake();
            }
        })
        .expect("spawn row loader");
}

/// Short link-layer name for the Protocol column until dissection lands (M2).
pub fn link_type_name(link_type: u16) -> &'static str {
    match link_type {
        0 => "Null/Loopback",
        1 => "Ethernet",
        101 => "Raw IP",
        105 => "802.11",
        113 => "Linux SLL",
        127 => "802.11 Radiotap",
        228 => "IPv4",
        229 => "IPv6",
        276 => "Linux SLL2",
        _ => "Link",
    }
}

pub fn block_kind_name(k: FrameBlockKind) -> &'static str {
    match k {
        FrameBlockKind::Epb => "Enhanced Packet Block",
        FrameBlockKind::Spb => "Simple Packet Block",
        FrameBlockKind::Pb => "Packet Block (obsolete)",
        FrameBlockKind::ClassicPcap => "pcap record",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn gen_capture(dir: &Path, frames: usize) -> PathBuf {
        // Minimal little-endian pcapng: SHB, one Ethernet IDB, `frames` EPBs of 60 bytes.
        let mut v = Vec::new();
        let shb_len = 28u32;
        v.extend_from_slice(&0x0A0D0D0Au32.to_le_bytes());
        v.extend_from_slice(&shb_len.to_le_bytes());
        v.extend_from_slice(&0x1A2B3C4Du32.to_le_bytes());
        v.extend_from_slice(&1u16.to_le_bytes());
        v.extend_from_slice(&0u16.to_le_bytes());
        v.extend_from_slice(&(-1i64).to_le_bytes());
        v.extend_from_slice(&shb_len.to_le_bytes());
        let idb_len = 20u32;
        v.extend_from_slice(&1u32.to_le_bytes());
        v.extend_from_slice(&idb_len.to_le_bytes());
        v.extend_from_slice(&1u16.to_le_bytes());
        v.extend_from_slice(&0u16.to_le_bytes());
        v.extend_from_slice(&65535u32.to_le_bytes());
        v.extend_from_slice(&idb_len.to_le_bytes());
        for i in 0..frames {
            let epb_len = 32 + 60u32;
            let ts = 1_000_000u64 * 1_700_000_000 + i as u64 * 1000;
            v.extend_from_slice(&6u32.to_le_bytes());
            v.extend_from_slice(&epb_len.to_le_bytes());
            v.extend_from_slice(&0u32.to_le_bytes());
            v.extend_from_slice(&((ts >> 32) as u32).to_le_bytes());
            v.extend_from_slice(&(ts as u32).to_le_bytes());
            v.extend_from_slice(&60u32.to_le_bytes());
            v.extend_from_slice(&(60u32 + i as u32 % 7).to_le_bytes());
            v.extend((0..60).map(|b| (b as u8).wrapping_add(i as u8)));
            v.extend_from_slice(&epb_len.to_le_bytes());
        }
        let p = dir.join("t.pcapng");
        std::fs::write(&p, v).unwrap();
        p
    }

    fn wait_ready(c: &Capture) {
        let t = Instant::now();
        while c.is_indexing() {
            assert!(t.elapsed() < Duration::from_secs(20));
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    fn wait_entry(c: &Capture, f: u64) -> FrameIndexEntry {
        let t = Instant::now();
        loop {
            if let Some(e) = c.entry(f) {
                return e;
            }
            assert!(t.elapsed() < Duration::from_secs(5));
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    #[test]
    fn rows_load_in_background_and_match_the_file() {
        let _env = crate::TEST_ENV.lock().unwrap_or_else(|e| e.into_inner());
        let dir = std::env::temp_dir().join(format!("pi-ui-model-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        // SAFETY: TEST_ENV is held; keeps the index cache apart from the user's.
        unsafe {
            std::env::set_var("LOCALAPPDATA", &dir);
            std::env::set_var("XDG_CACHE_HOME", &dir)
        };
        let p = gen_capture(&dir, 10_000);
        let c = Capture::open(&p, || {}).unwrap();
        wait_ready(&c);
        assert!(matches!(*c.state.lock().unwrap(), OpenState::Ready { .. }));
        assert_eq!(c.frame_count(), 10_000);
        let e = wait_entry(&c, 9_999);
        assert_eq!(e.cap_len, 60);
        assert_eq!(e.orig_len, 60 + 9_999 % 7);
        let first = wait_entry(&c, 0);
        let _ = c.relative_time(&first);
        assert_eq!(c.relative_time(&e).unwrap().to_string(), "9.999000");
        let bytes = c.read_packet(&e).unwrap();
        assert_eq!(bytes[0], (9_999u32 as u8));
        assert_eq!(c.interface(0).map(|i| i.link_type), Some(1));
        let mut n = 0;
        c.scan_entries(0, |_, _| {
            n += 1;
            true
        })
        .unwrap();
        assert_eq!(n, 10_000);
        assert!(c.entry(10_000).is_none());

        // A row read that fails is reported once and not retried while nothing changes.
        let p2 = dir.join("broken.pcapng");
        std::fs::copy(&p, &p2).unwrap();
        let c2 = Capture::open(&p2, || {}).unwrap();
        wait_ready(&c2);
        std::fs::remove_file(c2.shared.files().unwrap().frames_idx).unwrap();
        assert!(c2.entry(0).is_none());
        let t0 = Instant::now();
        while c2.load_error().is_none() {
            assert!(
                t0.elapsed() < Duration::from_secs(5),
                "load error never reported"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        for _ in 0..100 {
            assert!(c2.entry(0).is_none());
        }
        assert!(
            c2.shared.table.lock().unwrap().pending.is_empty(),
            "failed block was asked for again"
        );
        assert!(c2.load_error().unwrap().contains("frame index"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
