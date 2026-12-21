//! The dissection engine: one stateful worker per capture (plan.md §3).
//!
//! * Pass 1 rows stream in from the worker and are written to the `cols.lz4` and
//!   `protos.roarchunk` sidecars in the capture's cache folder.
//! * Tree / bytes / filter requests go to the same worker, which answers them between
//!   Pass 1 slices against its full session state.
//! * If the worker dies, the frame it was dissecting (from the breadcrumb file) is
//!   quarantined, the sidecars are cut back to a sealed boundary, and a new worker replays
//!   the file without that frame.
//! * A request far beyond the Pass 1 frontier goes to a temporary stateless "peek" worker;
//!   its answers are marked provisional.
//! * Reopening a fully dissected file shows its columns straight from the sidecars.
//!
//! Frame numbers in this API are 0-based, like `frames.idx`; the wire protocol is 1-based.

mod process;

pub use packetide_core::cols::{BLOCK_ROWS, ColBlock, ColRow, RowRef};
pub use packetide_ipc::{DataSource, Field, FieldKind, Node};
pub use process::find_worker;

use packetide_core::cols::{self, ColsReader, ColsWriter};
use packetide_core::protos::{CHUNK_FRAMES, ProtosWriter};
use packetide_ipc::{BREADCRUMB_MAGIC, Message, Request, Row};
use process::WorkerProc;
use std::collections::HashMap;
use std::io::{self, BufRead};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::Duration;

/// Jumps further than this past the Pass 1 frontier are answered by the peek worker.
pub const PEEK_DISTANCE: u64 = 500_000;
/// Give up quarantining after this many worker crashes in one session.
pub const MAX_QUARANTINE: usize = 32;
const META: &str = "pass1.meta";

#[derive(Clone, Debug)]
pub struct EngineConfig {
    pub worker: PathBuf,
    pub capture: PathBuf,
    /// The capture's index folder (holds frames.idx; sidecars go next to it).
    pub cache_dir: PathBuf,
    /// The capture is still being written; call [`Engine::advance`] as frames commit.
    pub live: bool,
    /// libwireshark preference overrides (`name:value`), part of the cache key.
    pub prefs: Vec<String>,
    /// Requests this far past the Pass 1 frontier go to the peek worker.
    pub peek_distance: u64,
    /// Don't start Pass 1 until [`Engine::advance`] / [`Engine::run_to_end`] (tests, live).
    pub start_paused: bool,
}

impl EngineConfig {
    pub fn new(worker: PathBuf, capture: PathBuf, cache_dir: PathBuf) -> Self {
        EngineConfig {
            worker,
            capture,
            cache_dir,
            live: false,
            prefs: Vec::new(),
            peek_distance: PEEK_DISTANCE,
            start_paused: false,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Pass1State {
    Running,
    Done,
    /// Pass 1 stopped early (unreadable file, too many crashes). Rows so far stay usable.
    Failed(String),
}

#[derive(Clone, Debug)]
pub struct Tree {
    pub nodes: Vec<Node>,
    /// Answered by the peek worker: no cross-frame state (reassembly, decryption, stream ids).
    pub provisional: bool,
}

#[derive(Clone, Debug)]
pub struct Bytes {
    pub sources: Vec<DataSource>,
    pub provisional: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FilterCheck {
    Ok {
        warning: Option<String>,
    },
    Invalid {
        message: String,
        span: Option<(usize, usize)>,
    },
}

#[derive(Clone, Debug)]
pub enum FilterEvent {
    /// Matching frames (0-based), in increasing order.
    Matches(Vec<u64>),
    /// Frames up to `scanned_to` (exclusive, 0-based count) were checked.
    Done {
        scanned_to: u64,
        matched: u64,
        cancelled: bool,
        error: Option<String>,
    },
}

type FilterSink = Box<dyn FnMut(FilterEvent) + Send>;

enum Pending {
    Reply(mpsc::Sender<Message>),
    Filter(FilterSink),
}

struct Writers {
    cols: ColsWriter,
    protos: ProtosWriter,
}

struct Shared {
    cfg: EngineConfig,
    wake: Arc<dyn Fn() + Send + Sync>,
    main: Mutex<Option<WorkerProc>>,
    peek: Mutex<Option<WorkerProc>>,
    pending: Mutex<HashMap<u32, Pending>>,
    next_req: AtomicU32,
    /// Rows available to the packet list (sealed blocks + live tail).
    rows: AtomicU64,
    /// Unsealed rows after the last sealed block.
    tail: Mutex<Vec<ColRow>>,
    writers: Mutex<Option<Writers>>,
    reader: Mutex<Option<ColsReader>>,
    protos: Mutex<Vec<String>>,
    state: Mutex<Pass1State>,
    quarantined: Mutex<Vec<u32>>,
    advance: AtomicU32,
    fields: Mutex<Option<Arc<Vec<Field>>>>,
    shutting_down: AtomicBool,
    /// Incremented per main-worker incarnation; stale reader threads stop.
    incarnation: AtomicU64,
}

pub struct Engine {
    s: Arc<Shared>,
}

impl Engine {
    /// Starts dissecting `cfg.capture`. `wake` runs (on a background thread) whenever
    /// rows, state or replies change.
    pub fn start(cfg: EngineConfig, wake: impl Fn() + Send + Sync + 'static) -> io::Result<Engine> {
        let dir = cfg.cache_dir.clone();
        std::fs::create_dir_all(&dir)?;
        let meta = Meta::read(&dir);
        let complete = !cfg.live
            && meta
                .as_ref()
                .is_some_and(|m| m.complete && m.prefs == prefs_key(&cfg.prefs))
            && ColsReader::open(&dir)
                .is_ok_and(|r| Some(r.rows()) == meta.as_ref().map(|m| m.frames));

        let s = Arc::new(Shared {
            wake: Arc::new(wake),
            main: Mutex::new(None),
            peek: Mutex::new(None),
            pending: Mutex::new(HashMap::new()),
            next_req: AtomicU32::new(1),
            rows: AtomicU64::new(0),
            tail: Mutex::new(Vec::new()),
            writers: Mutex::new(None),
            reader: Mutex::new(None),
            protos: Mutex::new(Vec::new()),
            state: Mutex::new(Pass1State::Running),
            quarantined: Mutex::new(
                meta.as_ref()
                    .map(|m| m.quarantined.clone())
                    .unwrap_or_default(),
            ),
            advance: AtomicU32::new(if cfg.live || cfg.start_paused {
                0
            } else {
                u32::MAX
            }),
            fields: Mutex::new(None),
            shutting_down: AtomicBool::new(false),
            incarnation: AtomicU64::new(0),
            cfg,
        });

        let emit_from = if complete {
            // Instant reopen: the list comes from the sidecars; the worker only rebuilds
            // its session state for trees and filters.
            let frames = meta.as_ref().unwrap().frames;
            s.rows.store(frames, Ordering::Release);
            *s.state.lock().unwrap() = Pass1State::Done;
            frames + 1
        } else {
            let _ = std::fs::remove_file(dir.join(META));
            s.open_writers()? + 1
        };
        s.spawn_main(emit_from)?;
        Ok(Engine { s })
    }

    /// Live capture: `frames` frames are committed to the file (0 = none yet).
    pub fn advance(&self, frames: u64) {
        let n = frames.min(u32::MAX as u64 - 1) as u32;
        if self.s.advance.load(Ordering::Relaxed) == n {
            return;
        }
        self.s.advance.store(n, Ordering::Relaxed);
        self.s.send_main(&Request::Advance(n));
    }

    /// Read the file to its end and finish Pass 1 (live capture ended, or unpause).
    pub fn run_to_end(&self) {
        self.s.advance.store(u32::MAX, Ordering::Relaxed);
        self.s.send_main(&Request::Advance(u32::MAX));
    }

    /// Rows the packet list can show.
    pub fn rows(&self) -> u64 {
        self.s.rows.load(Ordering::Acquire)
    }

    pub fn state(&self) -> Pass1State {
        self.s.state.lock().unwrap().clone()
    }

    /// Frames (0-based) whose dissection crashed the worker and were skipped.
    pub fn quarantined(&self) -> Vec<u64> {
        self.s
            .quarantined
            .lock()
            .unwrap()
            .iter()
            .map(|&f| f as u64 - 1)
            .collect()
    }

    /// Canonical protocol filter names by dense id (from the worker's registry).
    pub fn protocols(&self) -> Vec<String> {
        self.s.protos.lock().unwrap().clone()
    }

    /// Column block `block` (rows `block*4096 ..`), from the sidecar or the live tail.
    /// Call off the UI thread: sealed blocks are read from disk.
    pub fn block(&self, block: usize) -> io::Result<Option<ColBlock>> {
        let rows = self.rows();
        let start = block as u64 * BLOCK_ROWS as u64;
        if start >= rows {
            return Ok(None);
        }
        let dir = &self.s.cfg.cache_dir;
        let mut g = self.s.reader.lock().unwrap();
        if g.is_none() {
            *g = Some(ColsReader::open(dir)?);
        }
        let r = g.as_mut().unwrap();
        if block >= r.blocks() {
            r.refresh(dir)?;
        }
        if block < r.blocks() {
            return r.read_block(block).map(Some);
        }
        drop(g);
        let tail = self.s.tail.lock().unwrap();
        Ok(
            (!tail.is_empty() && block == (rows - tail.len() as u64) as usize / BLOCK_ROWS)
                .then(|| cols::block_from_rows(&tail)),
        )
    }

    /// Children of `parent` (0 = protocol roots) in `frame`'s tree. Blocks until answered.
    /// `file_off` is the frame's block offset from frames.idx (used by the peek worker).
    pub fn tree(
        &self,
        frame: u64,
        file_off: u64,
        parent: u32,
        timeout: Duration,
    ) -> io::Result<Tree> {
        let peek = self.use_peek(frame);
        let m = self.s.call(peek, timeout, |req| Request::Tree {
            req,
            frame: frame as u32 + 1,
            file_off,
            parent,
        })?;
        match m {
            Message::Tree { nodes, .. } => Ok(Tree {
                nodes,
                provisional: peek,
            }),
            other => Err(reply_error(other)),
        }
    }

    pub fn bytes(&self, frame: u64, file_off: u64, timeout: Duration) -> io::Result<Bytes> {
        let peek = self.use_peek(frame);
        let m = self.s.call(peek, timeout, |req| Request::Bytes {
            req,
            frame: frame as u32 + 1,
            file_off,
        })?;
        match m {
            Message::Bytes { sources, .. } => Ok(Bytes {
                sources,
                provisional: peek,
            }),
            other => Err(reply_error(other)),
        }
    }

    pub fn check_filter(&self, expr: &str, timeout: Duration) -> io::Result<FilterCheck> {
        let m = self.s.call(false, timeout, |req| Request::CheckFilter {
            req,
            expr: expr.to_string(),
        })?;
        match m {
            Message::FilterCheck {
                ok: true, warning, ..
            } => Ok(FilterCheck::Ok {
                warning: (!warning.is_empty()).then_some(warning),
            }),
            Message::FilterCheck { message, loc, .. } => Ok(FilterCheck::Invalid {
                message,
                span: loc.map(|(s, l)| (s as usize, s as usize + l as usize)),
            }),
            other => Err(reply_error(other)),
        }
    }

    /// Every protocol and field name (cached after the first call).
    pub fn fields(&self, timeout: Duration) -> io::Result<Arc<Vec<Field>>> {
        if let Some(f) = self.s.fields.lock().unwrap().clone() {
            return Ok(f);
        }
        let m = self.s.call(false, timeout, |req| Request::Fields { req })?;
        match m {
            Message::Fields { mut fields, .. } => {
                fields.sort_by(|a, b| a.abbrev.cmp(&b.abbrev));
                let f = Arc::new(fields);
                *self.s.fields.lock().unwrap() = Some(f.clone());
                Ok(f)
            }
            other => Err(reply_error(other)),
        }
    }

    /// Runs a display filter over dissected frames from `from` (0-based). Events arrive
    /// on a background thread. Returns an id for [`Engine::cancel_filter`].
    pub fn apply_filter(
        &self,
        expr: &str,
        from: u64,
        sink: impl FnMut(FilterEvent) + Send + 'static,
    ) -> u32 {
        let req = self.s.next_req.fetch_add(1, Ordering::Relaxed);
        self.s
            .pending
            .lock()
            .unwrap()
            .insert(req, Pending::Filter(Box::new(sink)));
        let r = Request::ApplyFilter {
            req,
            from: from as u32 + 1,
            expr: expr.to_string(),
        };
        if !self.s.send_main(&r)
            && let Some(Pending::Filter(mut sink)) = self.s.pending.lock().unwrap().remove(&req)
        {
            sink(FilterEvent::Done {
                scanned_to: 0,
                matched: 0,
                cancelled: false,
                error: Some("the dissection engine isn't running".into()),
            });
        }
        req
    }

    pub fn cancel_filter(&self, req: u32) {
        self.s.send_main(&Request::Cancel { req });
    }

    fn use_peek(&self, frame: u64) -> bool {
        self.state() == Pass1State::Running && frame >= self.rows() + self.s.cfg.peek_distance
    }
}

impl Drop for Engine {
    fn drop(&mut self) {
        self.s.shutting_down.store(true, Ordering::Release);
        for slot in [&self.s.main, &self.s.peek] {
            if let Some(mut p) = slot.lock().unwrap().take() {
                let _ = Request::Quit.write_to(&mut p.stdin);
                drop(p.stdin);
                // Give it a moment to exit cleanly, then make sure it's gone.
                for _ in 0..50 {
                    if p.child.try_wait().ok().flatten().is_some() {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
                let _ = p.child.kill();
                let _ = p.child.wait();
            }
        }
    }
}

fn reply_error(m: Message) -> io::Error {
    match m {
        Message::Error { message, .. } => io::Error::other(message),
        other => io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unexpected reply {other:?}"),
        ),
    }
}

impl Shared {
    fn wake(&self) {
        (self.wake)()
    }

    /// Opens the sidecar writers, aligning both on the same frame. Returns rows kept.
    fn open_writers(&self) -> io::Result<u64> {
        let dir = &self.cfg.cache_dir;
        let (mut c, crows) = ColsWriter::open(dir)?;
        let (mut p, pframes) = ProtosWriter::open(dir)?;
        let kept = crows.min(pframes);
        let kept = p.truncate_to(kept)?;
        let kept = c.truncate_to(kept)?.min(kept);
        self.rows.store(kept, Ordering::Release);
        self.tail.lock().unwrap().clear();
        *self.writers.lock().unwrap() = Some(Writers { cols: c, protos: p });
        Ok(kept)
    }

    fn breadcrumb_path(&self) -> PathBuf {
        self.cfg.cache_dir.join("worker.crumb")
    }

    fn worker_args(&self, peek: bool, emit_from: u64) -> Vec<String> {
        let mut a = vec![
            "--serve".to_string(),
            self.cfg.capture.to_string_lossy().into_owned(),
        ];
        if peek {
            a.push("--peek".into());
        } else {
            a.push("--breadcrumb".into());
            a.push(self.breadcrumb_path().to_string_lossy().into_owned());
            a.push("--emit-from".into());
            a.push(emit_from.to_string());
            for f in self.quarantined.lock().unwrap().iter() {
                a.push("--skip".into());
                a.push(f.to_string());
            }
        }
        for p in &self.cfg.prefs {
            a.push("-o".into());
            a.push(p.clone());
        }
        a
    }

    fn spawn_main(self: &Arc<Self>, emit_from: u64) -> io::Result<()> {
        let _ = std::fs::remove_file(self.breadcrumb_path());
        let args = self.worker_args(false, emit_from);
        let (mut proc, out) = process::spawn(
            &self.cfg.worker,
            &args,
            &self.cfg.cache_dir.join("worker.log"),
        )?;
        let adv = self.advance.load(Ordering::Relaxed);
        if adv > 0 {
            Request::Advance(adv).write_to(&mut proc.stdin)?;
        }
        *self.main.lock().unwrap() = Some(proc);
        let inc = self.incarnation.fetch_add(1, Ordering::AcqRel) + 1;
        let me = Arc::clone(self);
        std::thread::Builder::new()
            .name("worker-rx".into())
            .spawn(move || me.main_reader(out, inc, emit_from))?;
        Ok(())
    }

    fn spawn_peek(self: &Arc<Self>) -> io::Result<()> {
        let args = self.worker_args(true, 0);
        let (proc, out) = process::spawn(
            &self.cfg.worker,
            &args,
            &self.cfg.cache_dir.join("peek.log"),
        )?;
        *self.peek.lock().unwrap() = Some(proc);
        let me = Arc::clone(self);
        std::thread::Builder::new()
            .name("peek-rx".into())
            .spawn(move || me.peek_reader(out))?;
        Ok(())
    }

    fn send_main(&self, r: &Request) -> bool {
        match self.main.lock().unwrap().as_mut() {
            Some(p) => r.write_to(&mut p.stdin).is_ok(),
            None => false,
        }
    }

    fn call(
        self: &Arc<Self>,
        peek: bool,
        timeout: Duration,
        build: impl FnOnce(u32) -> Request,
    ) -> io::Result<Message> {
        let req = self.next_req.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = mpsc::channel();
        self.pending.lock().unwrap().insert(req, Pending::Reply(tx));
        let r = build(req);
        let sent = if peek {
            if self.peek.lock().unwrap().is_none() {
                self.spawn_peek()?;
            }
            self.peek
                .lock()
                .unwrap()
                .as_mut()
                .is_some_and(|p| r.write_to(&mut p.stdin).is_ok())
        } else {
            self.send_main(&r)
        };
        if !sent {
            self.pending.lock().unwrap().remove(&req);
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "the dissection engine isn't running",
            ));
        }
        match rx.recv_timeout(timeout) {
            Ok(m) => Ok(m),
            Err(_) => {
                self.pending.lock().unwrap().remove(&req);
                Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "the dissection engine didn't answer in time",
                ))
            }
        }
    }

    fn route(&self, req: u32, m: Message) {
        let mut g = self.pending.lock().unwrap();
        match (g.remove(&req), m) {
            (Some(Pending::Reply(tx)), m) => {
                let _ = tx.send(m);
            }
            (Some(Pending::Filter(mut sink)), Message::FilterMatches { frames, .. }) => {
                // One reader thread delivers a request's events in order, so the sink can
                // run unlocked and go back afterwards.
                drop(g);
                sink(FilterEvent::Matches(
                    frames.into_iter().map(|f| f as u64 - 1).collect(),
                ));
                self.pending
                    .lock()
                    .unwrap()
                    .insert(req, Pending::Filter(sink));
            }
            (
                Some(Pending::Filter(mut sink)),
                Message::FilterDone {
                    scanned_to,
                    matched,
                    cancelled,
                    error,
                    ..
                },
            ) => {
                drop(g);
                sink(FilterEvent::Done {
                    scanned_to: scanned_to as u64,
                    matched: matched as u64,
                    cancelled,
                    error: (!error.is_empty()).then_some(error),
                });
            }
            (Some(Pending::Filter(mut sink)), Message::Error { message, .. }) => {
                drop(g);
                sink(FilterEvent::Done {
                    scanned_to: 0,
                    matched: 0,
                    cancelled: false,
                    error: Some(message),
                });
            }
            (Some(p), _) => {
                g.insert(req, p);
            }
            (None, _) => {}
        }
    }

    /// Fails every outstanding request (the worker that owned them is gone).
    fn fail_pending(&self, why: &str) {
        let drained: Vec<_> = self.pending.lock().unwrap().drain().collect();
        for (req, p) in drained {
            match p {
                Pending::Reply(tx) => {
                    let _ = tx.send(Message::Error {
                        req,
                        message: why.to_string(),
                    });
                }
                Pending::Filter(mut sink) => sink(FilterEvent::Done {
                    scanned_to: 0,
                    matched: 0,
                    cancelled: false,
                    error: Some(why.to_string()),
                }),
            }
        }
    }

    fn on_slice(&self, rows: Vec<Row>) -> io::Result<()> {
        let names = self.protos.lock().unwrap().clone();
        let mut g = self.writers.lock().unwrap();
        let Some(w) = g.as_mut() else { return Ok(()) };
        for r in rows {
            w.protos.push(
                r.protos
                    .iter()
                    .filter_map(|&d| names.get(d as usize).map(String::as_str)),
            )?;
            w.cols.push(ColRow {
                src: r.src,
                dst: r.dst,
                protocol: r.protocol,
                info: r.info,
                fg: r.color.map(|c| c.fg),
                bg: r.color.map(|c| c.bg),
                severity: r.severity,
                quarantined: r.quarantined,
            })?;
        }
        *self.tail.lock().unwrap() = w.cols.pending().to_vec();
        self.rows.store(w.cols.rows(), Ordering::Release);
        Ok(())
    }

    fn on_pass1_done(&self, frames: u32) -> io::Result<()> {
        if let Some(w) = self.writers.lock().unwrap().as_mut() {
            w.cols.finish()?;
            w.protos.finish()?;
            self.rows.store(w.cols.rows(), Ordering::Release);
        }
        self.tail.lock().unwrap().clear();
        *self.writers.lock().unwrap() = None;
        if !self.cfg.live || self.advance.load(Ordering::Relaxed) == u32::MAX {
            Meta {
                frames: frames as u64,
                complete: true,
                prefs: prefs_key(&self.cfg.prefs),
                quarantined: self.quarantined.lock().unwrap().clone(),
            }
            .write(&self.cfg.cache_dir)?;
        }
        *self.state.lock().unwrap() = Pass1State::Done;
        // The peek worker's job is over once Pass 1 has caught up.
        if let Some(mut p) = self.peek.lock().unwrap().take() {
            let _ = Request::Quit.write_to(&mut p.stdin);
            let _ = p.child.kill();
            let _ = p.child.wait();
        }
        Ok(())
    }

    fn main_reader(self: Arc<Self>, mut out: impl BufRead, inc: u64, emit_from: u64) {
        let mut checked_abi = false;
        loop {
            if self.incarnation.load(Ordering::Acquire) != inc {
                return;
            }
            let m = match Message::read_from(&mut out) {
                Ok(Some(m)) => m,
                Ok(None) | Err(_) => break,
            };
            let res = match m {
                Message::Hello { protos, abi, .. } => {
                    *self.protos.lock().unwrap() = protos;
                    if !checked_abi {
                        checked_abi = true;
                        if self.abi_changed(&abi) && emit_from > 1 {
                            // Sidecars came from another libwireshark: start over.
                            if self.restart_from_scratch().is_err() {
                                self.set_failed("the dissection engine couldn't restart");
                            }
                            return;
                        }
                    }
                    Ok(())
                }
                Message::Slice { rows, .. } => self.on_slice(rows),
                Message::Pass1Done { frames } => self.on_pass1_done(frames),
                Message::Error { req: 0, message } => {
                    // Pass 1 stopped (e.g. a truncated file). Keep what we have.
                    if let Some(w) = self.writers.lock().unwrap().as_mut() {
                        let _ = w.cols.finish();
                        let _ = w.protos.finish();
                    }
                    *self.state.lock().unwrap() = Pass1State::Failed(message);
                    Ok(())
                }
                Message::Tree { req, .. }
                | Message::Bytes { req, .. }
                | Message::FilterCheck { req, .. }
                | Message::Fields { req, .. }
                | Message::FilterMatches { req, .. }
                | Message::FilterDone { req, .. }
                | Message::Error { req, .. } => {
                    self.route(req, m);
                    Ok(())
                }
            };
            if let Err(e) = res {
                self.set_failed(&format!("writing the dissection cache failed: {e}"));
            }
            self.wake();
        }
        if self.shutting_down.load(Ordering::Acquire)
            || self.incarnation.load(Ordering::Acquire) != inc
        {
            return;
        }
        self.on_crash();
        self.wake();
    }

    /// Records the worker's ABI; true if sidecars on disk came from a different one.
    fn abi_changed(&self, abi: &str) -> bool {
        let path = self.cfg.cache_dir.join("worker.abi");
        let old = std::fs::read_to_string(&path).ok();
        let _ = std::fs::write(&path, abi);
        old.is_some_and(|o| o != abi)
    }

    fn restart_from_scratch(self: &Arc<Self>) -> io::Result<()> {
        if let Some(mut p) = self.main.lock().unwrap().take() {
            let _ = p.child.kill();
            let _ = p.child.wait();
        }
        let dir = &self.cfg.cache_dir;
        for f in [
            "cols.lz4",
            "cols.idx",
            "protos.roarchunk",
            "protos.roaridx",
            META,
        ] {
            let _ = std::fs::remove_file(dir.join(f));
        }
        *self.reader.lock().unwrap() = None;
        self.quarantined.lock().unwrap().clear();
        *self.state.lock().unwrap() = Pass1State::Running;
        self.open_writers()?;
        self.spawn_main(1)
    }

    fn set_failed(&self, why: &str) {
        *self.state.lock().unwrap() = Pass1State::Failed(why.to_string());
    }

    /// The main worker exited unexpectedly: quarantine the frame it was on and replay.
    fn on_crash(self: &Arc<Self>) {
        let status = self.main.lock().unwrap().take().map(|mut p| p.child.wait());
        let (phase, frame) = read_breadcrumb(&self.breadcrumb_path());
        let n_q = self.quarantined.lock().unwrap().len();
        if frame == 0 || n_q >= MAX_QUARANTINE {
            let why = match status {
                Some(Ok(s)) => format!("the dissection engine stopped ({s})"),
                _ => "the dissection engine stopped".to_string(),
            };
            self.fail_pending(&why);
            self.set_failed(&why);
            return;
        }
        self.quarantined.lock().unwrap().push(frame);
        let why =
            format!("the dissection engine crashed on frame {frame}; that frame is now skipped");
        self.fail_pending(&why);

        // Pass 1 crash: cut the sidecars back to a sealed protocol chunk and re-emit from
        // there. Crashes while answering a request leave Pass 1 output untouched.
        let resume = {
            let mut g = self.writers.lock().unwrap();
            match g.as_mut() {
                Some(w) if phase == 1 => {
                    let at = (w.protos.frames() / CHUNK_FRAMES) * CHUNK_FRAMES;
                    let at = w
                        .protos
                        .truncate_to(at)
                        .and_then(|at| w.cols.truncate_to(at));
                    match at {
                        Ok(at) => {
                            self.tail.lock().unwrap().clear();
                            self.rows.store(at, Ordering::Release);
                            *self.reader.lock().unwrap() = None;
                            at + 1
                        }
                        Err(e) => {
                            drop(g);
                            self.set_failed(&format!(
                                "recovering the dissection cache failed: {e}"
                            ));
                            return;
                        }
                    }
                }
                Some(w) => w.cols.rows() + 1,
                None => self.rows.load(Ordering::Acquire) + 1,
            }
        };
        if let Err(e) = self.spawn_main(resume) {
            self.set_failed(&format!("the dissection engine couldn't restart: {e}"));
        }
    }

    fn peek_reader(self: Arc<Self>, mut out: impl BufRead) {
        while let Ok(Some(m)) = Message::read_from(&mut out) {
            match m {
                Message::Tree { req, .. }
                | Message::Bytes { req, .. }
                | Message::Error { req, .. } => self.route(req, m),
                _ => {}
            }
        }
        // Peek worker gone (finished or crashed); a later far jump starts a new one.
        if let Some(mut p) = self.peek.lock().unwrap().take() {
            let _ = p.child.wait();
        }
    }
}

/// (phase, 1-based frame) the worker was on when it stopped; (0, 0) if unknown.
fn read_breadcrumb(path: &Path) -> (u32, u32) {
    let Ok(b) = std::fs::read(path) else {
        return (0, 0);
    };
    if b.len() < 12 {
        return (0, 0);
    }
    let u = |o: usize| u32::from_le_bytes(b[o..o + 4].try_into().unwrap());
    if u(0) != BREADCRUMB_MAGIC {
        (0, 0)
    } else {
        (u(4), u(8))
    }
}

fn prefs_key(prefs: &[String]) -> String {
    blake3::hash(prefs.join("\n").as_bytes()).to_hex()[..16].to_string()
}

/// `pass1.meta`: written when Pass 1 finishes; lets a reopen skip it.
#[derive(Debug, PartialEq, Eq)]
struct Meta {
    frames: u64,
    complete: bool,
    prefs: String,
    quarantined: Vec<u32>,
}

impl Meta {
    fn read(dir: &Path) -> Option<Self> {
        let text = std::fs::read_to_string(dir.join(META)).ok()?;
        let mut m = Meta {
            frames: 0,
            complete: false,
            prefs: String::new(),
            quarantined: Vec::new(),
        };
        for line in text.lines() {
            let (k, v) = line.split_once('=')?;
            match k {
                "frames" => m.frames = v.parse().ok()?,
                "complete" => m.complete = v == "1",
                "prefs" => m.prefs = v.to_string(),
                "quarantined" => {
                    m.quarantined = v
                        .split(',')
                        .filter(|s| !s.is_empty())
                        .filter_map(|s| s.parse().ok())
                        .collect()
                }
                _ => {}
            }
        }
        Some(m)
    }

    fn write(&self, dir: &Path) -> io::Result<()> {
        let q: Vec<String> = self.quarantined.iter().map(u32::to_string).collect();
        let text = format!(
            "frames={}\ncomplete={}\nprefs={}\nquarantined={}\n",
            self.frames,
            self.complete as u8,
            self.prefs,
            q.join(",")
        );
        let tmp = dir.join(format!("{META}.tmp"));
        std::fs::write(&tmp, text)?;
        std::fs::rename(tmp, dir.join(META))
    }
}
