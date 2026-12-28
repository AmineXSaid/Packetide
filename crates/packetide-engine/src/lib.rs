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
//! * Reopening a fully dissected file shows its columns straight from the sidecars. The
//!   worker still has to rebuild its session state (no libwireshark state is saved), so
//!   until it catches up ([`Engine::warming`]) far trees go to the peek worker and
//!   filters stream their matches as frames are re-dissected.
//! * The sidecars are reused only while the capture file (size, identity, times), the
//!   `-o` preferences, the worker build and the settings the worker read (profile,
//!   global data, plugins, key log) are all unchanged.
//!
//! Frame numbers in this API are 0-based, like `frames.idx`; the wire protocol is 1-based.

mod memory;
mod process;
pub mod sessions;
pub mod uds;

pub use packetide_core::cols::{BLOCK_ROWS, ColBlock, ColRow, RowRef};
pub use packetide_ipc::{
    About, Cell, CellKind, Choice, Clock, Color, ConfigInput, ConfigKind, DataSource, DecodeTable,
    DecodeValue, Export, ExportKind, Field, FieldKind, FinalRow, FindHow, FindIn, Interface,
    MarkKind, Node, Opt, Part, Points, Pref, PrefColumn, PrefKind, PrefModule, Prefs, Properties,
    Relation, Section, Series, Stats, StatsRow, Stream, StreamOf, StreamPart, Table, Tally,
    TextFormat, Unit, Which as Packets,
};
pub use process::find_worker;

use packetide_core::cols::{self, ColsReader, ColsWriter};
use packetide_core::protos::{ProtosReader, ProtosWriter};
use packetide_ipc::{BREADCRUMB_MAGIC, IPC_VERSION, MarkRun, Message, ProtoSlice, Request, Row};
use process::WorkerProc;
use std::collections::HashMap;
use std::ffi::OsString;
use std::io::{self, BufRead, Read as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, Weak, mpsc};
use std::time::Duration;

/// Requests further than this past the session frontier (Pass 1, or the rebuild after an
/// instant reopen) are answered by the peek worker instead of waiting. About a second of
/// Pass 1, which is about what starting the peek worker costs.
pub const PEEK_DISTANCE: u64 = 65_536;
/// Packets of one file that may be skipped for crashing the worker. Each costs a replay from
/// the start; at the next one the analysis ends before it.
pub const MAX_QUARANTINE: usize = 32;
/// Give up after this many restarts for other reasons in one session.
const MAX_RESTARTS: usize = 32;
/// Packets that may crash the worker while it indexes protocols. Nobody asked to see them, so
/// after these few the index stays unfinished and filters look at the rest themselves.
const MAX_INDEX_CRASHES: usize = 3;
/// How often the worker's memory is looked at.
const MEMORY_CHECK: Duration = Duration::from_millis(250);
const MEMORY_FULL: &str = "this computer ran out of memory";
/// Packets it takes to tell how much memory the rest will need.
const FORECAST_PACKETS: u64 = 100_000;
const META: &str = "pass1.meta";
/// The folder in the session's with the rows' colors and severities.
const MARKS: &str = "marks";
/// In the cache folder: the number of the current `session_<n>/` folder (plan §4).
const SESSION_FILE: &str = "session";
const SIDECARS: [&str; 5] = [
    "cols.lz4",
    "cols.idx",
    "protos.roarchunk",
    "protos.roaridx",
    META,
];

/// What Bounded-RAM mode leaves out: the per-packet records of TCP sequence analysis and
/// timestamps, about three quarters of what a TCP packet costs, and whole HTTP bodies put
/// together in memory. Streams, TLS decryption and records split over packets stay.
const BOUNDED_PREFS: [&str; 3] = [
    "tcp.analyze_sequence_numbers:FALSE",
    "tcp.calculate_timestamps:FALSE",
    "http.desegment_body:FALSE",
];

/// How much of a capture's state the worker keeps in memory.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum MemoryMode {
    /// Everything; if the computer runs out of memory, the analysis starts over bounded.
    /// A capture last analyzed bounded opens that way again.
    #[default]
    Auto,
    /// Everything; if the computer runs out of memory, the analysis ends there.
    Full,
    /// See [`Engine::bounded`].
    Bounded,
}

/// Wireshark's preferences as the user's profile and `options` make them, and which of the
/// options can't be. Needs no capture; takes a fraction of a second.
pub fn preferences(worker: &Path, options: &[Opt]) -> io::Result<Prefs> {
    let args = ["--serve", "--describe", "--options"].map(Into::into);
    let (mut proc, mut out) = process::spawn(worker, &args, None)?;
    let sent = Request::Options(options.to_vec()).write_to(&mut proc.stdin);
    let reply = sent.and_then(|()| Message::read_from(&mut out));
    let _ = process::reap(&mut proc.child);
    match reply? {
        Some(Message::Prefs(p)) => Ok(p),
        _ => Err(io::Error::other(
            "the analysis engine didn't say what its preferences are",
        )),
    }
}

/// Writes the packets of the captures `from` into one, by their time, or one file after the
/// other with `append`: a pcapng file, or a pcap one if `to` ends in `.pcap`.
pub fn merge(worker: &Path, to: &Path, from: &[PathBuf], append: bool) -> io::Result<()> {
    let mut args: Vec<OsString> = vec!["--serve".into(), "--merge".into()];
    if append {
        args.push("--append".into());
    }
    // The worker runs in a folder of its own.
    for p in std::iter::once(to).chain(from.iter().map(PathBuf::as_path)) {
        args.push(std::path::absolute(p)?.into());
    }
    let (mut proc, mut out) = process::spawn(worker, &args, None)?;
    let mut why = String::new();
    out.read_to_string(&mut why)?;
    match process::reap(&mut proc.child)?.success() {
        true => Ok(()),
        false if why.is_empty() => Err(io::Error::other("the analysis engine stopped")),
        false => Err(io::Error::other(why)),
    }
}

/// See [`Engine::memory_forecast`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Forecast {
    /// Bytes the whole capture will take at this rate.
    pub needed: u64,
    /// Bytes the worker can have.
    pub room: u64,
}

#[derive(Clone, Debug)]
pub struct EngineConfig {
    pub worker: PathBuf,
    pub capture: PathBuf,
    /// The capture's index folder (holds frames.idx). Sidecars go in a `session_<n>/`
    /// folder inside it; a new one is used whenever the cache starts over.
    pub cache_dir: PathBuf,
    /// The capture is still being written; call [`Engine::advance`] as frames commit.
    pub live: bool,
    /// libwireshark preference overrides (`name:value`), part of the cache key.
    pub prefs: Vec<String>,
    /// What the user set, also part of the cache key. Not on the worker's command line, where
    /// other programs could read keys; one that can't be is a notice.
    pub options: Vec<Opt>,
    /// Requests this far past the Pass 1 frontier go to the peek worker.
    pub peek_distance: u64,
    /// Don't start Pass 1 until [`Engine::advance`] / [`Engine::run_to_end`] (tests, live).
    pub start_paused: bool,
    /// Filters skip packets that can't match (off: every packet is dissected, which the
    /// shortcuts are checked against).
    pub shortcuts: bool,
    pub memory: MemoryMode,
    /// Bytes to treat as all the memory the computer has (tests).
    pub memory_limit: Option<u64>,
}

impl EngineConfig {
    pub fn new(worker: PathBuf, capture: PathBuf, cache_dir: PathBuf) -> Self {
        EngineConfig {
            worker,
            capture,
            cache_dir,
            live: false,
            prefs: Vec::new(),
            options: Vec::new(),
            peek_distance: PEEK_DISTANCE,
            start_paused: false,
            shortcuts: true,
            memory: MemoryMode::Auto,
            memory_limit: None,
        }
    }

    fn prefs(&self, bounded: bool) -> Vec<String> {
        let extra: &[&str] = if bounded { &BOUNDED_PREFS } else { &[] };
        let own = self.prefs.iter().cloned();
        own.chain(extra.iter().map(|p| p.to_string())).collect()
    }

    /// Names what the preferences and options make of a dissection.
    fn prefs_key(&self, bounded: bool) -> String {
        let mut all = self.prefs(bounded);
        for o in &self.options {
            all.push(match o {
                Opt::Pref(t) => format!("\0o{t}"),
                Opt::DecodeAs(t) => format!("\0d{t}"),
            });
        }
        blake3::hash(all.join("\n").as_bytes()).to_hex()[..16].to_string()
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

/// A field's whole value, and the filter that selects it (empty for none).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Value {
    pub value: String,
    pub filter: String,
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
    /// Frames up to `scanned_to` (exclusive) were checked. `caught_up`: a live capture, and
    /// that is every packet so far; the run goes on as more arrive.
    Progress { scanned_to: u64, caught_up: bool },
    /// Frames up to `scanned_to` (exclusive, 0-based count) were checked.
    Done {
        scanned_to: u64,
        matched: u64,
        cancelled: bool,
        /// Filtered as packets arrived (a live capture that has now ended): matches can
        /// change now that later frames are known, so apply it again. Otherwise filters wait
        /// for the whole file.
        one_pass: bool,
        error: Option<String>,
    },
}

/// What to mark or unmark: runs of frames, 1-based.
type MarkOrder = (MarkKind, bool, Vec<(u32, u32)>);
type FilterSink = Box<dyn FnMut(FilterEvent) + Send>;

/// A search: see [`Engine::find`]. Frames are 0-based, `to` is the last one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Search {
    pub what: String,
    pub place: FindIn,
    pub how: FindHow,
    pub from: u64,
    pub to: Option<u64>,
    /// The packet `${field}` references read.
    pub selected: Option<u64>,
}

/// Which stream [`Engine::follow`] is to follow.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Which {
    /// The one this packet (0-based) is in.
    Of(u64),
    /// By number, with the sub-stream for the protocols that have those.
    Number(u32, Option<u32>),
}

#[derive(Clone, Debug)]
pub enum FollowEvent {
    /// What is followed: at the start, and at the end with what has become known.
    Stream(Stream),
    /// Its next bytes. Packet numbers start at 1.
    Data(Vec<StreamPart>),
    /// Frames up to `scanned_to` (exclusive) were looked at.
    Progress { scanned_to: u64 },
    /// `one_pass`: collected as packets arrived (a live capture).
    Done {
        cancelled: bool,
        one_pass: bool,
        error: Option<String>,
    },
}

/// What [`Engine::stats`] answers with, over time.
#[derive(Clone, Debug)]
pub enum StatsEvent {
    /// A table, or more rows of the one with the same id.
    Table(Table),
    Points(Points),
    Properties(Box<Properties>),
    /// What [`Engine::sessions`] is made of.
    Parts(Vec<Part>),
    /// Frames up to `scanned_to` (exclusive) were looked at.
    Progress {
        scanned_to: u64,
    },
    /// `matched`: the packets counted, or what an export wrote. `one_pass`: counted before the
    /// whole file was read (a live capture).
    Done {
        matched: u64,
        cancelled: bool,
        one_pass: bool,
        error: Option<String>,
    },
}

/// What [`Engine::sessions`] answers with, over time.
#[derive(Clone, Debug)]
pub enum SessionsEvent {
    Progress {
        scanned_to: u64,
    },
    /// `one_pass`: made before the whole file was read (a live capture).
    Done {
        sessions: Option<Box<sessions::Sessions>>,
        one_pass: bool,
        error: Option<String>,
    },
}

type StatsSink = Box<dyn FnMut(StatsEvent) + Send>;

fn never_counted(why: &str) -> StatsEvent {
    StatsEvent::Done {
        matched: 0,
        cancelled: false,
        one_pass: false,
        error: Some(why.to_string()),
    }
}

type FollowSink = Box<dyn FnMut(FollowEvent) + Send>;

/// The end of a run that never got to do anything.
fn never_ran(why: &str) -> FilterEvent {
    FilterEvent::Done {
        scanned_to: 0,
        matched: 0,
        cancelled: false,
        one_pass: false,
        error: Some(why.to_string()),
    }
}

fn never_followed(why: &str) -> FollowEvent {
    FollowEvent::Done {
        cancelled: false,
        one_pass: false,
        error: Some(why.to_string()),
    }
}

enum Pending {
    Reply(mpsc::Sender<Message>),
    Filter(FilterSink),
    Follow(FollowSink),
    Stats(StatsSink),
}

impl Pending {
    fn fail(self, req: u32, why: &str) {
        match self {
            Pending::Reply(tx) => {
                let _ = tx.send(Message::Error {
                    req,
                    message: why.to_string(),
                });
            }
            Pending::Filter(mut sink) => sink(never_ran(why)),
            Pending::Follow(mut sink) => sink(never_followed(why)),
            Pending::Stats(mut sink) => sink(never_counted(why)),
        }
    }
}

struct Peek {
    proc: Option<WorkerProc>,
    /// Incremented per peek worker; a reader only cleans up its own.
    generation: u64,
    /// Requests sent to the current peek worker (failed if it dies).
    reqs: Vec<u32>,
}

struct Shared {
    cfg: EngineConfig,
    wake: Arc<dyn Fn() + Send + Sync>,
    main: Mutex<Option<WorkerProc>>,
    peek: Mutex<Peek>,
    pending: Mutex<HashMap<u32, Pending>>,
    next_req: AtomicU32,
    /// Rows available to the packet list (sealed blocks + live tail).
    rows: AtomicU64,
    /// Unsealed rows after the last sealed block.
    tail: Mutex<Vec<ColRow>>,
    writers: Mutex<Option<ColsWriter>>,
    /// Writes the protocol index as the worker finds it.
    index: Mutex<Option<ProtosWriter>>,
    /// Packets indexed so far.
    indexed: AtomicU64,
    /// The rows' colors and severities, which the worker finds as it makes the index: rows
    /// without text in a folder of their own ([`MARKS`]).
    marks: Mutex<Option<ColsWriter>>,
    marks_reader: Mutex<Option<ColsReader>>,
    /// Packets that have them.
    marked: AtomicU64,
    index_crashes: AtomicUsize,
    reader: Mutex<Option<ColsReader>>,
    protos: Mutex<Vec<String>>,
    state: Mutex<Pass1State>,
    quarantined: Mutex<Vec<u32>>,
    /// Frames whose tree or filter dissection crashed: Pass 1 keeps them, trees and
    /// filters skip them (1-based).
    visited_quarantined: Mutex<Vec<u32>>,
    /// Which worker answered the roots of the frame whose tree is open: child ids only
    /// mean something to that worker.
    tree_src: Mutex<Option<(u64, bool)>>,
    advance: AtomicU32,
    fields: Mutex<Option<Arc<Vec<Field>>>>,
    shutting_down: AtomicBool,
    /// Incremented per main-worker incarnation; stale reader threads stop.
    incarnation: AtomicU64,
    /// Frames the main worker has dissected in this session (its session frontier).
    session: AtomicU64,
    /// The main worker has read the whole file in this session.
    session_done: AtomicBool,
    /// Bumped whenever rows already handed out may have changed (cache rebuilt, cut back).
    epoch: AtomicU64,
    /// Main-worker restarts so far (crashes and unexplained exits).
    restarts: AtomicUsize,
    /// Pass 1 stopped on a read error (kept so the finished cache records it).
    pass1_error: Mutex<Option<String>>,
    /// The worker stops after this frame (1-based count; 0: at the end of the file). Set when
    /// the frame after it can't be got past.
    last_frame: AtomicU32,
    /// The worker couldn't open the capture.
    refused: AtomicBool,
    /// libwireshark's warnings: all so far (a restarted worker repeats them), and how many of
    /// them [`Engine::take_notices`] has given out.
    notices: Mutex<(Vec<String>, usize)>,
    /// The cache record of a finished Pass 1: (frames, the capture's stamp).
    saved: Mutex<Option<(u64, Option<String>)>>,
    /// The cache record has Pass 0's hash.
    hash_recorded: AtomicBool,
    /// The capture's stamp when this session started.
    stamp: Option<String>,
    /// Settings the worker said it read, once its Hello arrives.
    config: Mutex<Vec<ConfigInput>>,
    /// The current `session_<n>/` folder: sidecars, breadcrumb and worker logs.
    sdir: Mutex<PathBuf>,
    /// The field each tree node id handed out for one frame names: (frame, id -> abbrev).
    tree_names: Mutex<(u64, HashMap<u32, String>)>,
    /// Held for as long as this engine uses `sdir` (see [`lock_session`]).
    session_lock: Mutex<Option<std::fs::File>>,
    /// Prefix of this engine's worker files (breadcrumb, logs).
    tag: String,
    memory: Mutex<MemoryMode>,
    /// The worker runs with [`BOUNDED_PREFS`].
    bounded: AtomicBool,
    /// Why the worker was just stopped by us; its reader thread takes it from there.
    stopped_for: Mutex<Option<StoppedFor>>,
    forecast: Mutex<Option<Forecast>>,
    /// The packets the user marked, as told: a restarted worker is told again.
    user_marks: Mutex<Vec<MarkOrder>>,
    /// The analysis went over to [`BOUNDED_PREFS`] by itself.
    ran_out: AtomicBool,
}

#[derive(Clone, Copy, Debug)]
enum StoppedFor {
    /// Start over with these settings.
    Bounded(bool),
    /// The memory is full: end the analysis at an earlier packet.
    Memory,
}

pub struct Engine {
    s: Arc<Shared>,
}

impl Engine {
    /// Starts dissecting `cfg.capture`. `wake` runs (on a background thread) whenever
    /// rows, state or replies change.
    pub fn start(cfg: EngineConfig, wake: impl Fn() + Send + Sync + 'static) -> io::Result<Engine> {
        // The worker runs from its own folder: relative paths would point elsewhere.
        let mut cfg = cfg;
        cfg.capture = std::path::absolute(&cfg.capture)?;
        cfg.cache_dir = std::path::absolute(&cfg.cache_dir)?;
        let root = cfg.cache_dir.clone();
        std::fs::create_dir_all(&root).map_err(|e| {
            let what = format!("the cache folder {} can't be created: {e}", root.display());
            io::Error::new(e.kind(), what)
        })?;
        let mut n = current_session(&root);
        let mut dir = session_dir(&root, n);
        // The folder is ours only while we hold its lock: another engine on the same file
        // (a second window) gets a folder of its own rather than writing into this one.
        let mut lock = if dir.exists() {
            // Another window may be closing this file right now: give it a moment rather
            // than dissect the file again. (Engine::close frees the lock at once.)
            let t = std::time::Instant::now();
            loop {
                match lock_session(&dir) {
                    // Another window may tidy the folder away at any point: then it isn't
                    // the one others would find.
                    Ok(Some(l)) => break dir.join("lock").exists().then_some(l),
                    Err(e) if packetide_core::cache::removed_meanwhile(&e) => break None,
                    Err(e) => return Err(e),
                    Ok(None) if t.elapsed() < Duration::from_millis(100) => {
                        std::thread::sleep(Duration::from_millis(10))
                    }
                    Ok(None) => break None,
                }
            }
        } else {
            None
        };
        let stamp = capture_stamp(&cfg.capture);
        let mut meta = lock.as_ref().and_then(|_| Meta::read(&dir));
        let bounded = match cfg.memory {
            MemoryMode::Auto => meta
                .as_ref()
                .is_some_and(|m| m.prefs == cfg.prefs_key(true)),
            m => m == MemoryMode::Bounded,
        };
        // Sidecars from another file, other preferences or other settings are useless,
        // complete or not: start over.
        let key_ok = meta.as_ref().is_some_and(|m| {
            stamp.is_some()
                && m.stamp == stamp
                && m.prefs == cfg.prefs_key(bounded)
                && m.env == env_key(&cfg.worker)
                && m.config == config_key(&m.inputs)
                // There may be more memory this time.
                && !m.error.as_ref().is_some_and(|e| e.starts_with(MEMORY_FULL))
                // The content check fails closed: without both hashes the file can't be
                // shown to be the one dissected.
                && matches!((&m.blake3, pass0_blake3(&cfg)), (Some(a), Some(b)) if *a == b)
        });
        if !key_ok || lock.is_none() {
            // A fresh folder rather than deleting files a reader may still hold open
            // (Windows refuses that).
            let (n2, d, l) = new_session(&root)?;
            (n, dir, lock) = (n2, d, Some(l));
            meta = None;
        }
        // Best effort: without it the next open only starts over.
        let _ = set_current_session(&root, n);
        remove_stale_sessions(&root);
        remove_worker_files(&dir);
        let complete = !cfg.live
            && meta.as_ref().is_some_and(|m| m.complete)
            && ColsReader::open(&dir)
                .is_ok_and(|r| Some(r.rows()) == meta.as_ref().map(|m| m.frames));
        let s = Arc::new(Shared {
            wake: Arc::new(wake),
            main: Mutex::new(None),
            pending: Mutex::new(HashMap::new()),
            next_req: AtomicU32::new(1),
            rows: AtomicU64::new(0),
            tail: Mutex::new(Vec::new()),
            writers: Mutex::new(None),
            index: Mutex::new(None),
            indexed: AtomicU64::new(0),
            marks: Mutex::new(None),
            marks_reader: Mutex::new(None),
            marked: AtomicU64::new(ColsReader::open(&dir.join(MARKS)).map_or(0, |r| r.rows())),
            index_crashes: AtomicUsize::new(0),
            reader: Mutex::new(None),
            protos: Mutex::new(Vec::new()),
            state: Mutex::new(Pass1State::Running),
            quarantined: Mutex::new(
                meta.as_ref()
                    .map(|m| m.quarantined.clone())
                    .unwrap_or_default(),
            ),
            visited_quarantined: Mutex::new(
                meta.as_ref()
                    .map(|m| m.visited_quarantined.clone())
                    .unwrap_or_default(),
            ),
            tree_src: Mutex::new(None),
            advance: AtomicU32::new(if cfg.live || cfg.start_paused {
                0
            } else {
                u32::MAX
            }),
            fields: Mutex::new(None),
            shutting_down: AtomicBool::new(false),
            incarnation: AtomicU64::new(0),
            session: AtomicU64::new(0),
            session_done: AtomicBool::new(false),
            epoch: AtomicU64::new(0),
            restarts: AtomicUsize::new(0),
            pass1_error: Mutex::new(None),
            last_frame: AtomicU32::new(meta.as_ref().map_or(0, |m| m.last_frame)),
            saved: Mutex::new(None),
            refused: AtomicBool::new(false),
            notices: Mutex::default(),
            hash_recorded: AtomicBool::new(false),
            stamp,
            sdir: Mutex::new(dir.clone()),
            session_lock: Mutex::new(lock),
            tag: {
                static N: AtomicU32 = AtomicU32::new(0);
                format!(
                    "{}-{}",
                    std::process::id(),
                    N.fetch_add(1, Ordering::Relaxed)
                )
            },
            tree_names: Mutex::new((u64::MAX, HashMap::new())),
            config: Mutex::new(Vec::new()),
            peek: Mutex::new(Peek {
                proc: None,
                generation: 0,
                reqs: Vec::new(),
            }),
            memory: Mutex::new(cfg.memory),
            bounded: AtomicBool::new(bounded),
            stopped_for: Mutex::new(None),
            user_marks: Mutex::new(Vec::new()),
            forecast: Mutex::new(None),
            ran_out: AtomicBool::new(false),
            cfg,
        });

        let emit_from = if complete {
            // Instant reopen: the list comes from the sidecars; the worker only rebuilds
            // its session state for trees and filters.
            let m = meta.as_ref().unwrap();
            s.rows.store(m.frames, Ordering::Release);
            *s.config.lock().unwrap() = m.inputs.clone();
            *s.state.lock().unwrap() = match &m.error {
                Some(e) => Pass1State::Failed(e.clone()),
                None => Pass1State::Done,
            };
            *s.pass1_error.lock().unwrap() = m.error.clone();
            *s.saved.lock().unwrap() = Some((m.frames, m.stamp.clone()));
            m.frames + 1
        } else {
            if let Some(m) = &meta {
                *s.config.lock().unwrap() = m.inputs.clone();
            }
            s.open_writers()? + 1
        };
        s.spawn_main(emit_from)?;
        let weak = Arc::downgrade(&s);
        std::thread::Builder::new()
            .name("worker-memory".into())
            .spawn(move || watch_memory(weak))?;
        Ok(Engine { s })
    }

    /// The analysis leaves out what takes the most memory ([`MemoryMode::Bounded`], or the
    /// computer ran out of it): no TCP sequence analysis or timestamps between a stream's
    /// packets, no reassembled HTTP bodies.
    pub fn bounded(&self) -> bool {
        self.s.bounded.load(Ordering::Acquire)
    }

    /// The computer ran out of memory, so the analysis started over bounded.
    pub fn ran_out_of_memory(&self) -> bool {
        self.s.ran_out.load(Ordering::Acquire)
    }

    /// Bytes the worker has allocated. None: it isn't running, or this system can't tell.
    pub fn memory_used(&self) -> Option<u64> {
        let g = self.s.main.lock().unwrap();
        Some(memory::sample(&g.as_ref()?.child, self.s.cfg.memory_limit)?.worker)
    }

    /// Set once the capture looks like it needs more memory than there is, unless bounded.
    pub fn memory_forecast(&self) -> Option<Forecast> {
        *self.s.forecast.lock().unwrap()
    }

    /// Changes the memory mode. If that changes what is analyzed, the analysis starts over
    /// from the first packet (a session can't drop part of its state midway): rows go back
    /// to none, [`Engine::epoch`] changes and requests under way fail.
    pub fn set_memory(&self, mode: MemoryMode) {
        *self.s.memory.lock().unwrap() = mode;
        let want = match mode {
            MemoryMode::Auto => return,
            m => m == MemoryMode::Bounded,
        };
        if want != self.bounded() {
            self.s.stop_worker(StoppedFor::Bounded(want));
        }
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

    /// A live capture that is still running (filters then work in one pass).
    pub fn is_live(&self) -> bool {
        self.s.cfg.live && self.s.advance.load(Ordering::Relaxed) != u32::MAX
    }

    /// While the worker is rebuilding its session after an instant reopen:
    /// `Some((frames re-dissected, total))`. Trees near the end come from the peek worker
    /// (provisional) and filters stream as it goes.
    pub fn warming(&self) -> Option<(u64, u64)> {
        let total = self.rows();
        let done = self.s.session.load(Ordering::Acquire);
        (self.state() != Pass1State::Running
            && !self.s.session_done.load(Ordering::Acquire)
            && self.s.main.lock().unwrap().is_some()
            && done < total)
            .then_some((done, total))
    }

    /// While the worker finds out which packets have which protocols (after the analysis, when
    /// nothing else needs it): `Some((packets done, total))`. Filters work meanwhile; they skip
    /// what they can in the part that is done.
    pub fn indexing(&self) -> Option<(u64, u64)> {
        let (done, total) = (self.s.indexed.load(Ordering::Acquire), self.rows());
        (self.s.cfg.shortcuts
            && self.session_done()
            && done < total
            && self.s.index_crashes.load(Ordering::Acquire) < MAX_INDEX_CRASHES)
            .then_some((done, total))
    }

    /// [`Engine::block`] has every row's color and severity (or won't get more of them). The
    /// analysis leaves them out, as Wireshark's does: finding them takes longer than all the
    /// rest. Until then [`Engine::rows_now`] has those of the rows on screen.
    pub fn marked(&self) -> bool {
        self.state() != Pass1State::Running
            && (self.s.marked.load(Ordering::Acquire) >= self.rows()
                || self.session_done() && self.indexing().is_none())
    }

    /// How many rows, from the first, have their color and severity in [`Engine::block`].
    pub fn marked_rows(&self) -> u64 {
        if self.marked() {
            return self.rows();
        }
        self.s.marked.load(Ordering::Acquire).min(self.rows())
    }

    /// Changes whenever rows already read through [`Engine::block`] may be stale (the
    /// cache was rebuilt or cut back after a crash). Drop cached blocks when it moves.
    pub fn epoch(&self) -> u64 {
        self.s.epoch.load(Ordering::Acquire)
    }

    /// Frames (0-based) whose dissection crashed the worker and were skipped.
    pub fn quarantined(&self) -> Vec<u64> {
        let mut v: Vec<u64> = self
            .s
            .quarantined
            .lock()
            .unwrap()
            .iter()
            .chain(self.s.visited_quarantined.lock().unwrap().iter())
            .map(|&f| f as u64 - 1)
            .collect();
        v.sort_unstable();
        v.dedup();
        v
    }

    /// What libwireshark has warned about since this was last asked: a bad line in the
    /// profile, a coloring rule that doesn't compile, a damaged part of the file.
    pub fn take_notices(&self) -> Vec<String> {
        let mut g = self.s.notices.lock().unwrap();
        let (all, given) = &mut *g;
        let from = std::mem::replace(given, all.len());
        all[from..].to_vec()
    }

    /// Canonical protocol filter names by dense id (from the worker's registry).
    pub fn protocols(&self) -> Vec<String> {
        self.s.protos.lock().unwrap().clone()
    }

    /// The current `session_<n>/` folder (sidecars, breadcrumb, worker logs).
    pub fn session_dir(&self) -> PathBuf {
        self.s.sdir()
    }

    /// The main worker's breadcrumb file.
    pub fn breadcrumb(&self) -> PathBuf {
        self.s.breadcrumb_path()
    }

    /// Column block `block` (rows `block*4096 ..`), from the sidecar or the live tail.
    /// Call off the UI thread: sealed blocks are read from disk.
    pub fn block(&self, block: usize) -> io::Result<Option<ColBlock>> {
        let mut b = self.text_block(block)?;
        if let Some(b) = &mut b
            && let Some(m) = self.marks_block(block)
        {
            b.mark(&m);
        }
        Ok(b)
    }

    fn marks_block(&self, block: usize) -> Option<ColBlock> {
        if self.s.marked.load(Ordering::Acquire) <= block as u64 * BLOCK_ROWS as u64 {
            return None;
        }
        let dir = self.s.sdir().join(MARKS);
        let mut g = self.s.marks_reader.lock().unwrap();
        if g.is_none() {
            *g = ColsReader::open(&dir).ok();
        }
        let r = g.as_mut()?;
        if block >= r.blocks() {
            r.refresh(&dir).ok()?;
        }
        r.read_block(block).ok()
    }

    fn text_block(&self, block: usize) -> io::Result<Option<ColBlock>> {
        let rows = self.rows();
        let start = block as u64 * BLOCK_ROWS as u64;
        if start >= rows {
            return Ok(None);
        }
        let dir = &self.s.sdir();
        let mut g = self.s.reader.lock().unwrap();
        if g.is_none() {
            *g = Some(ColsReader::open(dir)?);
        }
        let r = g.as_mut().unwrap();
        if block >= r.blocks() {
            r.refresh(dir)?;
        }
        if block < r.blocks() {
            return r.read_block(block).map(Some).inspect_err(|e| {
                if e.kind() == io::ErrorKind::InvalidData {
                    // A damaged sidecar (power loss, disk error): rebuild it next time.
                    let _ = std::fs::remove_file(dir.join(META));
                }
            });
        }
        drop(g);
        // Rows and the tail change together under the tail lock (see on_slice).
        let tail = self.s.tail.lock().unwrap();
        let rows = self.rows();
        Ok(
            (!tail.is_empty() && block == (rows - tail.len() as u64) as usize / BLOCK_ROWS)
                .then(|| cols::block_from_rows(&tail)),
        )
    }

    /// Children of `parent` (0 = protocol roots) in `frame`'s tree. Blocks until answered.
    /// `at` is the frame's block offset from frames.idx, for the peek worker; None if it
    /// can't dissect the frame on its own (the file describes its interface further in).
    /// `WouldBlock`: neither worker can answer yet; ask again once [`Engine::reached`].
    pub fn tree(
        &self,
        frame: u64,
        at: Option<u64>,
        parent: u32,
        timeout: Duration,
    ) -> io::Result<Tree> {
        // Child ids belong to the worker that numbered the roots: ask that one again.
        let src = *self.s.tree_src.lock().unwrap();
        let peek = match src {
            Some((f, peek)) if parent != 0 && f == frame => peek,
            _ => self.use_peek(frame),
        };
        let file_off = self.peek_offset(peek, at)?;
        let provisional = self.provisional(peek);
        // What `parent` named when we handed it out, for the worker to check.
        let parent_abbrev = match &*self.s.tree_names.lock().unwrap() {
            (f, names) if parent != 0 && *f == frame => {
                names.get(&parent).cloned().unwrap_or_default()
            }
            _ => String::new(),
        };
        let m = self.s.call(peek, timeout, |req| Request::Tree {
            req,
            frame: frame as u32 + 1,
            file_off,
            parent,
            parent_abbrev: parent_abbrev.clone(),
        })?;
        match m {
            Message::Tree { nodes, .. } => {
                let mut g = self.s.tree_names.lock().unwrap();
                if parent == 0 {
                    *self.s.tree_src.lock().unwrap() = Some((frame, peek));
                    *g = (frame, HashMap::new());
                }
                if g.0 == frame {
                    g.1.extend(nodes.iter().map(|n| (n.id, n.abbrev.clone())));
                }
                Ok(Tree { nodes, provisional })
            }
            other => Err(self.request_error(other, peek)),
        }
    }

    /// The whole value of the field `node` of `frame`'s open tree (its label is cut at 240
    /// characters).
    pub fn value(
        &self,
        frame: u64,
        at: Option<u64>,
        node: u32,
        timeout: Duration,
    ) -> io::Result<Value> {
        let peek = match *self.s.tree_src.lock().unwrap() {
            Some((f, peek)) if f == frame => peek,
            _ => return Err(io::Error::other("the packet's tree isn't open")),
        };
        let file_off = self.peek_offset(peek, at)?;
        let abbrev = match &*self.s.tree_names.lock().unwrap() {
            (f, names) if *f == frame => names.get(&node).cloned().unwrap_or_default(),
            _ => String::new(),
        };
        let m = self.s.call(peek, timeout, |req| Request::Value {
            req,
            frame: frame as u32 + 1,
            file_off,
            node,
            abbrev,
        })?;
        match m {
            Message::Value { value, filter, .. } => Ok(Value { value, filter }),
            other => Err(self.request_error(other, peek)),
        }
    }

    /// What `frame` belongs to. The preview worker sees the packet alone, so from it only
    /// the filters are any good: no conversation and no related packets then.
    pub fn about(&self, frame: u64, at: Option<u64>, timeout: Duration) -> io::Result<About> {
        let peek = self.use_peek(frame);
        let file_off = self.peek_offset(peek, at)?;
        let m = self.s.call(peek, timeout, |req| Request::About {
            req,
            frame: frame as u32 + 1,
            file_off,
        })?;
        match m {
            Message::About { about, .. } if peek => Ok(About {
                columns: about.columns,
                conversations: about.conversations,
                ..Default::default()
            }),
            Message::About { about, .. } => Ok(about),
            other => Err(self.request_error(other, peek)),
        }
    }

    /// The field of `frame`'s open tree that byte `offset` of its data source `source` belongs
    /// to: node ids from the root down, empty for none.
    pub fn field_at(
        &self,
        frame: u64,
        at: Option<u64>,
        source: usize,
        offset: usize,
        timeout: Duration,
    ) -> io::Result<Vec<u32>> {
        let peek = match *self.s.tree_src.lock().unwrap() {
            Some((f, peek)) if f == frame => peek,
            _ => return Err(io::Error::other("the packet's tree isn't open")),
        };
        let file_off = self.peek_offset(peek, at)?;
        let m = self.s.call(peek, timeout, |req| Request::FieldAt {
            req,
            frame: frame as u32 + 1,
            file_off,
            source: source as u32,
            offset: offset as u32,
        })?;
        match m {
            Message::FieldAt { path, .. } => Ok(path),
            other => Err(self.request_error(other, peek)),
        }
    }

    /// The offset to send with a request, or `WouldBlock` if the peek worker would need one.
    fn peek_offset(&self, peek: bool, at: Option<u64>) -> io::Result<u64> {
        if peek && at.is_none() {
            return Err(not_yet());
        }
        Ok(at.unwrap_or(0))
    }

    /// The peek worker reads one packet in the middle of the file. What it can't make sense
    /// of may only need what comes before: not an error until the main worker says so.
    fn request_error(&self, m: Message, peek: bool) -> io::Error {
        if peek { not_yet() } else { reply_error(m) }
    }

    /// The main worker has dissected `frame` in this session.
    pub fn reached(&self, frame: u64) -> bool {
        self.session_done() || self.s.session.load(Ordering::Acquire) > frame
    }

    /// Counts the main worker's starts: requests that failed when it crashed are worth
    /// asking again of the next one, and a filter must be applied to it again.
    pub fn incarnation(&self) -> u64 {
        self.s.incarnation.load(Ordering::Acquire)
    }

    /// Pass 0 has finished: records its hash with a Pass 1 cache that didn't have it yet, so
    /// that this session can be continued or reused.
    pub fn pass0_done(&self) {
        let _ = self.s.record_hash();
    }

    pub fn bytes(&self, frame: u64, at: Option<u64>, timeout: Duration) -> io::Result<Bytes> {
        let peek = self.use_peek(frame);
        let file_off = self.peek_offset(peek, at)?;
        let provisional = self.provisional(peek);
        let m = self.s.call(peek, timeout, |req| Request::Bytes {
            req,
            frame: frame as u32 + 1,
            file_off,
        })?;
        match m {
            Message::Bytes { sources, .. } => Ok(Bytes {
                sources,
                provisional,
            }),
            other => Err(self.request_error(other, peek)),
        }
    }

    /// Up to `count` packet-list rows from `first` as they are with the whole file known.
    /// Pass 1 writes a row before the frames after it are read, so it can lack "reply in",
    /// reassembly, or a protocol and coloring rule that show up later. None until the
    /// worker has read the whole file; a None row couldn't be dissected again (keep Pass
    /// 1's).
    pub fn final_rows(
        &self,
        first: u64,
        count: u32,
        timeout: Duration,
    ) -> io::Result<Option<Vec<Option<FinalRow>>>> {
        if !self.session_done() {
            return Ok(None);
        }
        self.rows_now(first, count, timeout)
    }

    /// As [`Engine::final_rows`], but with what is known of the file so far: what Wireshark
    /// shows of a file it is still loading. None if the worker hasn't got to `first` yet; only
    /// the rows it has got to.
    pub fn rows_now(
        &self,
        first: u64,
        count: u32,
        timeout: Duration,
    ) -> io::Result<Option<Vec<Option<FinalRow>>>> {
        if !self.session_done() && first >= self.dissected() {
            return Ok(None);
        }
        let m = self.s.call(false, timeout, |req| Request::Rows {
            req,
            first: first as u32 + 1,
            count,
        })?;
        match m {
            Message::Rows { rows, .. } => Ok(Some(rows)),
            other => Err(reply_error(other)),
        }
    }

    /// What custom columns (fields, or expressions) show for `frames`, a text for each column.
    /// None while the worker hasn't got to all of them.
    pub fn cells(
        &self,
        frames: &[u64],
        columns: &[String],
        timeout: Duration,
    ) -> io::Result<Option<Vec<Vec<String>>>> {
        self.cells_or_filters(false, frames, columns, timeout)
    }

    /// A filter for what each custom column shows for `frame`, empty for none.
    pub fn cell_filters(
        &self,
        frame: u64,
        columns: &[String],
        timeout: Duration,
    ) -> io::Result<Option<Vec<String>>> {
        let rows = self.cells_or_filters(true, &[frame], columns, timeout)?;
        Ok(rows.and_then(|r| r.into_iter().next()))
    }

    fn cells_or_filters(
        &self,
        filters: bool,
        frames: &[u64],
        columns: &[String],
        timeout: Duration,
    ) -> io::Result<Option<Vec<Vec<String>>>> {
        let so_far = self.dissected();
        if !self.session_done() && frames.iter().any(|f| *f >= so_far) {
            return Ok(None);
        }
        let m = self.s.call(false, timeout, |req| Request::Cells {
            req,
            filters,
            frames: frames.iter().map(|f| *f as u32 + 1).collect(),
            columns: columns.to_vec(),
        })?;
        match m {
            Message::Cells { rows, .. } => Ok(Some(rows)),
            other => Err(reply_error(other)),
        }
    }

    /// What Decode As can change about a packet: the tables it has values in. `at` as for
    /// [`Engine::about`].
    pub fn decode_as(
        &self,
        frame: u64,
        at: Option<u64>,
        timeout: Duration,
    ) -> io::Result<Vec<DecodeTable>> {
        let peek = self.use_peek(frame);
        let file_off = self.peek_offset(peek, at)?;
        let m = self.s.call(peek, timeout, |req| Request::DecodeAs {
            req,
            frame: frame as u32 + 1,
            file_off,
        })?;
        match m {
            Message::DecodeAs { tables, .. } => Ok(tables),
            other => Err(self.request_error(other, peek)),
        }
    }

    /// Packets the worker has dissected in this session.
    pub fn dissected(&self) -> u64 {
        self.s.session.load(Ordering::Acquire)
    }

    /// The worker has read the whole file in this session: [`Engine::final_rows`] can
    /// answer.
    pub fn session_done(&self) -> bool {
        self.s.session_done.load(Ordering::Acquire)
    }

    /// How many packets libwiretap finds in the capture, once the worker has read all of it:
    /// `Some(Ok(n))`, or `Some(Err(()))` if it refuses the file. None while that isn't known.
    /// The packet index must agree, or rows and packets don't belong together.
    pub fn file_packets(&self) -> Option<Result<u64, ()>> {
        if self.s.refused.load(Ordering::Acquire) {
            return Some(Err(()));
        }
        // Read before the session counter: it is set after it.
        if !self.session_done() || self.s.last_frame.load(Ordering::Acquire) != 0 {
            return None;
        }
        Some(Ok(self.s.session.load(Ordering::Acquire)))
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
    /// on a background thread. `selected` is the packet whose values `${field}` references
    /// take (0-based). Returns an id for [`Engine::cancel_filter`].
    ///
    /// Trees shown afterwards agree with the filtered list ("time since the previous
    /// displayed packet"); an empty filter takes that back.
    pub fn apply_filter(
        &self,
        expr: &str,
        from: u64,
        selected: Option<u64>,
        sink: impl FnMut(FilterEvent) + Send + 'static,
    ) -> u32 {
        self.s.run(Pending::Filter(Box::new(sink)), |req| {
            Request::ApplyFilter {
                req,
                from: from as u32 + 1,
                selected: selected.map_or(0, |f| f as u32 + 1),
                expr: expr.to_string(),
            }
        })
    }

    /// Looks for packets without touching the applied filter: events as for
    /// [`Engine::apply_filter`], stopped by [`Engine::cancel_filter`] or by the next search or
    /// followed stream.
    pub fn find(&self, s: &Search, sink: impl FnMut(FilterEvent) + Send + 'static) -> u32 {
        self.s
            .run(Pending::Filter(Box::new(sink)), |req| Request::Find {
                req,
                from: s.from as u32 + 1,
                to: s.to.map_or(u32::MAX, |f| f as u32 + 1),
                selected: s.selected.map_or(0, |f| f as u32 + 1),
                place: s.place,
                how: s.how,
                what: s.what.clone(),
            })
    }

    /// The first field of `frame`'s open tree whose text has `what`: node ids from the root
    /// down, empty for none.
    pub fn find_field(
        &self,
        frame: u64,
        at: Option<u64>,
        what: &str,
        how: FindHow,
        timeout: Duration,
    ) -> io::Result<Vec<u32>> {
        let peek = match *self.s.tree_src.lock().unwrap() {
            Some((f, peek)) if f == frame => peek,
            _ => return Err(io::Error::other("the packet's tree isn't open")),
        };
        let file_off = self.peek_offset(peek, at)?;
        let m = self.s.call(peek, timeout, |req| Request::FindField {
            req,
            frame: frame as u32 + 1,
            file_off,
            how,
            what: what.to_string(),
        })?;
        match m {
            Message::FieldAt { path, .. } => Ok(path),
            other => Err(self.request_error(other, peek)),
        }
    }

    /// Collects the bytes of a stream of `protocol` (a filter name, see [`About::streams`]).
    /// Stopped like a search, and stops one.
    pub fn follow(
        &self,
        protocol: &str,
        which: Which,
        sink: impl FnMut(FollowEvent) + Send + 'static,
    ) -> u32 {
        self.s
            .run(Pending::Follow(Box::new(sink)), |req| Request::Follow {
                req,
                frame: match which {
                    Which::Of(f) => f as u32 + 1,
                    Which::Number(..) => 0,
                },
                stream: match which {
                    Which::Of(_) => None,
                    Which::Number(n, sub) => Some((n, sub)),
                },
                protocol: protocol.to_string(),
            })
    }

    /// Counts something over the capture, or over the packets the applied filter displays.
    /// Events arrive on a background thread; [`Engine::cancel_filter`] stops it. Several run
    /// one after the other.
    pub fn stats(
        &self,
        what: Stats,
        displayed: bool,
        sink: impl FnMut(StatsEvent) + Send + 'static,
    ) -> u32 {
        self.s
            .run(Pending::Stats(Box::new(sink)), |req| Request::Stats {
                req,
                displayed,
                what,
            })
    }

    /// Finds the DoIP and SOME/IP sessions. Runs as [`Engine::stats`] does.
    pub fn sessions(&self, mut sink: impl FnMut(SessionsEvent) + Send + 'static) -> u32 {
        let mut reader = Some(sessions::Reader::default());
        self.stats(Stats::Sessions, false, move |ev| match ev {
            StatsEvent::Parts(parts) => {
                if let Some(r) = &mut reader {
                    r.read(parts);
                }
            }
            StatsEvent::Progress { scanned_to } => sink(SessionsEvent::Progress { scanned_to }),
            StatsEvent::Done {
                cancelled,
                one_pass,
                error,
                ..
            } => {
                let whole = reader.take().filter(|_| !cancelled && error.is_none());
                sink(SessionsEvent::Done {
                    sessions: whole.map(|r| Box::new(r.finish())),
                    one_pass,
                    error,
                });
            }
            _ => {}
        })
    }

    /// Writes a file. Events and [`Engine::cancel_filter`] are as for [`Engine::stats`], with
    /// which it takes turns: progress, and how much was written. Nothing is left of a file that
    /// isn't finished, and one that was there stays as it was.
    pub fn export(&self, what: Export, sink: impl FnMut(StatsEvent) + Send + 'static) -> u32 {
        self.s
            .run(Pending::Stats(Box::new(sink)), |req| Request::Export {
                req,
                what,
            })
    }

    /// Marks packets (0-based, first and last of each run) or makes them time references, or
    /// takes that back. Filters applied and trees opened afterwards know.
    pub fn mark(&self, what: MarkKind, on: bool, runs: &[(u64, u64)]) {
        let runs: Vec<_> = runs
            .iter()
            .map(|(a, b)| (*a as u32 + 1, *b as u32 + 1))
            .collect();
        self.s.mark(what, on, runs);
    }

    /// Takes every mark (or time reference) back.
    pub fn unmark_all(&self, what: MarkKind) {
        self.s.mark(what, false, vec![(1, u32::MAX)]);
    }

    pub fn cancel_filter(&self, req: u32) {
        self.s.send_main(&Request::Cancel { req });
    }

    /// An answer is provisional unless the stateful worker has read the whole file: until
    /// then a frame's tree can still change (reassembly, conversations, decryption).
    fn provisional(&self, peek: bool) -> bool {
        peek || !self.s.session_done.load(Ordering::Acquire)
    }

    fn use_peek(&self, frame: u64) -> bool {
        !self.s.session_done.load(Ordering::Acquire)
            && frame >= self.s.session.load(Ordering::Acquire) + self.s.cfg.peek_distance
    }
}

impl Engine {
    /// Stops the engine and gives up its cache folder, so the same capture can be opened
    /// again at once even if something still holds this engine. Doesn't wait for the
    /// workers: they are stopped and reaped on a background thread. Later requests fail.
    pub fn close(&self) {
        self.s.shutting_down.store(true, Ordering::Release);
        // From here on nothing of this engine writes to the folder: the sidecar writers are
        // gone, and the other files are only written while holding its lock (the workers'
        // own files have names of their own).
        *self.s.writers.lock().unwrap() = None;
        *self.s.index.lock().unwrap() = None;
        *self.s.marks.lock().unwrap() = None;
        *self.s.marks_reader.lock().unwrap() = None;
        *self.s.reader.lock().unwrap() = None;
        drop(self.s.session_lock.lock().unwrap().take());
        let main = self.s.main.lock().unwrap().take();
        let peek = self.s.peek.lock().unwrap().proc.take();
        let mut procs: Vec<WorkerProc> = main.into_iter().chain(peek).collect();
        if procs.is_empty() {
            return;
        }
        // The workers keep nothing worth saving, and tearing a big session down cleanly
        // takes a while: kill them.
        for p in &mut procs {
            let _ = p.child.kill();
        }
        let s = Arc::clone(&self.s);
        // If there is no thread to spare, the job object (Windows) / init reaps them.
        let _ = std::thread::Builder::new()
            .name("worker-reaper".into())
            .spawn(move || {
                s.fail_pending("the capture was closed");
                for p in &mut procs {
                    let _ = p.child.wait();
                }
            });
    }
}

impl Drop for Engine {
    fn drop(&mut self) {
        self.close();
    }
}

fn not_yet() -> io::Error {
    io::Error::new(
        io::ErrorKind::WouldBlock,
        "This packet's details appear once the dissection reaches it.",
    )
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

    /// Opens the row sidecar for writing. Returns rows kept.
    fn open_writers(&self) -> io::Result<u64> {
        let dir = &self.sdir();
        let (mut c, kept) = ColsWriter::open(dir)?;
        let kept = c.truncate_to(kept)?;
        self.rows.store(kept, Ordering::Release);
        self.tail.lock().unwrap().clear();
        *self.writers.lock().unwrap() = Some(c);
        Ok(kept)
    }

    /// A file only this engine's workers write: a just-closed engine's worker may still be
    /// exiting in the same folder.
    fn own_file(&self, name: &str) -> PathBuf {
        self.sdir().join(format!("{}.{name}", self.tag))
    }

    fn breadcrumb_path(&self) -> PathBuf {
        self.own_file("worker.crumb")
    }

    fn worker_args(&self, peek: bool, emit_from: u64) -> Vec<OsString> {
        // Paths as they are: on Linux a file name need not be UTF-8.
        let mut a: Vec<OsString> = vec!["--serve".into(), self.cfg.capture.clone().into()];
        if peek {
            a.push("--peek".into());
        } else {
            a.push("--breadcrumb".into());
            a.push(self.breadcrumb_path().into());
            a.push("--emit-from".into());
            a.push(emit_from.to_string().into());
            if !self.cfg.shortcuts {
                a.push("--no-shortcuts".into());
            } else if self.index_crashes.load(Ordering::Acquire) >= MAX_INDEX_CRASHES {
                a.push("--no-index".into());
            }
            if self.cfg.live {
                a.push("--live".into());
            }
            let last = self.last_frame.load(Ordering::Acquire);
            if last != 0 {
                a.push("--last-frame".into());
                a.push(last.to_string().into());
            }
            for f in self.quarantined.lock().unwrap().iter() {
                a.push("--skip".into());
                a.push(f.to_string().into());
            }
            for f in self.visited_quarantined.lock().unwrap().iter() {
                a.push("--skip-visited".into());
                a.push(f.to_string().into());
            }
        }
        for p in self.cfg.prefs(self.bounded.load(Ordering::Acquire)) {
            a.push("-o".into());
            a.push(p.into());
        }
        if !self.cfg.options.is_empty() {
            a.push("--options".into());
        }
        a
    }

    fn send_options(&self, proc: &mut process::WorkerProc) -> io::Result<()> {
        if self.cfg.options.is_empty() {
            return Ok(());
        }
        Request::Options(self.cfg.options.clone()).write_to(&mut proc.stdin)
    }

    fn spawn_main(self: &Arc<Self>, emit_from: u64) -> io::Result<()> {
        let _ = std::fs::remove_file(self.breadcrumb_path());
        let args = self.worker_args(false, emit_from);
        let (mut proc, out) =
            process::spawn(&self.cfg.worker, &args, Some(&self.own_file("worker.log")))?;
        self.send_options(&mut proc)?;
        // Held until the worker is in place: a mark made meanwhile is sent to it.
        let marks = self.user_marks.lock().unwrap();
        for (what, on, runs) in marks.iter() {
            Request::Mark {
                what: *what,
                on: *on,
                runs: runs.clone(),
            }
            .write_to(&mut proc.stdin)?;
        }
        let adv = self.advance.load(Ordering::Relaxed);
        if adv > 0 {
            Request::Advance(adv).write_to(&mut proc.stdin)?;
        }
        {
            // Checked under the lock Drop takes after setting the flag: either Drop sees
            // this worker, or this sees the flag.
            let mut g = self.main.lock().unwrap();
            if self.shutting_down.load(Ordering::Acquire) {
                drop(g);
                let _ = proc.child.kill();
                let _ = proc.child.wait();
                return Ok(());
            }
            *g = Some(proc);
        }
        drop(marks);
        let inc = self.incarnation.fetch_add(1, Ordering::AcqRel) + 1;
        let me = Arc::clone(self);
        std::thread::Builder::new()
            .name("worker-rx".into())
            .spawn(move || me.main_reader(out, inc, emit_from))?;
        Ok(())
    }

    /// Sends `r` to the peek worker, starting one if none is running. The check and the
    /// spawn happen under one lock, so concurrent callers share a single worker.
    fn send_peek(self: &Arc<Self>, req: u32, r: &Request) -> io::Result<bool> {
        let mut g = self.peek.lock().unwrap();
        // Checked under the lock Engine::close takes after setting the flag.
        if self.shutting_down.load(Ordering::Acquire) {
            return Ok(false);
        }
        if g.proc.is_none() {
            let args = self.worker_args(true, 0);
            let (mut proc, out) =
                process::spawn(&self.cfg.worker, &args, Some(&self.own_file("peek.log")))?;
            self.send_options(&mut proc)?;
            g.proc = Some(proc);
            g.generation += 1;
            g.reqs.clear();
            let (me, generation) = (Arc::clone(self), g.generation);
            std::thread::Builder::new()
                .name("peek-rx".into())
                .spawn(move || me.peek_reader(out, generation))?;
        }
        let ok = g
            .proc
            .as_mut()
            .is_some_and(|p| r.write_to(&mut p.stdin).is_ok());
        if ok {
            g.reqs.push(req);
        }
        Ok(ok)
    }

    fn send_main(&self, r: &Request) -> bool {
        match self.main.lock().unwrap().as_mut() {
            Some(p) => r.write_to(&mut p.stdin).is_ok(),
            None => false,
        }
    }

    fn mark(&self, what: MarkKind, on: bool, runs: Vec<(u32, u32)>) {
        let mut g = self.user_marks.lock().unwrap();
        if !on && runs == [(1, u32::MAX)] {
            g.retain(|(w, ..)| *w != what);
        } else {
            g.push((what, on, runs.clone()));
        }
        self.send_main(&Request::Mark { what, on, runs });
    }

    /// Starts something the main worker answers with several messages. Returns its number.
    fn run(&self, sink: Pending, build: impl FnOnce(u32) -> Request) -> u32 {
        let req = self.next_req.fetch_add(1, Ordering::Relaxed);
        self.pending.lock().unwrap().insert(req, sink);
        if !self.send_main(&build(req)) {
            let p = self.pending.lock().unwrap().remove(&req);
            if let Some(p) = p {
                p.fail(req, "the dissection engine isn't running");
            }
        }
        req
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
            match self.send_peek(req, &r) {
                Ok(ok) => ok,
                Err(e) => {
                    self.pending.lock().unwrap().remove(&req);
                    return Err(e);
                }
            }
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
            (
                Some(Pending::Filter(mut sink)),
                Message::FilterMatches {
                    scanned_to,
                    caught_up,
                    frames,
                    ..
                },
            ) => {
                // One reader thread delivers a request's events in order, so the sink can
                // run unlocked and go back afterwards.
                drop(g);
                if !frames.is_empty() {
                    sink(FilterEvent::Matches(
                        frames.into_iter().map(|f| f as u64 - 1).collect(),
                    ));
                }
                sink(FilterEvent::Progress {
                    scanned_to: scanned_to as u64,
                    caught_up,
                });
                self.pending
                    .lock()
                    .unwrap()
                    .insert(req, Pending::Filter(sink));
                // Closed meanwhile: whoever failed the others didn't see this one.
                if self.shutting_down.load(Ordering::Acquire) {
                    self.fail_pending("the capture was closed");
                }
            }
            (
                Some(Pending::Filter(mut sink)),
                Message::FilterDone {
                    scanned_to,
                    matched,
                    cancelled,
                    one_pass,
                    error,
                    ..
                },
            ) => {
                drop(g);
                sink(FilterEvent::Done {
                    scanned_to: scanned_to as u64,
                    matched: matched as u64,
                    cancelled,
                    one_pass,
                    error: (!error.is_empty()).then_some(error),
                });
            }
            (Some(Pending::Filter(mut sink)), Message::Error { message, .. }) => {
                drop(g);
                sink(never_ran(&message));
            }
            (Some(Pending::Follow(mut sink)), m) => {
                drop(g);
                let more = match m {
                    Message::Stream { stream, .. } => FollowEvent::Stream(stream),
                    Message::StreamData { parts, .. } => FollowEvent::Data(parts),
                    Message::FilterMatches { scanned_to, .. } => FollowEvent::Progress {
                        scanned_to: scanned_to as u64,
                    },
                    Message::FilterDone {
                        cancelled,
                        one_pass,
                        error,
                        ..
                    } => {
                        return sink(FollowEvent::Done {
                            cancelled,
                            one_pass,
                            error: (!error.is_empty()).then_some(error),
                        });
                    }
                    Message::Error { message, .. } => return sink(never_followed(&message)),
                    _ => return,
                };
                sink(more);
                let mut g = self.pending.lock().unwrap();
                g.insert(req, Pending::Follow(sink));
                drop(g);
                if self.shutting_down.load(Ordering::Acquire) {
                    self.fail_pending("the capture was closed");
                }
            }
            (Some(Pending::Stats(mut sink)), m) => {
                drop(g);
                let more = match m {
                    Message::StatsTable { table, .. } => StatsEvent::Table(table),
                    Message::StatsSeries { points, .. } => StatsEvent::Points(points),
                    Message::Properties { about, .. } => StatsEvent::Properties(about),
                    Message::Sessions { parts, .. } => StatsEvent::Parts(parts),
                    Message::FilterMatches { scanned_to, .. } => StatsEvent::Progress {
                        scanned_to: scanned_to as u64,
                    },
                    Message::FilterDone {
                        matched,
                        cancelled,
                        one_pass,
                        error,
                        ..
                    } => {
                        return sink(StatsEvent::Done {
                            matched: matched as u64,
                            cancelled,
                            one_pass,
                            error: (!error.is_empty()).then_some(error),
                        });
                    }
                    Message::Error { message, .. } => return sink(never_counted(&message)),
                    _ => return,
                };
                sink(more);
                let mut g = self.pending.lock().unwrap();
                g.insert(req, Pending::Stats(sink));
                drop(g);
                if self.shutting_down.load(Ordering::Acquire) {
                    self.fail_pending("the capture was closed");
                }
            }
            (Some(p), _) => {
                g.insert(req, p);
            }
            (None, _) => {}
        }
    }

    /// Fails every outstanding request of the main worker (it is gone). Requests waiting
    /// on the peek worker carry on.
    fn fail_pending(&self, why: &str) {
        let peek_reqs = self.peek.lock().unwrap().reqs.clone();
        let drained: Vec<_> = {
            let mut g = self.pending.lock().unwrap();
            let ids: Vec<u32> = g
                .keys()
                .copied()
                .filter(|r| !peek_reqs.contains(r))
                .collect();
            ids.into_iter()
                .filter_map(|r| g.remove(&r).map(|p| (r, p)))
                .collect()
        };
        for (req, p) in drained {
            p.fail(req, why);
        }
    }

    fn on_slice(&self, first: u32, rows: Vec<Row>) -> io::Result<()> {
        let frontier = (first as u64).saturating_sub(1) + rows.len() as u64;
        self.session.store(frontier, Ordering::Release);
        if rows.is_empty() {
            return Ok(());
        }
        let mut g = self.writers.lock().unwrap();
        let Some(w) = g.as_mut() else { return Ok(()) };
        let want = w.rows() + 1;
        if first as u64 != want {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("rows from packet {first} came where packet {want} belongs"),
            ));
        }
        for r in rows {
            w.push(ColRow {
                src: r.src,
                dst: r.dst,
                protocol: r.protocol,
                info: r.info,
                fg: None,
                bg: None,
                severity: if r.quarantined { 8 } else { 0 },
                quarantined: r.quarantined,
            })?;
        }
        let mut tail = self.tail.lock().unwrap();
        *tail = w.pending().to_vec();
        self.rows.store(w.rows(), Ordering::Release);
        drop(tail);
        drop(g);
        // Pass 0 may have finished since: with its hash, an interrupted Pass 1 can resume.
        self.record_hash()
    }

    /// Gives a new worker what the index already has, so it goes on from there.
    fn send_index(&self) -> io::Result<()> {
        *self.index.lock().unwrap() = None;
        *self.marks.lock().unwrap() = None;
        self.indexed.store(0, Ordering::Release);
        if !self.cfg.shortcuts || self.cfg.live {
            return Ok(());
        }
        let mut dense: HashMap<String, Vec<u16>> = HashMap::new();
        for (i, name) in self.protos.lock().unwrap().iter().enumerate() {
            dense.entry(name.clone()).or_default().push(i as u16);
        }
        let r = ProtosReader::open(&self.sdir());
        let mut at = 0u64;
        for i in 0..r.chunks() {
            let (frames, chunk) = r.read_chunk(i)?;
            // The worker finds colors along with the index, for the packets it does.
            if at + frames as u64 > self.marked.load(Ordering::Acquire) {
                break;
            }
            let mut p = ProtoSlice {
                first: at as u32 + 1,
                frames,
                sets: Vec::new(),
            };
            for (name, bm) in &chunk {
                let mut words = vec![0u64; frames.div_ceil(64) as usize];
                for f in bm.iter().filter(|&f| f < frames) {
                    words[f as usize / 64] |= 1 << (f % 64);
                }
                let Some(ids) = dense.get(name) else {
                    // Not this worker's: leave this chunk and the rest to it.
                    return Ok(());
                };
                p.sets.extend(ids.iter().map(|&d| (d, words.clone())));
            }
            if !self.send_main(&Request::Protos(p)) {
                break;
            }
            at += frames as u64;
            self.indexed.store(at, Ordering::Release);
        }
        Ok(())
    }

    fn on_marks(&self, first: u32, runs: &[MarkRun]) -> io::Result<()> {
        let mut g = self.marks.lock().unwrap();
        let lock = self.session_lock.lock().unwrap();
        if lock.is_none() {
            return Ok(()); // closed: the folder may be another engine's now
        }
        if g.is_none() {
            *g = Some(ColsWriter::open(&self.sdir().join(MARKS))?.0);
        }
        let w = g.as_mut().unwrap();
        let from = first.saturating_sub(1) as u64;
        if w.rows() != from {
            *self.marks_reader.lock().unwrap() = None;
            if w.truncate_to(from)? != from {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("colors from packet {first} came out of order"),
                ));
            }
        }
        let rows = self.rows.load(Ordering::Acquire);
        for r in runs {
            let row = ColRow {
                fg: r.color.map(|c| c.fg),
                bg: r.color.map(|c| c.bg),
                severity: r.severity,
                ..Default::default()
            };
            for _ in 0..(r.frames as u64).min(rows.saturating_sub(w.rows())) {
                w.push(row.clone())?;
            }
        }
        let done = w.rows();
        if done >= rows {
            w.finish()?;
            *g = None;
        }
        // Whole blocks only: the reader knows no others.
        let full = done / BLOCK_ROWS as u64 * BLOCK_ROWS as u64;
        self.marked
            .store(if done >= rows { done } else { full }, Ordering::Release);
        Ok(())
    }

    fn on_protos(&self, p: ProtoSlice) -> io::Result<()> {
        let names = self.protos.lock().unwrap().clone();
        let mut g = self.index.lock().unwrap();
        let lock = self.session_lock.lock().unwrap();
        if lock.is_none() {
            return Ok(()); // closed: the folder may be another engine's now
        }
        if g.is_none() {
            *g = Some(ProtosWriter::open(&self.sdir())?.0);
        }
        let w = g.as_mut().unwrap();
        let from = p.first.saturating_sub(1) as u64;
        if w.frames() != from && w.truncate_to(from)? != from {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("protocols from packet {} came out of order", p.first),
            ));
        }
        let sets = p.sets.iter().filter_map(|(d, words)| {
            let name = names.get(*d as usize)?;
            Some((name.as_str(), &words[..]))
        });
        w.push(p.frames, sets)?;
        let done = w.frames();
        if done >= self.rows.load(Ordering::Acquire) {
            w.finish()?;
            *g = None;
        }
        self.indexed.store(done, Ordering::Release);
        Ok(())
    }

    fn on_pass1_done(&self, frames: u32) -> io::Result<()> {
        self.session.store(frames as u64, Ordering::Release);
        self.session_done.store(true, Ordering::Release);
        let mut g = self.writers.lock().unwrap();
        let was_writing = g.is_some();
        if let Some(w) = g.as_mut() {
            w.finish()?;
            self.rows.store(w.rows(), Ordering::Release);
            self.tail.lock().unwrap().clear();
            *g = None;
        }
        drop(g);
        let error = self.pass1_error.lock().unwrap().clone();
        if was_writing {
            // Stamp the cache with the file as it is now (a live file has grown), but
            // only if it didn't change underneath a finished file's Pass 1.
            let now = capture_stamp(&self.cfg.capture);
            let unchanged = self.cfg.live || now == self.stamp;
            if unchanged
                && now.is_some()
                && (!self.cfg.live || self.advance.load(Ordering::Relaxed) == u32::MAX)
            {
                self.write_meta(frames as u64, true, now.clone())?;
                *self.saved.lock().unwrap() = Some((frames as u64, now));
            }
        }
        *self.state.lock().unwrap() = match error {
            Some(e) => Pass1State::Failed(e),
            None => Pass1State::Done,
        };
        self.stop_peek();
        Ok(())
    }

    /// The peek worker's job is over once the session has caught up.
    fn stop_peek(&self) {
        let p = self.peek.lock().unwrap().proc.take();
        if let Some(mut p) = p {
            let _ = Request::Quit.write_to(&mut p.stdin);
            let _ = p.child.kill();
            let _ = p.child.wait();
        }
    }

    /// The sidecars couldn't be written (a full disk). Nothing more goes into them, so the
    /// rows shown stay the right ones; packets after them have no columns, and the analysis
    /// ends as failed.
    fn stop_writing(&self, e: &io::Error) {
        *self.writers.lock().unwrap() = None;
        let why = format!("writing the dissection cache failed: {e}");
        *self.pass1_error.lock().unwrap() = Some(why.clone());
        self.set_failed(&why);
        if self.session_done.load(Ordering::Acquire) {
            self.stop_peek();
        }
    }

    /// Adds Pass 0's hash to a cache record written before Pass 0 finished.
    fn record_hash(&self) -> io::Result<()> {
        if self.hash_recorded.load(Ordering::Acquire) {
            return Ok(());
        }
        let Some(hash) = pass0_blake3(&self.cfg) else {
            return Ok(());
        };
        let lock = self.session_lock.lock().unwrap();
        if lock.is_none() {
            return Ok(());
        }
        let dir = self.sdir();
        if let Some(mut m) = Meta::read(&dir) {
            if m.blake3.as_ref() != Some(&hash) {
                m.blake3 = Some(hash);
                m.write(&dir)?;
            }
            self.hash_recorded.store(true, Ordering::Release);
        }
        Ok(())
    }

    /// Writes the cache record, unless the folder isn't ours any more (engine closed).
    fn write_meta(&self, frames: u64, complete: bool, stamp: Option<String>) -> io::Result<()> {
        let lock = self.session_lock.lock().unwrap();
        if lock.is_none() {
            return Ok(());
        }
        let m = self.meta(frames, complete, stamp);
        self.hash_recorded
            .store(m.blake3.is_some(), Ordering::Release);
        m.write(&self.sdir())
    }

    fn meta(&self, frames: u64, complete: bool, stamp: Option<String>) -> Meta {
        let inputs = self.config.lock().unwrap().clone();
        Meta {
            frames,
            complete,
            prefs: self.cfg.prefs_key(self.bounded.load(Ordering::Acquire)),
            env: env_key(&self.cfg.worker),
            config: config_key(&inputs),
            inputs,
            stamp,
            error: self.pass1_error.lock().unwrap().clone(),
            quarantined: self.quarantined.lock().unwrap().clone(),
            visited_quarantined: self.visited_quarantined.lock().unwrap().clone(),
            blake3: pass0_blake3(&self.cfg),
            last_frame: self.last_frame.load(Ordering::Acquire),
        }
    }

    fn main_reader(self: Arc<Self>, mut out: impl BufRead, inc: u64, emit_from: u64) {
        let mut checked_abi = false;
        loop {
            if self.incarnation.load(Ordering::Acquire) != inc
                || self.shutting_down.load(Ordering::Acquire)
            {
                return;
            }
            let m = match Message::read_from(&mut out) {
                Ok(Some(m)) => m,
                // Not a broken pipe but bytes that make no sense: asking the same worker
                // again would only repeat them.
                Err(e) if e.kind() == io::ErrorKind::InvalidData => {
                    self.give_up(&format!(
                        "the dissection worker's answer can't be read: {e}"
                    ));
                    self.wake();
                    return;
                }
                Ok(None) | Err(_) => break,
            };
            let res = match m {
                Message::Hello { ipc_version, .. } if ipc_version != IPC_VERSION => {
                    self.give_up(&format!(
                        "the dissection worker is from another version of Packetide (it speaks \
                         version {ipc_version}, this app {IPC_VERSION}); install both together"
                    ));
                    self.wake();
                    return;
                }
                Message::Hello {
                    protos,
                    abi,
                    config,
                    ..
                } => {
                    *self.protos.lock().unwrap() = protos;
                    if !checked_abi {
                        checked_abi = true;
                        let abi_changed = self.abi_changed(&abi);
                        let config_changed = *self.config.lock().unwrap() != config;
                        *self.config.lock().unwrap() = config;
                        if (abi_changed || config_changed) && emit_from > 1 {
                            // Sidecars came from another libwireshark or other settings
                            // (another profile, plugin folder or key log): start over.
                            if self.restart_from_scratch().is_err() {
                                self.set_failed("the dissection engine couldn't restart");
                            }
                            self.wake();
                            return;
                        }
                        // Only a shortcut: without it the worker makes it again.
                        let _ = self.send_index();
                        if self.writers.lock().unwrap().is_some() {
                            // Record the key now, so an interrupted Pass 1 can resume.
                            if let Err(e) = self.write_meta(0, false, self.stamp.clone()) {
                                self.stop_writing(&e);
                            }
                        }
                    }
                    Ok(())
                }
                Message::Notice(text) => {
                    self.notice(text);
                    Ok(())
                }
                Message::Slice { first, rows } => self.on_slice(first, rows),
                Message::Pass1Done { frames } => self.on_pass1_done(frames),
                // Only `preferences` asks for them.
                Message::Prefs(_) => Ok(()),
                Message::Marks { first, runs } => {
                    if self.on_marks(first, &runs).is_err() {
                        // As below: only the marks beside the scroll bar go without.
                        *self.marks.lock().unwrap() = None;
                    }
                    Ok(())
                }
                Message::Protos(p) => {
                    let (done, n) = (p.first as u64 - 1, p.frames as u64);
                    if self.on_protos(p).is_err() {
                        // A full disk: this session's worker has its own copy; the next one
                        // makes the index again.
                        *self.index.lock().unwrap() = None;
                        self.indexed.store(done + n, Ordering::Release);
                    }
                    Ok(())
                }
                Message::Error { req: 0, message } => {
                    // Pass 1 stopped (e.g. a truncated file). Keep what we have; the
                    // Pass1Done that follows records the error with the cache.
                    // The state changes then too, so a caller that sees Failed also finds
                    // the cache recorded. If the worker exits instead, on_crash reports it.
                    *self.pass1_error.lock().unwrap() = Some(message);
                    Ok(())
                }
                Message::Tree { req, .. }
                | Message::Bytes { req, .. }
                | Message::FilterCheck { req, .. }
                | Message::Fields { req, .. }
                | Message::FilterMatches { req, .. }
                | Message::FilterDone { req, .. }
                | Message::Rows { req, .. }
                | Message::Cells { req, .. }
                | Message::DecodeAs { req, .. }
                | Message::StatsTable { req, .. }
                | Message::StatsSeries { req, .. }
                | Message::Properties { req, .. }
                | Message::Sessions { req, .. }
                | Message::Value { req, .. }
                | Message::About { req, .. }
                | Message::FieldAt { req, .. }
                | Message::Stream { req, .. }
                | Message::StreamData { req, .. }
                | Message::Error { req, .. } => {
                    self.route(req, m);
                    Ok(())
                }
            };
            if let Err(e) = res {
                self.stop_writing(&e);
            }
            self.wake();
        }
        if self.shutting_down.load(Ordering::Acquire)
            || self.incarnation.load(Ordering::Acquire) != inc
        {
            return;
        }
        let why = self.stopped_for.lock().unwrap().take();
        match why {
            Some(StoppedFor::Bounded(b)) => self.restart_bounded(b),
            why => self.on_crash(matches!(why, Some(StoppedFor::Memory))),
        }
        self.wake();
        // Asked for while there was no worker to stop.
        if let Some(why) = self.stopped_for.lock().unwrap().take() {
            self.stop_worker(why);
        }
    }

    /// Stops the main worker; its reader thread goes on with `why`, so that nothing it still
    /// has to say gets into the next session.
    fn stop_worker(self: &Arc<Self>, why: StoppedFor) {
        *self.stopped_for.lock().unwrap() = Some(why);
        let had_one = {
            let mut g = self.main.lock().unwrap();
            g.as_mut().map(|p| p.child.kill()).is_some()
        };
        if !had_one && matches!(*self.state.lock().unwrap(), Pass1State::Failed(_)) {
            // It is gone for good, and its reader with it.
            let why = self.stopped_for.lock().unwrap().take();
            if let Some(StoppedFor::Bounded(b)) = why {
                self.restart_bounded(b);
                self.wake();
            }
        }
    }

    fn restart_bounded(self: &Arc<Self>, bounded: bool) {
        self.session.store(0, Ordering::Release);
        self.session_done.store(false, Ordering::Release);
        self.bounded.store(bounded, Ordering::Release);
        *self.forecast.lock().unwrap() = None;
        self.restarts.store(0, Ordering::Release);
        self.stop_peek();
        self.fail_pending("the analysis starts over");
        if let Err(e) = self.restart_from_scratch() {
            self.set_failed(&format!("the dissection engine couldn't restart: {e}"));
        }
    }

    /// Looks after the memory: `first` is the worker's use and packets when first looked at.
    fn check_memory(self: &Arc<Self>, m: memory::Sample, first: (u64, u64)) {
        let done = self.session.load(Ordering::Acquire);
        let auto = *self.memory.lock().unwrap() == MemoryMode::Auto;
        let bounded = self.bounded.load(Ordering::Acquire);
        let reading = !self.session_done.load(Ordering::Acquire);
        if m.critical() {
            if auto && !bounded {
                self.ran_out.store(true, Ordering::Release);
                self.stop_worker(StoppedFor::Bounded(true));
            } else if reading && done > 1 {
                self.stop_worker(StoppedFor::Memory);
            }
            return;
        }
        // Long enough to tell the packets' share from the worker's own.
        if !auto || bounded || !reading || done < first.1 + FORECAST_PACKETS {
            return;
        }
        let mut g = self.forecast.lock().unwrap();
        if g.is_some() {
            return;
        }
        let c = &self.cfg;
        let Some(frames) = packetide_core::cache::recorded_frames(&c.capture, &c.cache_dir) else {
            return; // still being indexed, or a live capture
        };
        let each = m.worker.saturating_sub(first.0) as f64 / (done - first.1) as f64;
        let needed = m.worker + (each * frames.saturating_sub(done) as f64) as u64;
        let room = m.room();
        if needed > room {
            *g = Some(Forecast { needed, room });
            drop(g);
            self.wake();
        }
    }

    fn notice(&self, text: String) {
        let mut g = self.notices.lock().unwrap();
        if !g.0.contains(&text) {
            g.0.push(text);
        }
    }

    /// Records the worker's ABI; true if sidecars on disk came from a different one.
    fn abi_changed(&self, abi: &str) -> bool {
        let lock = self.session_lock.lock().unwrap();
        if lock.is_none() {
            return false; // closed: the folder may be another engine's now
        }
        let path = self.sdir().join("worker.abi");
        let old = std::fs::read_to_string(&path).ok();
        let _ = std::fs::write(&path, abi);
        old.is_some_and(|o| o != abi)
    }

    fn restart_from_scratch(self: &Arc<Self>) -> io::Result<()> {
        // Held until the new folder's lock replaces it: closing waits for that.
        let mut held = self.session_lock.lock().unwrap();
        if held.is_none() {
            return Ok(()); // closed meanwhile
        }
        if let Some(mut p) = self.main.lock().unwrap().take() {
            let _ = p.child.kill();
            let _ = p.child.wait();
        }
        // Close our own files, then move to a fresh session folder; the old one goes if
        // nothing else (a UI reader on Windows) still holds it.
        *self.reader.lock().unwrap() = None;
        *self.writers.lock().unwrap() = None;
        *self.index.lock().unwrap() = None;
        *self.marks.lock().unwrap() = None;
        *self.marks_reader.lock().unwrap() = None;
        self.marked.store(0, Ordering::Release);
        self.indexed.store(0, Ordering::Release);
        self.index_crashes.store(0, Ordering::Release);
        let root = &self.cfg.cache_dir;
        let old = self.sdir();
        let (n, dir, lock) = new_session(root)?;
        let _ = set_current_session(root, n);
        *self.sdir.lock().unwrap() = dir;
        *held = Some(lock);
        drop(held);
        let _ = std::fs::remove_dir_all(old);
        self.quarantined.lock().unwrap().clear();
        self.visited_quarantined.lock().unwrap().clear();
        *self.pass1_error.lock().unwrap() = None;
        *self.saved.lock().unwrap() = None;
        self.last_frame.store(0, Ordering::Release);
        self.session.store(0, Ordering::Release);
        self.session_done.store(false, Ordering::Release);
        *self.state.lock().unwrap() = Pass1State::Running;
        self.open_writers()?;
        self.epoch.fetch_add(1, Ordering::AcqRel);
        self.spawn_main(1)
    }

    fn sdir(&self) -> PathBuf {
        self.sdir.lock().unwrap().clone()
    }

    fn set_failed(&self, why: &str) {
        *self.state.lock().unwrap() = Pass1State::Failed(why.to_string());
    }

    /// The main worker is of no use: stops it, and fails what waits for it.
    fn give_up(&self, why: &str) {
        self.session.store(0, Ordering::Release);
        self.session_done.store(false, Ordering::Release);
        let p = self.main.lock().unwrap().take();
        if let Some(mut p) = p {
            let _ = p.child.kill();
            let _ = p.child.wait();
        }
        self.fail_pending(why);
        self.set_failed(why);
    }

    /// The main worker exited unexpectedly.
    /// * It stopped on purpose (bad option, unreadable file): report why; no restart.
    /// * It crashed dissecting a frame in Pass 1: skip that frame from now on and replay.
    /// * It crashed dissecting a frame for a tree or a filter: Pass 1 keeps the frame,
    ///   trees and filters skip it.
    /// * It crashed reading Pass 1's next frame, or on one frame too many: the analysis ends
    ///   before that frame, and the packets up to it stay usable.
    /// * Anything else (killed from outside, a crash between frames): restart.
    /// * We stopped it because the memory is full: the analysis ends well before the packet it
    ///   had got to.
    fn on_crash(self: &Arc<Self>, memory_full: bool) {
        let got_to = self.session.load(Ordering::Acquire);
        // First: whoever gets an error below must not think the session is still complete.
        self.session.store(0, Ordering::Release);
        self.session_done.store(false, Ordering::Release);
        let p = self.main.lock().unwrap().take();
        let status = p.map(|mut p| process::reap(&mut p.child));
        let (phase, frame) = read_breadcrumb(&self.breadcrumb_path());
        let crashed = matches!(&status, Some(Ok(s)) if process::is_crash(s));
        let stopped = || match &status {
            Some(Ok(s)) => format!("the dissection engine stopped ({s})"),
            _ => "the dissection engine stopped".to_string(),
        };
        let fail = |why: String| {
            self.fail_pending(&why);
            self.set_failed(&why);
        };

        if memory_full {
            return self.end_for_memory(got_to);
        }
        if phase == 5 || matches!(&status, Some(Ok(s)) if process::is_deliberate_exit(s)) {
            let error = self.pass1_error.lock().unwrap().clone();
            // Its one message before the end was why: it couldn't open the file.
            if error.is_some() && self.rows.load(Ordering::Acquire) == 0 {
                self.refused.store(true, Ordering::Release);
            }
            let why = error
                .or_else(|| last_log_line(&self.own_file("worker.log")))
                .unwrap_or_else(stopped);
            return fail(why);
        }
        let too_many = self.quarantined.lock().unwrap().len() >= MAX_QUARANTINE;
        let in_pass1 = crashed && phase == 1 && frame != 0 && !too_many;
        let in_request = crashed && matches!(phase, 2 | 3 | 6) && frame != 0;
        // The frame can't be skipped: end the file before it.
        let end_here = crashed
            && frame > 1
            && match phase {
                1 => too_many,
                4 => {
                    self.writers.lock().unwrap().is_some()
                        && frame as u64 > self.rows.load(Ordering::Acquire)
                }
                _ => false,
            };
        if !in_pass1 && self.restarts.fetch_add(1, Ordering::AcqRel) >= MAX_RESTARTS {
            return fail(format!(
                "{}; it stopped too often to restart again",
                stopped()
            ));
        }
        let why = if end_here {
            self.last_frame.store(frame - 1, Ordering::Release);
            let why = if phase == 4 {
                format!(
                    "the dissection engine crashed reading packet {frame}; the packets from there on can't be read"
                )
            } else {
                format!(
                    "more than {MAX_QUARANTINE} packets crashed the dissection engine; packets from {frame} on aren't analyzed"
                )
            };
            // The Pass1Done to come records it with the cache.
            *self.pass1_error.lock().unwrap() = Some(why.clone());
            why
        } else if in_pass1 {
            self.quarantined.lock().unwrap().push(frame);
            format!("the dissection engine crashed on frame {frame}; that frame is now skipped")
        } else if in_request {
            if phase == 6 {
                self.index_crashes.fetch_add(1, Ordering::AcqRel);
            }
            self.visited_quarantined.lock().unwrap().push(frame);
            format!(
                "the dissection engine crashed showing frame {frame}; trees and filters now skip it"
            )
        } else {
            format!("{}; restarting it", stopped())
        };
        // Pass 1 is finished and saved: record the skipped frame with it, or the next open
        // would crash on it again. (While Pass 1 runs, the next Hello records it.)
        let saved = self.saved.lock().unwrap().clone();
        if let Some((frames, stamp)) = saved {
            let _ = self.write_meta(frames, true, stamp);
        }
        self.fail_pending(&why);

        // A Pass 1 crash on a frame: cut the rows back to a sealed block and re-emit from
        // there. Otherwise Pass 1 output is untouched.
        let resume = {
            let mut g = self.writers.lock().unwrap();
            match g.as_mut() {
                Some(w) if in_pass1 => {
                    let at = w.rows().min(frame as u64 - 1);
                    match w.truncate_to(at) {
                        Ok(at) => {
                            let mut tail = self.tail.lock().unwrap();
                            tail.clear();
                            self.rows.store(at, Ordering::Release);
                            drop(tail);
                            *self.reader.lock().unwrap() = None;
                            self.epoch.fetch_add(1, Ordering::AcqRel);
                            at + 1
                        }
                        Err(e) => {
                            drop(g);
                            self.stop_writing(&e);
                            return;
                        }
                    }
                }
                Some(w) => w.rows() + 1,
                None => self.rows.load(Ordering::Acquire) + 1,
            }
        };
        if let Err(e) = self.spawn_main(resume) {
            self.set_failed(&format!("the dissection engine couldn't restart: {e}"));
        }
    }

    fn end_for_memory(self: &Arc<Self>, got_to: u64) {
        let last = got_to / 5 * 4;
        let why = format!(
            "{MEMORY_FULL}; packets from {} on aren't analyzed",
            last + 1
        );
        self.fail_pending(&why);
        let cut = {
            let mut g = self.writers.lock().unwrap();
            // A finished analysis has all its rows; only details and filters are lost.
            let Some(w) = g.as_mut().filter(|_| last > 0) else {
                return self.set_failed(&format!(
                    "{MEMORY_FULL}; packet details and filters aren't available"
                ));
            };
            w.truncate_to(last)
        };
        let kept = match cut {
            Ok(kept) => kept,
            Err(e) => return self.stop_writing(&e),
        };
        self.last_frame.store(last as u32, Ordering::Release);
        *self.pass1_error.lock().unwrap() = Some(why);
        self.tail.lock().unwrap().clear();
        self.rows.store(kept, Ordering::Release);
        *self.reader.lock().unwrap() = None;
        self.epoch.fetch_add(1, Ordering::AcqRel);
        if let Err(e) = self.spawn_main(kept + 1) {
            self.set_failed(&format!("the dissection engine couldn't restart: {e}"));
        }
    }

    fn peek_reader(self: Arc<Self>, mut out: impl BufRead, generation: u64) {
        while let Ok(Some(m)) = Message::read_from(&mut out) {
            match m {
                Message::Tree { req, .. }
                | Message::Bytes { req, .. }
                | Message::Value { req, .. }
                | Message::About { req, .. }
                | Message::FieldAt { req, .. }
                | Message::Stream { req, .. }
                | Message::StreamData { req, .. }
                | Message::Error { req, .. } => {
                    self.peek.lock().unwrap().reqs.retain(|&r| r != req);
                    self.route(req, m)
                }
                _ => {}
            }
        }
        // This peek worker is gone (finished or crashed); a later far jump starts a new
        // one. Take it out of the slot only if it's still ours, and wait without the lock.
        let (proc, orphans) = {
            let mut g = self.peek.lock().unwrap();
            if g.generation == generation {
                (g.proc.take(), std::mem::take(&mut g.reqs))
            } else {
                (None, Vec::new())
            }
        };
        if let Some(mut p) = proc {
            let _ = p.child.kill();
            let _ = p.child.wait();
        }
        for req in orphans {
            self.route(
                req,
                Message::Error {
                    req,
                    message: "the preview dissector stopped before answering".into(),
                },
            );
        }
    }
}

/// Runs until the engine is closed.
fn watch_memory(s: Weak<Shared>) {
    let mut first = (0, (0, 0)); // incarnation, (bytes, packets) when first seen reading
    loop {
        std::thread::sleep(MEMORY_CHECK);
        let Some(s) = s.upgrade() else { return };
        if s.shutting_down.load(Ordering::Acquire) {
            return;
        }
        let m = s
            .main
            .lock()
            .unwrap()
            .as_ref()
            .and_then(|p| memory::sample(&p.child, s.cfg.memory_limit));
        let done = s.session.load(Ordering::Acquire);
        let inc = s.incarnation.load(Ordering::Acquire);
        let Some(m) = m.filter(|_| done > 0) else {
            continue;
        };
        if first.0 != inc {
            first = (inc, (m.worker, done));
        }
        s.check_memory(m, first.1);
    }
}

/// The last non-empty line the worker wrote to its log (its reason for stopping).
fn last_log_line(path: &Path) -> Option<String> {
    let text = std::fs::read_to_string(path).ok()?;
    text.lines()
        .rev()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .map(|l| l.trim_start_matches("packetide-worker: ").to_string())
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

fn parse_frames(v: &str) -> Vec<u32> {
    v.split(',')
        .filter(|s| !s.is_empty())
        .filter_map(|s| s.parse().ok())
        .collect()
}

fn session_dir(root: &Path, n: u64) -> PathBuf {
    root.join(format!("session_{n}"))
}

/// The current session number recorded in `root` (1 if none).
fn current_session(root: &Path) -> u64 {
    std::fs::read_to_string(root.join(SESSION_FILE))
        .ok()
        .and_then(|t| t.trim().parse().ok())
        .unwrap_or(1)
}

/// Records session `n` as current: written aside, then renamed over the old record.
fn set_current_session(root: &Path, n: u64) -> io::Result<()> {
    // A name of our own: another window may be recording its session right now.
    static N: AtomicU32 = AtomicU32::new(0);
    let tmp = root.join(format!(
        "{SESSION_FILE}.{}-{}.tmp",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::write(&tmp, n.to_string())?;
    packetide_core::cache::replace_file(&tmp, root.join(SESSION_FILE)).inspect_err(|_| {
        let _ = std::fs::remove_file(&tmp);
    })
}

/// Creates `dir` if need be and locks it for this engine; None if another engine holds it.
/// The lock goes with the file handle, so it is released even if the app dies.
fn lock_session(dir: &Path) -> io::Result<Option<std::fs::File>> {
    std::fs::create_dir_all(dir)?;
    let f = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(dir.join("lock"))?;
    match f.try_lock() {
        Ok(()) => Ok(Some(f)),
        Err(std::fs::TryLockError::WouldBlock) => Ok(None),
        Err(std::fs::TryLockError::Error(e)) => Err(e),
    }
}

/// A session folder of our own. Another window opening the same file may take the number we
/// picked, or tidy the folder away before it is locked: then the next one.
fn new_session(root: &Path) -> io::Result<(u64, PathBuf, std::fs::File)> {
    let mut why = io::Error::other("no cache folder is free");
    for _ in 0..100 {
        let n = next_session(root);
        let dir = session_dir(root, n);
        match lock_session(&dir) {
            // Still the file in the folder, not one that was removed under us.
            Ok(Some(l)) if dir.join("lock").exists() => return Ok((n, dir, l)),
            Ok(_) => {}
            Err(e) if packetide_core::cache::removed_meanwhile(&e) => why = e,
            Err(e) => return Err(e),
        }
    }
    Err(why)
}

/// A session number no folder uses yet.
fn next_session(root: &Path) -> u64 {
    let used = std::fs::read_dir(root)
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| {
            e.file_name()
                .to_string_lossy()
                .strip_prefix("session_")
                .and_then(|n| n.parse::<u64>().ok())
        })
        .max()
        .unwrap_or(0);
    used.max(current_session(root)) + 1
}

/// Removes other sessions' folders no engine holds, and sidecars from before session
/// folders existed. Best effort: a folder still open elsewhere stays until the next start.
fn remove_stale_sessions(root: &Path) {
    for f in SIDECARS
        .iter()
        .chain(&["worker.crumb", "worker.log", "peek.log", "worker.abi"])
    {
        let _ = std::fs::remove_file(root.join(f));
    }
    let Ok(entries) = std::fs::read_dir(root) else {
        return;
    };
    for e in entries.flatten() {
        let name = e.file_name();
        let name = name.to_string_lossy();
        if name.starts_with("session_")
            && let Ok(Some(lock)) = lock_session(&e.path())
        {
            // Windows won't delete an open file. Elsewhere the lock is held until the folder
            // is gone, so that a window about to use it sees that it is taken.
            #[cfg(windows)]
            drop(lock);
            let _ = std::fs::remove_dir_all(e.path());
            #[cfg(not(windows))]
            drop(lock);
        }
    }
}

/// Removes breadcrumbs and logs earlier engines' workers left in `dir`. Best effort.
fn remove_worker_files(dir: &Path) {
    for e in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        let name = e.file_name();
        let name = name.to_string_lossy();
        if name.ends_with(".crumb") || name.ends_with(".log") {
            let _ = std::fs::remove_file(e.path());
        }
    }
}

/// The capture's streaming BLAKE3 recorded by Pass 0 in the same folder, if Pass 0 has
/// finished (`pass0.meta` is tied to the same file stamp).
fn pass0_blake3(cfg: &EngineConfig) -> Option<String> {
    packetide_core::cache::recorded_hash(&cfg.capture, &cfg.cache_dir)
}

/// The capture's file stamp (size, identity, change and write times), as text.
fn capture_stamp(path: &Path) -> Option<String> {
    let s = packetide_core::cache::file_stamp(path).ok()?;
    Some(format!(
        "{}:{:016x}{:016x}:{}:{}",
        s.len, s.id_hi, s.id_lo, s.change_time, s.mtime
    ))
}

/// Which worker runs, and the environment variables that decide where it finds its
/// settings (profile, data and plugin folders). The worker reports the settings sources it
/// read only once it runs; this catches a change to that list before then.
pub fn env_key(worker: &Path) -> String {
    let mut h = blake3::Hasher::new();
    let w = std::path::absolute(worker).unwrap_or_else(|_| worker.to_path_buf());
    h.update(w.as_os_str().as_encoded_bytes());
    h.update(&[0]);
    stamp_into(&mut h, &w, "", false);
    let mut vars: Vec<(String, String)> = std::env::vars_os()
        .filter_map(|(k, v)| Some((k.into_string().ok()?, v.to_string_lossy().into_owned())))
        .filter(|(k, _)| {
            let k = k.to_ascii_uppercase();
            k.starts_with("WIRESHARK_")
                || [
                    "HOME",
                    "XDG_CONFIG_HOME",
                    "APPDATA",
                    "LOCALAPPDATA",
                    "USERPROFILE",
                ]
                .contains(&k.as_str())
        })
        .collect();
    vars.sort();
    for (k, v) in vars {
        h.update(k.as_bytes());
        h.update(&[0]);
        h.update(v.as_bytes());
        h.update(&[0]);
    }
    h.finalize().to_hex()[..16].to_string()
}

/// Fingerprint of the settings the worker read, so an edited profile, a new plugin or a
/// changed key log invalidates the cache: names, sizes and write times of the files, and
/// the content of the small ones (preferences, decode-as entries, UATs, key logs), so an
/// edit that keeps the size and time is caught too. Wireshark's own `recent*` files
/// (window state) are left out.
pub fn config_key(inputs: &[ConfigInput]) -> String {
    let mut h = blake3::Hasher::new();
    // Two settings can name the same folder: read it once.
    let mut seen = std::collections::HashSet::new();
    for i in inputs {
        if !seen.insert((i.kind as u8, &i.path)) {
            continue;
        }
        h.update(&[i.kind as u8]);
        h.update(i.path.as_bytes());
        h.update(&[0]);
        let p = Path::new(&i.path);
        match i.kind {
            ConfigKind::File => stamp_into(&mut h, p, "", true),
            ConfigKind::Dir => walk_into(&mut h, p, p, 0),
            ConfigKind::Tree => walk_into(&mut h, p, p, 8),
        }
    }
    h.finalize().to_hex()[..16].to_string()
}

/// Files up to this size are hashed whole by [`config_key`]; larger ones, and the libraries
/// next to the Windows worker, by size and time alone.
const CONTENT_HASH_LIMIT: u64 = 1 << 20;

fn stamp_into(h: &mut blake3::Hasher, p: &Path, name: &str, content: bool) {
    h.update(name.as_bytes());
    match std::fs::metadata(p) {
        Ok(m) => {
            h.update(&m.len().to_le_bytes());
            if content && m.is_file() && m.len() <= CONTENT_HASH_LIMIT {
                match std::fs::read(p) {
                    Ok(b) => {
                        h.update(blake3::hash(&b).as_bytes());
                    }
                    Err(_) => {
                        h.update(b"\xffunreadable");
                    }
                }
            }
            let t = m
                .modified()
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map_or(0, |d| d.as_nanos());
            h.update(&t.to_le_bytes());
        }
        Err(_) => {
            h.update(b"\xffmissing");
        }
    }
}

/// Files in `dir` (and below, up to `depth` more levels), in name order.
fn walk_into(h: &mut blake3::Hasher, root: &Path, dir: &Path, depth: u32) {
    let Ok(rd) = std::fs::read_dir(dir) else {
        h.update(b"\xffmissing");
        return;
    };
    let mut entries: Vec<_> = rd.filter_map(Result::ok).collect();
    entries.sort_by_key(|e| e.file_name());
    for e in entries {
        let path = e.path();
        let Ok(ft) = e.file_type() else { continue };
        let rel = path.strip_prefix(root).unwrap_or(&path).to_string_lossy();
        if ft.is_dir() {
            if depth > 0 {
                walk_into(h, root, &path, depth - 1);
            }
        } else if !(depth == 0 && e.file_name().to_string_lossy().starts_with("recent")) {
            let library = path
                .extension()
                .is_some_and(|x| x.eq_ignore_ascii_case("dll") || x.eq_ignore_ascii_case("exe"));
            stamp_into(h, &path, &rel, !library);
        }
    }
}

/// `pass1.meta`: the cache key (file stamp, preferences, settings) and, once Pass 1
/// has finished, the row count. Lets a reopen skip Pass 1 or resume it.
#[derive(Debug, PartialEq, Eq)]
struct Meta {
    frames: u64,
    complete: bool,
    prefs: String,
    /// [`env_key`]: which worker, and the environment that decides where it looks for
    /// settings, so a changed list of settings sources is caught before the worker runs.
    env: String,
    config: String,
    inputs: Vec<ConfigInput>,
    stamp: Option<String>,
    /// Pass 1 ended on this read error (rows before it are good).
    error: Option<String>,
    quarantined: Vec<u32>,
    visited_quarantined: Vec<u32>,
    /// The capture's BLAKE3 from Pass 0, when Pass 0 had finished.
    blake3: Option<String>,
    /// See [`Shared::last_frame`].
    last_frame: u32,
}

impl Meta {
    fn read(dir: &Path) -> Option<Self> {
        let text = std::fs::read_to_string(dir.join(META)).ok()?;
        let mut m = Meta {
            frames: 0,
            complete: false,
            prefs: String::new(),
            env: String::new(),
            config: String::new(),
            inputs: Vec::new(),
            stamp: None,
            error: None,
            quarantined: Vec::new(),
            visited_quarantined: Vec::new(),
            blake3: None,
            last_frame: 0,
        };
        for line in text.lines() {
            let (k, v) = line.split_once('=')?;
            match k {
                "frames" => m.frames = v.parse().ok()?,
                "complete" => m.complete = v == "1",
                "prefs" => m.prefs = v.to_string(),
                "env" => m.env = v.to_string(),
                "config" => m.config = v.to_string(),
                "stamp" => m.stamp = Some(v.to_string()),
                "error" => m.error = Some(v.to_string()),
                "input" => {
                    let (kind, path) = v.split_once(':')?;
                    let kind = match kind {
                        "dir" => ConfigKind::Dir,
                        "tree" => ConfigKind::Tree,
                        "file" => ConfigKind::File,
                        _ => return None,
                    };
                    m.inputs.push(ConfigInput {
                        kind,
                        path: path.to_string(),
                    });
                }
                "quarantined" => m.quarantined = parse_frames(v),
                "visited_quarantined" => m.visited_quarantined = parse_frames(v),
                "last_frame" => m.last_frame = v.parse().ok()?,
                "blake3" => m.blake3 = Some(v.to_string()),
                _ => {}
            }
        }
        Some(m)
    }

    fn write(&self, dir: &Path) -> io::Result<()> {
        use std::fmt::Write as _;
        let list = |v: &[u32]| v.iter().map(u32::to_string).collect::<Vec<_>>().join(",");
        let mut text = format!(
            "frames={}\ncomplete={}\nprefs={}\nenv={}\nconfig={}\nquarantined={}\nvisited_quarantined={}\n",
            self.frames,
            self.complete as u8,
            self.prefs,
            self.env,
            self.config,
            list(&self.quarantined),
            list(&self.visited_quarantined),
        );
        if self.last_frame != 0 {
            let _ = writeln!(text, "last_frame={}", self.last_frame);
        }
        if let Some(b) = &self.blake3 {
            let _ = writeln!(text, "blake3={b}");
        }
        if let Some(s) = &self.stamp {
            let _ = writeln!(text, "stamp={s}");
        }
        if let Some(e) = &self.error {
            let _ = writeln!(text, "error={}", e.replace(['\n', '\r'], " "));
        }
        for i in &self.inputs {
            let kind = match i.kind {
                ConfigKind::Dir => "dir",
                ConfigKind::Tree => "tree",
                ConfigKind::File => "file",
            };
            let _ = writeln!(text, "input={kind}:{}", i.path.replace(['\n', '\r'], " "));
        }
        let tmp = dir.join(format!("{META}.tmp"));
        std::fs::write(&tmp, text)?;
        packetide_core::cache::replace_file(&tmp, dir.join(META))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_replaced_worker_or_edited_settings_change_the_key() {
        let d = std::env::temp_dir().join(format!("pi-engine-key-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let w = d.join("worker");
        std::fs::write(&w, b"build 1").unwrap();
        let k1 = env_key(&w);
        std::fs::write(&w, b"build 2 is longer").unwrap();
        assert_ne!(env_key(&w), k1, "a new worker build");
        assert_ne!(env_key(&d.join("other")), env_key(&w), "another worker");

        // Same size and time, other content.
        let f = d.join("preferences");
        std::fs::write(&f, b"a: 1\n").unwrap();
        let inputs = [ConfigInput {
            kind: ConfigKind::File,
            path: f.to_string_lossy().into_owned(),
        }];
        let k = config_key(&inputs);
        let t = std::fs::metadata(&f).unwrap().modified().unwrap();
        std::fs::write(&f, b"a: 2\n").unwrap();
        std::fs::File::options()
            .write(true)
            .open(&f)
            .unwrap()
            .set_modified(t)
            .unwrap();
        assert_ne!(config_key(&inputs), k);
        let _ = std::fs::remove_dir_all(&d);
    }
}
