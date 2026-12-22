//! The UI's handle on the dissection engine: Pass 1 columns, trees, bytes and filters.
//!
//! Column blocks are read from `cols.lz4` on a background thread, like frame-index blocks in
//! [`crate::model`]; the UI never touches the disk or waits on the worker.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use packetide_core::cols::ColBlock;
use packetide_engine::{Engine, EngineConfig, Pass1State, RowColor};

use crate::model::BLOCK_ROWS;

/// 64 blocks x 4096 rows of column text: a few tens of MiB at most.
const MAX_BLOCKS: usize = 64;

/// Rows whose final colors are asked for together: small, so that a filtered list, which
/// shows a few rows here and there, costs little and a selected packet never waits long.
const COLOR_ROWS: u64 = 64;
/// Chunks of final colors kept (256k rows, ~4 MiB).
const MAX_COLOR_CHUNKS: usize = 4096;
/// Chunks waiting at most; after a fast scroll only the newest matter.
const MAX_COLOR_QUEUE: usize = 256;

/// Final row colors, by chunk of [`COLOR_ROWS`] frames.
#[derive(Default)]
struct ColorTable {
    /// None: asking failed; Pass 1's colors stay.
    chunks: HashMap<u64, Option<Arc<Vec<RowColor>>>>,
    pending: HashSet<u64>,
    epoch: u64,
}

#[derive(Default)]
struct ColTable {
    blocks: HashMap<u64, Arc<ColBlock>>,
    pending: HashSet<u64>,
    failed: HashMap<u64, u64>,
    focus: u64,
    /// [`Engine::epoch`] the cached blocks belong to.
    epoch: u64,
}

pub struct Dissection {
    pub engine: Engine,
    table: Arc<Mutex<ColTable>>,
    tx: mpsc::Sender<u64>,
    colors: Arc<Mutex<ColorTable>>,
    color_tx: mpsc::Sender<u64>,
}

/// Where the worker is, or why there isn't one.
pub fn worker() -> Result<PathBuf, String> {
    packetide_engine::find_worker().ok_or_else(|| {
        "The dissection worker wasn't found, so only frame columns are shown. Put it in a \
         \"worker\" folder next to Packetide, or set PACKETIDE_WORKER."
            .into()
    })
}

impl Dissection {
    /// Starts Pass 1 over `capture`, keeping sidecars in `cache_dir` (the frame index's
    /// folder). A live capture dissects only as far as [`Dissection::advance`] allows.
    pub fn start(
        worker: PathBuf,
        capture: &Path,
        cache_dir: &Path,
        live: bool,
        wake: Arc<dyn Fn() + Send + Sync>,
    ) -> std::io::Result<Arc<Self>> {
        let mut cfg = EngineConfig::new(worker, capture.to_path_buf(), cache_dir.to_path_buf());
        cfg.live = live;
        cfg.start_paused = live;
        let w = Arc::clone(&wake);
        let engine = Engine::start(cfg, move || w())?;
        let table = Arc::new(Mutex::new(ColTable::default()));
        let (tx, rx) = mpsc::channel::<u64>();
        let (color_tx, color_rx) = mpsc::channel::<u64>();
        let me = Arc::new(Self {
            engine,
            table,
            tx,
            colors: Arc::default(),
            color_tx,
        });
        let weak = Arc::downgrade(&me);
        let color_wake = Arc::clone(&wake);
        std::thread::Builder::new()
            .name("row-colors".into())
            .spawn(move || color_loop(weak, color_rx, color_wake))?;
        let weak = Arc::downgrade(&me);
        std::thread::Builder::new()
            .name("col-blocks".into())
            .spawn(move || {
                while let Ok(block) = rx.recv() {
                    let Some(d) = weak.upgrade() else { break };
                    let epoch = d.engine.epoch();
                    let rows = d.engine.rows();
                    let r = d.engine.block(block as usize);
                    let mut t = d.table.lock().unwrap();
                    t.pending.remove(&block);
                    if epoch != t.epoch || d.engine.epoch() != epoch {
                        // The cache changed while this block was read: ask again.
                        drop(t);
                        wake();
                        continue;
                    }
                    match r {
                        Ok(Some(b)) => {
                            t.failed.remove(&block);
                            t.blocks.insert(block, Arc::new(b));
                            while t.blocks.len() > MAX_BLOCKS {
                                let focus = t.focus;
                                let far =
                                    *t.blocks.keys().max_by_key(|k| k.abs_diff(focus)).unwrap();
                                t.blocks.remove(&far);
                            }
                        }
                        Ok(None) => {}
                        Err(_) => {
                            t.failed.insert(block, rows);
                        }
                    }
                    drop(t);
                    wake();
                }
            })?;
        Ok(me)
    }

    /// Frames with columns so far.
    pub fn rows(&self) -> u64 {
        self.engine.rows()
    }

    pub fn state(&self) -> Pass1State {
        self.engine.state()
    }

    pub fn is_running(&self) -> bool {
        self.engine.state() == Pass1State::Running
    }

    /// Pass 1 is running, or the session is being rebuilt after a reopen.
    pub fn is_busy(&self) -> bool {
        self.is_running() || self.warming().is_some()
    }

    /// Rebuilding the session after an instant reopen: (frames done, total).
    pub fn warming(&self) -> Option<(u64, u64)> {
        self.engine.warming()
    }

    /// Live capture: frames up to `frames` are safe to dissect.
    pub fn advance(&self, frames: u64) {
        self.engine.advance(frames);
    }

    pub fn set_focus_block(&self, block: u64) {
        self.table.lock().unwrap().focus = block;
    }

    /// The column block holding `frame`, if loaded; otherwise asks for it. A short (tail)
    /// block is reloaded once Pass 1 has added rows to it.
    pub fn block(&self, frame: u64) -> Option<Arc<ColBlock>> {
        let rows = self.rows();
        if frame >= rows {
            return None;
        }
        let block = frame / BLOCK_ROWS;
        let want = (rows - block * BLOCK_ROWS).min(BLOCK_ROWS) as usize;
        let mut t = self.table.lock().unwrap();
        let epoch = self.engine.epoch();
        if t.epoch != epoch {
            // Rows already shown may have changed (cache rebuilt or cut back): drop them.
            t.blocks.clear();
            t.failed.clear();
            t.epoch = epoch;
        }
        let have = t.blocks.get(&block).cloned();
        let stale = have.as_ref().is_none_or(|b| b.len() < want);
        let gave_up = t.failed.get(&block).is_some_and(|&at| at == rows);
        if stale && !gave_up && t.pending.insert(block) {
            let _ = self.tx.send(block);
        }
        have
    }

    /// `frame`'s final coloring, if known; otherwise asks for it once the worker has read
    /// the whole file. Until then the row keeps Pass 1's.
    pub fn color(&self, frame: u64) -> Option<RowColor> {
        if !self.engine.session_done() {
            return None;
        }
        let chunk = frame / COLOR_ROWS;
        let mut t = self.colors.lock().unwrap();
        let epoch = self.engine.epoch();
        if t.epoch != epoch {
            t.chunks.clear();
            t.epoch = epoch;
        }
        match t.chunks.get(&chunk) {
            Some(c) => c
                .as_ref()
                .and_then(|c| c.get((frame % COLOR_ROWS) as usize).copied()),
            None => {
                if t.pending.insert(chunk) {
                    let _ = self.color_tx.send(chunk);
                }
                None
            }
        }
    }
}

/// Fetches the chunks [`Dissection::color`] asked for, newest first.
fn color_loop(weak: Weak<Dissection>, rx: mpsc::Receiver<u64>, wake: Arc<dyn Fn() + Send + Sync>) {
    let mut queue: Vec<u64> = Vec::new();
    loop {
        if queue.is_empty() {
            match rx.recv() {
                Ok(c) => queue.push(c),
                Err(_) => return,
            }
        }
        queue.extend(rx.try_iter());
        let Some(d) = weak.upgrade() else { return };
        if queue.len() > MAX_COLOR_QUEUE {
            // Scrolled past: asked for again if they come back into view.
            let old = queue.len() - MAX_COLOR_QUEUE;
            let mut t = d.colors.lock().unwrap();
            for c in queue.drain(..old) {
                t.pending.remove(&c);
            }
        }
        let Some(chunk) = queue.pop() else { continue };
        let epoch = d.engine.epoch();
        let r = d.engine.colors(
            chunk * COLOR_ROWS,
            COLOR_ROWS as u32,
            Duration::from_secs(30),
        );
        let mut t = d.colors.lock().unwrap();
        t.pending.remove(&chunk);
        let got = match r {
            Ok(Some(c)) => Some(Arc::new(c)),
            // The worker restarted: ask again once it has caught up.
            Ok(None) => continue,
            Err(_) if !d.engine.session_done() => continue,
            Err(_) => None,
        };
        if d.engine.epoch() != epoch || t.epoch != epoch {
            // The cache was rebuilt meanwhile: a repaint asks again.
            drop(t);
            wake();
            continue;
        }
        t.chunks.insert(chunk, got);
        if t.chunks.len() > MAX_COLOR_CHUNKS {
            let far = *t.chunks.keys().max_by_key(|k| k.abs_diff(chunk)).unwrap();
            t.chunks.remove(&far);
        }
        drop(t);
        wake();
    }
}

/// Wireshark colours are 16-bit per channel.
pub fn rgb16(c: [u16; 3]) -> gpui_kit::Hsla {
    let to8 = |v: u16| (v >> 8) as u32;
    gpui_kit::rgb((to8(c[0]) << 16) | (to8(c[1]) << 8) | to8(c[2])).into()
}
