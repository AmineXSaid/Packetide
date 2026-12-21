//! The UI's handle on the dissection engine: Pass 1 columns, trees, bytes and filters.
//!
//! Column blocks are read from `cols.lz4` on a background thread, like frame-index blocks in
//! [`crate::model`]; the UI never touches the disk or waits on the worker.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};

use packetide_core::cols::ColBlock;
use packetide_engine::{Engine, EngineConfig, Pass1State};

use crate::model::BLOCK_ROWS;

/// 64 blocks x 4096 rows of column text: a few tens of MiB at most.
const MAX_BLOCKS: usize = 64;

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
        let me = Arc::new(Self { engine, table, tx });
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
}

/// Wireshark colours are 16-bit per channel.
pub fn rgb16(c: [u16; 3]) -> gpui_kit::Hsla {
    let to8 = |v: u16| (v >> 8) as u32;
    gpui_kit::rgb((to8(c[0]) << 16) | (to8(c[1]) << 8) | to8(c[2])).into()
}
