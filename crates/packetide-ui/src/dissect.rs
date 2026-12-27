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
use packetide_engine::{Engine, EngineConfig, FinalRow, Pass1State};

use crate::model::{BLOCK_ROWS, BlockCache};

/// 64 blocks x 4096 rows of column text: a few tens of MiB at most.
const MAX_BLOCKS: usize = 64;

/// Rows asked for together once the whole file is known: few, so that a filtered list, which
/// shows a few rows here and there, costs little and a selected packet never waits long.
const FINAL_ROWS: u64 = 64;
/// Chunks of final rows kept (64k rows, about 10 MiB).
const MAX_FINAL_CHUNKS: usize = 1024;
/// Chunks waiting at most; after a fast scroll only the newest matter.
const MAX_FINAL_QUEUE: usize = 256;

/// Packets whose own columns are made together, and kept at most.
const CELLS: usize = 64;
const MAX_CELL_ROWS: usize = 16 * 1024;

/// How often the overview looks for more packets with their color, while they get it.
const OVERVIEW_EVERY: Duration = Duration::from_millis(500);

/// A chunk of [`FINAL_ROWS`] rows; None: keep Pass 1's row.
pub type FinalChunk = Arc<Vec<Option<FinalRow>>>;

#[derive(Default)]
struct FinalTable {
    chunks: HashMap<u64, FinalChunk>,
    /// Those of `chunks` made before the whole file was read. Shown until they are replaced.
    early: HashSet<u64>,
    pending: HashSet<u64>,
    epoch: u64,
}

/// A row's text and colors with the whole file known, or while it is read, as far as it is.
pub struct Final {
    chunk: FinalChunk,
    at: usize,
}

impl Final {
    pub fn row(&self) -> Option<&FinalRow> {
        self.chunk.get(self.at)?.as_ref()
    }
}

/// What the packet list's scrollbar and the status bar say about the whole file.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Overview {
    /// Frames with errors: an expert error, a broken-packet colouring rule, or skipped after a
    /// crash. Increasing.
    pub errors: Vec<u64>,
    /// Worst expert severity (0 none, 2 chat, 4 note, 6 warning, 8 error).
    pub worst: u8,
    /// It covers every packet, not only those whose color and severity are known so far.
    pub whole: bool,
}

#[derive(Default)]
struct OverviewSlot {
    epoch: u64,
    started: bool,
    done: Option<Arc<Overview>>,
}

/// What the user's own columns say, by packet.
#[derive(Default)]
struct CellTable {
    columns: Arc<Vec<String>>,
    rows: HashMap<u64, Arc<Vec<String>>>,
    /// Those of `rows` made before the whole file was read. Shown until they are replaced.
    early: HashSet<u64>,
    /// Asked for, the newest last.
    wanted: Vec<u64>,
    /// Being made now.
    pending: HashSet<u64>,
    epoch: u64,
}

struct ColTable {
    blocks: BlockCache<ColBlock>,
    pending: HashSet<u64>,
    failed: HashMap<u64, u64>,
    /// [`Engine::epoch`] the cached blocks belong to.
    epoch: u64,
}

pub struct Dissection {
    pub engine: Engine,
    table: Arc<Mutex<ColTable>>,
    tx: mpsc::Sender<u64>,
    finals: Mutex<FinalTable>,
    final_tx: mpsc::Sender<u64>,
    cells: Mutex<CellTable>,
    cell_tx: mpsc::Sender<()>,
    overview: Mutex<OverviewSlot>,
    wake: Arc<dyn Fn() + Send + Sync>,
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
        cfg.memory = crate::settings::get().memory.into();
        cfg.options = crate::options::get().for_engine();
        // To see what happens on a computer with less memory (in MB).
        cfg.memory_limit = std::env::var("PACKETIDE_MEMORY_LIMIT")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .map(|mb| mb << 20);
        let w = Arc::clone(&wake);
        let engine = Engine::start(cfg, move || w())?;
        let table = Arc::new(Mutex::new(ColTable {
            blocks: BlockCache::new(MAX_BLOCKS),
            pending: HashSet::new(),
            failed: HashMap::new(),
            epoch: 0,
        }));
        let (tx, rx) = mpsc::channel::<u64>();
        let (final_tx, final_rx) = mpsc::channel::<u64>();
        let (cell_tx, cell_rx) = mpsc::channel::<()>();
        let own = crate::options::get();
        let own = own.columns.iter().map(|c| c.field.clone());
        let me = Arc::new(Self {
            engine,
            table,
            tx,
            finals: Mutex::default(),
            final_tx,
            cells: Mutex::new(CellTable {
                columns: Arc::new(own.collect()),
                ..Default::default()
            }),
            cell_tx,
            overview: Mutex::default(),
            wake: Arc::clone(&wake),
        });
        let weak = Arc::downgrade(&me);
        let final_wake = Arc::clone(&wake);
        std::thread::Builder::new()
            .name("final-rows".into())
            .spawn(move || final_loop(weak, final_rx, final_wake))?;
        let weak = Arc::downgrade(&me);
        let cell_wake = Arc::clone(&wake);
        std::thread::Builder::new()
            .name("own-columns".into())
            .spawn(move || cell_loop(weak, cell_rx, cell_wake))?;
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

    /// The packet list is about to paint: blocks it doesn't ask for again may be dropped.
    pub fn next_frame(&self) {
        self.table.lock().unwrap().blocks.next_frame();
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
        let have = t.blocks.get(block);
        let stale = have.as_ref().is_none_or(|b| b.len() < want);
        let gave_up = t.failed.get(&block).is_some_and(|&at| at == rows);
        if stale && !gave_up && t.pending.insert(block) {
            let _ = self.tx.send(block);
        }
        have
    }

    /// `frame`'s row as the worker knows it now, if loaded; otherwise asks for it. Until then
    /// the list shows Pass 1's row, which has no color. Made again once the whole file is read.
    pub fn final_row(&self, frame: u64) -> Option<Final> {
        let done = self.engine.session_done();
        // Nothing to ask for past the last packet the worker has. A capture opened again has
        // its colors already: no need for others until the last ones.
        if frame >= self.engine.rows()
            || !done && (frame >= self.engine.dissected() || self.engine.marked())
        {
            return None;
        }
        let chunk = frame / FINAL_ROWS;
        let mut t = self.finals.lock().unwrap();
        let epoch = self.engine.epoch();
        if t.epoch != epoch {
            t.chunks.clear();
            t.early.clear();
            t.epoch = epoch;
        }
        let at = (frame % FINAL_ROWS) as usize;
        let have = t.chunks.get(&chunk).map(Arc::clone);
        // Rows may have been added to the last chunk since.
        let good =
            have.as_ref().is_some_and(|c| at < c.len()) && !(done && t.early.contains(&chunk));
        if !good && t.pending.insert(chunk) {
            let _ = self.final_tx.send(chunk);
        }
        have.map(|chunk| Final { chunk, at })
    }

    /// The user's own columns are these now.
    pub fn set_columns(&self, columns: Vec<String>) {
        let mut t = self.cells.lock().unwrap();
        if *t.columns != columns {
            *t = CellTable {
                columns: Arc::new(columns),
                epoch: t.epoch,
                ..Default::default()
            };
        }
    }

    /// What the user's own columns say for `frame`, if known; otherwise asks for it. Made again
    /// once the whole file is read.
    pub fn cells(&self, frame: u64) -> Option<Arc<Vec<String>>> {
        let done = self.engine.session_done();
        let reached = done && frame < self.engine.rows() || frame < self.engine.dissected();
        let mut t = self.cells.lock().unwrap();
        if t.columns.is_empty() {
            return None;
        }
        let epoch = self.engine.epoch();
        if t.epoch != epoch {
            t.rows.clear();
            t.early.clear();
            t.epoch = epoch;
        }
        let have = t.rows.get(&frame).cloned();
        let good = have.is_some() && !(done && t.early.contains(&frame));
        if !good && reached && t.pending.insert(frame) {
            t.wanted.push(frame);
            let _ = self.cell_tx.send(());
        }
        have
    }
}

/// Makes the rows [`Dissection::cells`] asked for, newest first.
fn cell_loop(weak: Weak<Dissection>, rx: mpsc::Receiver<()>, wake: Arc<dyn Fn() + Send + Sync>) {
    while rx.recv().is_ok() {
        // One for each row asked for: a request takes many of them.
        while rx.try_recv().is_ok() {}
        loop {
            let Some(d) = weak.upgrade() else { return };
            let (columns, frames, epoch) = {
                let mut t = d.cells.lock().unwrap();
                if t.wanted.len() > MAX_FINAL_QUEUE {
                    // Scrolled past: asked for again if they come back into view.
                    let old = t.wanted.len() - MAX_FINAL_QUEUE;
                    let old: Vec<u64> = t.wanted.drain(..old).collect();
                    old.iter().for_each(|f| {
                        t.pending.remove(f);
                    });
                }
                let from = t.wanted.len().saturating_sub(CELLS);
                (t.columns.clone(), t.wanted.split_off(from), t.epoch)
            };
            if frames.is_empty() {
                break;
            }
            let early = !d.engine.session_done();
            let r = d.engine.cells(&frames, &columns, Duration::from_secs(30));
            let mut t = d.cells.lock().unwrap();
            if !Arc::ptr_eq(&t.columns, &columns) {
                // Other columns now: `pending` is already theirs.
                continue;
            }
            frames.iter().for_each(|f| {
                t.pending.remove(f);
            });
            let failed = r.is_err();
            if let Ok(Some(rows)) = r
                && t.epoch == epoch
                && d.engine.epoch() == epoch
            {
                if t.rows.len() > MAX_CELL_ROWS {
                    t.rows.clear();
                    t.early.clear();
                }
                for (f, row) in frames.into_iter().zip(rows) {
                    t.rows.insert(f, Arc::new(row));
                    if early {
                        t.early.insert(f);
                    } else {
                        t.early.remove(&f);
                    }
                }
            }
            drop(t);
            drop(d);
            if failed {
                // As in `final_loop`.
                std::thread::sleep(Duration::from_millis(200));
            } else {
                wake();
            }
        }
    }
}

impl Dissection {
    /// The whole file at a glance, as far as its packets have their color and severity; the
    /// first call starts reading the column blocks in the background.
    pub fn overview(self: &Arc<Self>) -> Option<Arc<Overview>> {
        if self.engine.state() != Pass1State::Done {
            return None;
        }
        let epoch = self.engine.epoch();
        let mut o = self.overview.lock().unwrap();
        if o.epoch != epoch {
            *o = OverviewSlot {
                epoch,
                ..Default::default()
            };
        }
        if !o.started {
            o.started = true;
            let weak = Arc::downgrade(self);
            // Without the thread the marks are only missing, so a failure is fine.
            let _ = std::thread::Builder::new()
                .name("overview".into())
                .spawn(move || overview_scan(weak, epoch));
        }
        o.done.clone()
    }
}

fn overview_scan(weak: Weak<Dissection>, epoch: u64) {
    let mut out = Overview::default();
    let mut shown = (0, 0);
    let mut block = 0;
    loop {
        // Upgraded per block: closing the capture ends the scan.
        let Some(d) = weak.upgrade() else { return };
        if d.engine.epoch() != epoch {
            return;
        }
        let whole = d.engine.marked();
        if !whole && d.engine.marked_rows() < (block as u64 + 1) * BLOCK_ROWS {
            // As far as the background pass is. What is known is worth showing meanwhile.
            if shown != (out.errors.len(), out.worst) {
                shown = (out.errors.len(), out.worst);
                d.overview.lock().unwrap().show(epoch, out.clone());
                (d.wake)();
            }
            drop(d);
            std::thread::sleep(OVERVIEW_EVERY);
            continue;
        }
        match d.engine.block(block) {
            Ok(Some(b)) => out.add(block as u64 * BLOCK_ROWS, &b),
            Ok(None) => {
                out.whole = true;
                d.overview.lock().unwrap().show(epoch, out);
                (d.wake)();
                return;
            }
            Err(_) => return,
        }
        block += 1;
    }
}

impl OverviewSlot {
    fn show(&mut self, epoch: u64, o: Overview) {
        if self.epoch == epoch {
            self.done = Some(Arc::new(o));
        }
    }
}

impl Overview {
    fn add(&mut self, first: u64, b: &ColBlock) {
        for i in 0..b.len() {
            let Some(r) = b.row(i) else { break };
            self.worst = self.worst.max(r.severity);
            let broken =
                matches!((r.fg, r.bg), (Some(f), Some(b)) if crate::theme::is_error_rule(f, b));
            if r.quarantined || r.severity >= 8 || broken {
                self.errors.push(first + i as u64);
            }
        }
    }
}

/// Fetches the chunks [`Dissection::final_row`] asked for, newest first.
fn final_loop(weak: Weak<Dissection>, rx: mpsc::Receiver<u64>, wake: Arc<dyn Fn() + Send + Sync>) {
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
        if queue.len() > MAX_FINAL_QUEUE {
            // Scrolled past: asked for again if they come back into view.
            let old = queue.len() - MAX_FINAL_QUEUE;
            let mut t = d.finals.lock().unwrap();
            for c in queue.drain(..old) {
                t.pending.remove(&c);
            }
        }
        let Some(chunk) = queue.pop() else { continue };
        let epoch = d.engine.epoch();
        let early = !d.engine.session_done();
        let r = d.engine.rows_now(
            chunk * FINAL_ROWS,
            FINAL_ROWS as u32,
            Duration::from_secs(30),
        );
        let failed = r.is_err();
        let mut t = d.finals.lock().unwrap();
        t.pending.remove(&chunk);
        if let Ok(Some(rows)) = r
            && d.engine.epoch() == epoch
            && t.epoch == epoch
        {
            t.chunks.insert(chunk, Arc::new(rows));
            if early {
                t.early.insert(chunk);
            } else {
                t.early.remove(&chunk);
            }
            if t.chunks.len() > MAX_FINAL_CHUNKS {
                let far = *t.chunks.keys().max_by_key(|k| k.abs_diff(chunk)).unwrap();
                t.chunks.remove(&far);
                t.early.remove(&far);
            }
        }
        // Otherwise (the worker stopped, the cache was rebuilt) nothing is kept: a repaint
        // asks again, once the worker has caught up.
        drop(t);
        drop(d);
        if failed {
            // No repaint for nothing: that would ask again at once, over and over. The next
            // one (the engine wakes the UI as it recovers) does.
            std::thread::sleep(Duration::from_millis(200));
        } else {
            wake();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use packetide_core::cols::{ColRow, block_from_rows};

    #[test]
    fn the_overview_lists_broken_packets_and_the_worst_severity() {
        let row = |severity, quarantined, fg, bg| ColRow {
            severity,
            quarantined,
            fg,
            bg,
            ..Default::default()
        };
        let bad = (
            Some([0xf7f7, 0x8787, 0x8787]),
            Some([0x1212, 0x2727, 0x2e2e]),
        );
        let b = block_from_rows(&[
            row(2, false, None, None),
            row(6, false, bad.0, bad.1),
            row(4, true, None, None),
            row(8, false, None, None),
        ]);
        let mut o = Overview::default();
        o.add(4096, &b);
        assert_eq!(o.errors, [4097, 4098, 4099]);
        assert_eq!(o.worst, 8);
    }
}
