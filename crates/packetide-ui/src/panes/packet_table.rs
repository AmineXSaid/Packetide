//! The packet list: the M0 benchmark's custom-painted table in the Tide design, fed from
//! [`Capture`] instead of synthetic data. Nothing here animates: selection, scrolling and
//! jumps are instant.

use std::cell::RefCell;
use std::fmt::Write as _;
use std::rc::Rc;
use std::sync::Arc;
use std::time::Instant;

use gpui_kit::component::menu::ShowContextMenu;
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;
use packetide_core::pcapng::FrameIndexEntry;
use packetide_core::reltime::RelTime;

use crate::dissect::Overview;
use crate::model::{BLOCK_ROWS, Capture, link_type_name};
use crate::options;
use crate::panes::marked::{self, Marked};
use crate::panes::order::{self, Order, Sort};
use crate::panes::related::{self, Related};
use crate::render::addressing::{
    effective_row_height_px_f64, map_scroll_y_dpi, max_scroll_y_dpi, sanitize_scale_factor,
};
use crate::render::text_cache::{
    AsciiMonoAtlas, DEFAULT_SHAPED_CACHE_CAPACITY, ShapedLineCache, TextStyleId,
};
use crate::settings::{self, TimeFormat};
use crate::theme::{self, LABEL, palette, row_colors};
use crate::timefmt;

pub const HEADER_H: f32 = 24.0;
const SCROLLBAR_W: f32 = 10.0;
const CHUNK: u32 = BLOCK_ROWS as u32;
/// The scrollbar's thumb never gets shorter than this, even over 60M rows.
const MIN_THUMB: f64 = 24.0;
const PROGRESS_EVERY: std::time::Duration = std::time::Duration::from_millis(100);
/// Space left and right of a cell's text.
const CELL_PAD: f32 = 8.0;
/// Marks on the scrollbar are placed on this many steps.
const MARK_STEPS: usize = 2048;

/// (title, numbers: right-aligned, width at the default text size). Info takes the rest.
pub const COLS: [(&str, bool, f32); 8] = [
    ("No.", true, 72.0),
    ("Time", true, 92.0),
    ("Delta", true, 84.0),
    ("Source", false, 124.0),
    ("Destination", false, 124.0),
    ("Protocol", false, 76.0),
    ("Length", true, 64.0),
    ("Info", false, 0.0),
];
/// The fixed columns' number. The user's own ones count on from there, and are shown before Info.
pub const OWN: usize = COLS.len();

/// The title of column `i`.
pub fn title(i: usize) -> String {
    match i.checked_sub(OWN) {
        None => COLS[i].0.into(),
        Some(own) => options::get()
            .columns
            .get(own)
            .map_or_else(String::new, |c| c.title.clone()),
    }
}

/// The columns from left to right, `own` of them the user's.
fn in_order(own: usize) -> impl DoubleEndedIterator<Item = usize> + Clone {
    (0..order::INFO).chain(OWN..OWN + own).chain([order::INFO])
}

/// One of the user's own columns.
struct Own {
    title: String,
    /// Its width was found from what it says.
    fitted: bool,
}

/// Left of a column's title when the list is sorted by it.
const ARROW_W: f32 = 12.0;
/// The No. column also holds the row's markers.
const NO_GUTTER: f32 = 16.0;
/// Info gets no narrower than this: the list scrolls sideways instead.
const MIN_INFO: f32 = 180.0;
/// A column can't be dragged narrower than this.
const MIN_COL: f32 = 28.0;
/// Around a column's right edge, where it can be dragged.
const EDGE: f32 = 4.0;
/// Columns fitted to their text get no wider than this many characters.
const MAX_FIT: usize = 40;

/// When to size the columns to the text on screen.
#[derive(Clone, Copy, PartialEq)]
enum Fit {
    No,
    /// A capture was just opened: widen what doesn't fit, once its rows are here.
    Grow,
    /// The user asked for it.
    Exact,
}

/// Column width for text of `chars` characters.
fn fit_width(col: usize, chars: usize, advance: f32) -> f32 {
    let gutter = if col == 0 { NO_GUTTER } else { 0.0 };
    (chars.min(MAX_FIT) as f32 * advance).ceil() + 2.0 * CELL_PAD + gutter
}

/// Which of [`MARK_STEPS`] steps along the scrollbar have a marked frame, for a list of
/// `count` rows showing `rows` (or every frame).
fn mark_steps(
    frames: &[u64],
    rows: Option<&[u64]>,
    count: u64,
    order: Option<&Order>,
) -> Vec<bool> {
    let mut out = vec![false; MARK_STEPS];
    if count == 0 {
        return out;
    }
    let mut set = |row: u64| {
        let row = order.map_or(Some(row), |o| o.place(row));
        if let Some(row) = row.filter(|r| *r < count) {
            out[(row as u128 * MARK_STEPS as u128 / count as u128) as usize] = true;
        }
    };
    match rows {
        None => frames.iter().for_each(|f| set(*f)),
        // Both are sorted: look the shorter one up in the longer one.
        Some(rows) if rows.len() < frames.len() => {
            for (i, f) in rows.iter().enumerate() {
                if frames.binary_search(f).is_ok() {
                    set(i as u64);
                }
            }
        }
        Some(rows) => {
            for f in frames {
                if let Ok(i) = rows.binary_search(f) {
                    set(i as u64);
                }
            }
        }
    }
    out
}

/// Marks for one overview over one set of rows, kept until either changes.
struct Marks {
    overview: Arc<Overview>,
    rows: Option<Arc<Vec<u64>>>,
    count: u64,
    order: Option<Arc<Order>>,
    steps: Vec<bool>,
}

/// `PACKETIDE_BENCH=frames`: scroll a full page every frame and report table paint cost.
struct Bench {
    left: usize,
    paint_us: Vec<u64>,
    interval_us: Vec<u64>,
    last: Option<Instant>,
}

pub struct TableState {
    bench: Option<Bench>,
    pub capture: Option<Arc<Capture>>,
    /// Displayed frames (0-based) when a filter is applied.
    pub rows: Option<Arc<Vec<u64>>>,
    /// Changes whenever other rows are shown, though not as matches are added.
    pub view: u64,
    /// The packets the user has marked.
    pub marked: Marked,
    pub scroll_y: f64,
    /// The column the list is sorted by, once that is done.
    pub sort: Sort,
    order: Option<Arc<Order>>,
    sorting: Option<Arc<order::Progress>>,
    /// `rows` is a filter's whole result: worth sorting.
    settled: bool,
    /// Selected frame, 0-based.
    pub selected: Option<u64>,
    /// What the selected packet belongs to, once the worker has said so.
    pub related: Option<Related>,
    /// The column clicked last.
    pub col: usize,
    pub live: bool,
    pub follow_tail: bool,
    /// Row count when the user scrolled away from the live tail.
    pub unseen_from: Option<u64>,
    bounds: Option<Bounds<Pixels>>,
    scale: f32,
    dragging_scrollbar: bool,
    over_scrollbar: bool,
    /// Row under the pointer.
    hovered: Option<u64>,
    own: Vec<Own>,
    /// Column widths at the current text size; Info takes the rest.
    widths: Vec<f32>,
    /// The user chose the width: it is no longer changed for them.
    sized: Vec<bool>,
    /// How far the columns are scrolled to the left, and how far they can be.
    scroll_x: f32,
    max_x: f32,
    /// The column being resized, and from its right edge to the pointer.
    resizing: Option<(usize, f32)>,
    /// The pointer is over an edge that can be dragged.
    over_edge: bool,
    /// Each column's left edge and width, as last painted.
    cells: Vec<(f32, f32)>,
    /// Column title under the pointer.
    over_title: Option<usize>,
    /// Text size the widths are for.
    widths_px: f32,
    fit: Fit,
    marks: Option<Marks>,
    text_cache: ShapedLineCache,
    atlas: AsciiMonoAtlas,
    s: [String; 5],
}

impl TableState {
    fn new() -> Self {
        let bench = std::env::var("PACKETIDE_BENCH")
            .ok()
            .and_then(|v| v.parse().ok())
            .map(|n| Bench {
                left: n,
                paint_us: Vec::new(),
                interval_us: Vec::new(),
                last: None,
            });
        Self {
            bench,
            capture: None,
            rows: None,
            view: 0,
            marked: Marked::default(),
            scroll_y: 0.0,
            sort: Sort::default(),
            order: None,
            sorting: None,
            settled: true,
            selected: None,
            related: None,
            col: 0,
            live: false,
            follow_tail: false,
            unseen_from: None,
            bounds: None,
            scale: 1.0,
            dragging_scrollbar: false,
            over_scrollbar: false,
            hovered: None,
            own: Vec::new(),
            widths: COLS.iter().map(|c| c.2).collect(),
            sized: vec![false; OWN],
            scroll_x: 0.0,
            max_x: 0.0,
            resizing: None,
            over_edge: false,
            cells: vec![(0.0, 0.0); OWN],
            over_title: None,
            widths_px: theme::tide::font::DATA_DEFAULT,
            fit: Fit::No,
            marks: None,
            text_cache: ShapedLineCache::new(DEFAULT_SHAPED_CACHE_CAPACITY),
            atlas: AsciiMonoAtlas::new(),
            s: Default::default(),
        }
    }

    /// The middle of the `n`th row on screen, once painted.
    #[cfg(test)]
    pub fn row_center(&self, n: u32) -> Point<Pixels> {
        let b = self.bounds.expect("painted");
        point(
            b.origin.x + px(200.0),
            b.origin.y + px(HEADER_H + (n as f32 + 0.5) * self.row_h() as f32),
        )
    }

    pub fn row_count(&self) -> u64 {
        match (&self.rows, &self.capture) {
            (Some(r), _) => r.len() as u64,
            (None, Some(c)) => c.frame_count(),
            _ => 0,
        }
    }

    fn order(&self) -> Option<&Arc<Order>> {
        self.order.as_ref().filter(|o| o.len() == self.row_count())
    }

    /// The rows are other ones: they are sorted again.
    fn unsort(&mut self) {
        self.order = None;
        if let Some(p) = self.sorting.take() {
            p.cancel.store(true, std::sync::atomic::Ordering::Relaxed);
        }
    }

    fn too_many(&self, by: Sort) -> Option<String> {
        (self.row_count() > by.max_rows()).then(|| {
            format!(
                "{} can be sorted with up to {} packets shown. Filter the list first.",
                title(by.col),
                crate::recents::thousands(by.max_rows()),
            )
        })
    }

    /// How far a running sort is.
    pub fn sorting(&self) -> Option<f32> {
        let p = self.sorting.as_ref()?;
        let done = p.done.load(std::sync::atomic::Ordering::Relaxed);
        Some(done as f32 / 1000.0)
    }

    /// The packet shown before `frame` in the order of capture, for the time between them.
    fn shown_before(&self, frame: u64) -> Option<u64> {
        match &self.rows {
            Some(r) => r
                .partition_point(|f| *f < frame)
                .checked_sub(1)
                .map(|i| r[i]),
            None => frame.checked_sub(1),
        }
    }

    /// The Delta column: the time since the packet shown before. None if there is none.
    pub fn delta(&self, frame: u64) -> Option<String> {
        let c = self.capture.as_ref()?;
        let (e, b) = (c.entry(frame)?, c.entry(self.shown_before(frame)?)?);
        c.time_between(&b, &e).map(|t| t.to_string())
    }

    /// The Time column of `frame`. None if a packet it is about isn't loaded yet.
    fn time(&self, c: &Capture, frame: u64, e: &FrameIndexEntry) -> Option<String> {
        let none = || Some("-".to_string());
        if self.marked.is_ref(frame) {
            return Some(timefmt::REFERENCE.into());
        }
        if !e.has_ts() {
            return none();
        }
        let how = settings::get().time;
        let digits = c.time_digits(e);
        let before = match how {
            TimeFormat::SinceStart => {
                return match self.marked.since(frame) {
                    Some(at) => Some(RelTime::between(at, e, digits).to_string()),
                    None => c.relative_time(e).map(|t| t.to_string()),
                };
            }
            TimeFormat::SinceCaptured => frame.checked_sub(1),
            TimeFormat::SinceDisplayed => self.shown_before(frame),
            _ => return timefmt::absolute(how, e, digits).or_else(none),
        };
        let Some(before) = before else {
            return Some(RelTime::between((e.ts_secs, e.nsecs()), e, digits).to_string());
        };
        let b = c.entry(before)?;
        RelTime::since(&b, e, digits).map_or_else(none, |t| Some(t.to_string()))
    }

    /// The Time column says something else now: its width is found anew.
    pub fn time_changed(&mut self) {
        if self.sort.col == order::TIME {
            self.unsort();
        }
        if !self.sized[order::TIME] {
            self.widths[order::TIME] = MIN_COL;
            self.fit = Fit::Grow;
        }
    }

    /// `frame` is in the list.
    pub fn shows(&self, frame: u64) -> bool {
        match &self.rows {
            Some(r) => r.binary_search(&frame).is_ok(),
            None => frame < self.row_count(),
        }
    }

    /// The packets shown, as runs.
    pub fn shown_runs(&self) -> Vec<(u64, u64)> {
        match (&self.rows, self.row_count()) {
            (_, 0) => Vec::new(),
            (Some(r), _) => marked::runs(r.iter().copied()),
            (None, n) => vec![(0, n - 1)],
        }
    }

    /// The user's own columns are these now.
    pub fn columns_changed(&mut self) {
        let now = options::get();
        let mut old: Vec<_> = std::mem::take(&mut self.own)
            .into_iter()
            .zip(self.widths.split_off(OWN))
            .zip(self.sized.split_off(OWN))
            .map(Some)
            .collect();
        let k = settings::get().data_px / theme::tide::font::DATA_DEFAULT;
        for c in &now.columns {
            // One that was there keeps its width.
            let had = old
                .iter_mut()
                .find(|o| o.as_ref().is_some_and(|((o, _), _)| o.title == c.title));
            let ((own, w), sized) = had.and_then(Option::take).unwrap_or_else(|| {
                let own = Own {
                    title: c.title.clone(),
                    fitted: false,
                };
                ((own, 92.0 * k), false)
            });
            self.own.push(own);
            self.widths.push(w);
            self.sized.push(sized);
        }
        if self.sort.col >= OWN {
            self.unsort();
            self.sort = Sort::default();
        }
        if self.col >= OWN + self.own.len() {
            self.col = order::INFO;
        }
        (self.resizing, self.over_title) = (None, None);
        // Until they are painted.
        self.cells.resize(OWN + self.own.len(), (0.0, 0.0));
        self.tell_columns();
    }

    /// Tells the dissection what the user's own columns are.
    pub fn tell_columns(&self) {
        if let Some(d) = self.capture.as_ref().and_then(|c| c.dissection()) {
            let all = &options::get().columns;
            d.set_columns(all.iter().map(|c| c.field.clone()).collect());
        }
    }

    /// `texts` as the columns are, from left to right.
    pub fn row_texts(&self, frame: u64) -> Vec<String> {
        let mut t = self.texts(frame);
        in_order(self.own.len())
            .map(|i| std::mem::take(&mut t[i]))
            .collect()
    }

    /// What `frame`'s row says, by the number of the column.
    pub fn texts(&self, frame: u64) -> Vec<String> {
        let mut out = vec![String::new(); OWN + self.own.len()];
        let Some((c, e)) = self
            .capture
            .as_ref()
            .and_then(|c| Some((c, c.entry(frame)?)))
        else {
            return out;
        };
        out[order::NO] = (frame + 1).to_string();
        out[order::TIME] = self.time(c, frame, &e).unwrap_or_default();
        out[order::DELTA] = self.delta(frame).unwrap_or_default();
        out[order::LENGTH] = e.orig_len.to_string();
        let Some(d) = c.dissection() else { return out };
        let texts = match d.final_row(frame).as_ref().and_then(|l| l.row()) {
            Some(r) => [&r.src, &r.dst, &r.protocol, &r.info].map(String::clone),
            None => d
                .block(frame)
                .and_then(|b| {
                    let r = b.row((frame % BLOCK_ROWS) as usize)?;
                    Some([r.src, r.dst, r.protocol, r.info].map(String::from))
                })
                .unwrap_or_default(),
        };
        let cols = [order::SRC, order::DST, order::PROTOCOL, order::INFO];
        for (col, text) in cols.into_iter().zip(texts) {
            out[col] = text;
        }
        if let Some(cells) = d.cells(frame) {
            for (o, text) in out[OWN..].iter_mut().zip(cells.iter()) {
                o.clone_from(text);
            }
        }
        out
    }

    pub fn frame_at(&self, row: u64) -> Option<u64> {
        let row = match self.order() {
            Some(o) => o.row(row)?,
            None => row,
        };
        match &self.rows {
            Some(r) => r.get(row as usize).copied(),
            None => (row < self.row_count()).then_some(row),
        }
    }

    pub fn row_of_frame(&self, frame: u64) -> Option<u64> {
        let row = match &self.rows {
            Some(r) => r.binary_search(&frame).ok().map(|i| i as u64),
            None => (frame < self.row_count()).then_some(frame),
        }?;
        self.order().map_or(Some(row), |o| o.place(row))
    }

    /// A new capture is shown: back to the default columns, widened once its rows are here.
    pub fn reset_columns(&mut self) {
        self.unsort();
        self.sort = Sort::default();
        self.settled = true;
        let k = settings::get().data_px / theme::tide::font::DATA_DEFAULT;
        self.widths.truncate(OWN);
        for (w, c) in self.widths.iter_mut().zip(COLS) {
            *w = c.2 * k;
        }
        self.widths_px = settings::get().data_px;
        self.sized = vec![false; OWN];
        self.own.clear();
        self.columns_changed();
        self.scroll_x = 0.0;
        self.fit = Fit::Grow;
    }

    /// Sizes the columns to the rows on screen.
    pub fn fit_columns(&mut self) {
        self.sized.fill(false);
        self.own.iter_mut().for_each(|o| o.fitted = false);
        self.fit = Fit::Exact;
    }

    pub fn scroll_x_by(&mut self, dx: f32) {
        self.scroll_x = (self.scroll_x + dx).clamp(0.0, self.max_x);
    }

    /// The column whose right edge is at `at`, in the titles.
    fn edge_at(&self, at: Point<Pixels>) -> Option<usize> {
        let o = self.bounds?.origin;
        let (x, y) = (f32::from(at.x - o.x), f32::from(at.y - o.y));
        if !(0.0..HEADER_H).contains(&y) {
            return None;
        }
        in_order(self.own.len())
            .rev()
            .filter(|i| *i != order::INFO)
            .find(|i| (x - self.cells[*i].0 - self.cells[*i].1).abs() <= EDGE)
    }

    fn resize(&mut self, x: Pixels) {
        let (Some((col, grab)), Some(b)) = (self.resizing, self.bounds) else {
            return;
        };
        let end = f32::from(x - b.origin.x) - grab;
        self.widths[col] = (end - self.cells[col].0).clamp(MIN_COL, 2000.0);
        self.sized[col] = true;
    }

    /// Row height before snapping to device pixels.
    fn logical_row_h(&self) -> f64 {
        f64::from(settings::get().row_h())
    }

    fn row_h(&self) -> f64 {
        effective_row_height_px_f64(self.logical_row_h(), self.scale)
    }

    fn body_h(&self) -> f64 {
        self.bounds
            .map(|b| f64::from(b.size.height) - HEADER_H as f64)
            .unwrap_or(400.0)
            .max(1.0)
    }

    fn max_scroll(&self) -> f64 {
        max_scroll_y_dpi(
            self.row_count(),
            self.body_h(),
            self.logical_row_h(),
            self.scale,
        )
    }

    fn visible_rows(&self) -> u64 {
        (self.body_h() / self.row_h()).floor().max(1.0) as u64
    }

    pub fn scroll_by(&mut self, dy: f64) {
        self.scroll_y = (self.scroll_y + dy).clamp(0.0, self.max_scroll());
        self.update_follow();
    }

    fn update_follow(&mut self) {
        if !self.live {
            return;
        }
        let at_bottom = self.scroll_y >= self.max_scroll() - 1.0;
        if at_bottom {
            self.follow_tail = true;
            self.unseen_from = None;
        } else if self.follow_tail {
            self.follow_tail = false;
            self.unseen_from = Some(self.row_count());
        }
    }

    fn ensure_visible(&mut self, row: u64) {
        let rh = self.row_h();
        let top = row as f64 * rh;
        if top < self.scroll_y {
            self.scroll_y = top;
        } else if top + rh > self.scroll_y + self.body_h() {
            self.scroll_y = top + rh - self.body_h();
        }
        self.scroll_y = self.scroll_y.clamp(0.0, self.max_scroll());
        self.update_follow();
    }

    /// Go to packet: select it and centre it.
    pub fn go_to_frame(&mut self, frame: u64) -> bool {
        let Some(row) = self.row_of_frame(frame) else {
            return false;
        };
        self.selected = Some(frame);
        let target = row as f64 * self.row_h() - (self.body_h() - self.row_h()) / 2.0;
        self.scroll_y = target.clamp(0.0, self.max_scroll());
        self.update_follow();
        true
    }

    pub fn jump_to_tail(&mut self) {
        self.follow_tail = true;
        self.unseen_from = None;
        self.scroll_y = self.max_scroll();
    }

    /// Replaces the displayed rows (filter applied or cleared), staying on the selection when
    /// it is still displayed.
    pub fn set_rows(&mut self, rows: Option<Arc<Vec<u64>>>) {
        self.view += 1;
        let keep = self.selected;
        self.unsort();
        self.settled = true;
        self.rows = rows;
        match keep.and_then(|f| self.row_of_frame(f)) {
            Some(row) => {
                let target = row as f64 * self.row_h() - (self.body_h() - self.row_h()) / 2.0;
                self.scroll_y = target.clamp(0.0, self.max_scroll());
            }
            None => {
                self.scroll_y = 0.0;
                self.reselect();
            }
        }
        self.restart_unseen();
    }

    /// The filter hides the selected packet: selects the nearest one before it that is shown,
    /// or else the first after it, as Wireshark does. With none selected, the first.
    fn reselect(&mut self) {
        let Some(rows) = self.rows.as_ref() else {
            return;
        };
        let at = match self.selected {
            Some(f) => rows.partition_point(|r| *r <= f).saturating_sub(1),
            // Watching packets arrive: nothing to stop at.
            None if self.live => return,
            None => 0,
        };
        self.selected = rows.get(at).copied();
        if let Some(f) = self.selected
            && !(self.live && self.follow_tail)
        {
            self.go_to_frame(f);
        }
    }

    /// The rows are other ones now: "new packets" counts from here.
    fn restart_unseen(&mut self) {
        if self.live && !self.follow_tail {
            self.unseen_from = Some(self.row_count());
        }
    }

    /// Shows the first matches of a filter that is still running. The selection stays, though
    /// its packet may not have come up yet.
    pub fn begin_rows(&mut self, rows: Vec<u64>) {
        self.view += 1;
        self.unsort();
        self.settled = false;
        self.rows = Some(Arc::new(rows));
        self.scroll_y = 0.0;
        self.restart_unseen();
    }

    /// More matches of the filter shown: nothing on screen moves.
    pub fn extend_rows(&mut self, more: Vec<u64>) {
        if more.is_empty() {
            return;
        }
        self.unsort();
        if let Some(rows) = self.rows.as_mut() {
            Arc::make_mut(rows).extend(more);
        }
    }

    /// The filter has checked every packet: goes to the selected one, unless the user has
    /// moved on, or lets go of it if the filter hides it.
    pub fn settle_rows(&mut self) {
        self.settled = true;
        let Some(f) = self.selected else {
            // Unless the user has scrolled on already.
            if self.scroll_y == 0.0 {
                self.reselect();
            }
            return;
        };
        match self.row_of_frame(f) {
            None => self.reselect(),
            Some(_) if self.scroll_y == 0.0 && !(self.live && self.follow_tail) => {
                self.go_to_frame(f);
            }
            Some(_) => {}
        }
    }

    /// Replaces the rows with a newer result of the same filter, keeping what is on screen
    /// where it is.
    pub fn refresh_rows(&mut self, rows: Vec<u64>) {
        self.view += 1;
        let rh = self.row_h();
        let top = (self.scroll_y / rh).floor();
        let anchor = self.frame_at(top as u64);
        let into = self.scroll_y - top * rh;
        self.unsort();
        self.settled = true;
        self.rows = Some(Arc::new(rows));
        if let (Some(a), Some(r)) = (anchor, &self.rows) {
            let at = r.partition_point(|f| *f < a);
            self.scroll_y = (at as f64 * rh + into).clamp(0.0, self.max_scroll());
        }
        if self
            .selected
            .is_some_and(|f| self.row_of_frame(f).is_none())
        {
            let y = self.scroll_y;
            self.reselect();
            self.scroll_y = y.clamp(0.0, self.max_scroll());
        }
        self.restart_unseen();
    }

    fn select_row(&mut self, row: u64) -> Option<u64> {
        let f = self.frame_at(row)?;
        self.selected = Some(f);
        self.ensure_visible(row);
        Some(f)
    }

    /// The column at `x` in the window.
    fn col_at(&self, x: Pixels) -> Option<usize> {
        let x = f32::from(x - self.bounds?.origin.x);
        self.cells
            .iter()
            .position(|(at, w)| (*at..at + w).contains(&x))
    }

    /// The title at `at`.
    fn title_at(&self, at: Point<Pixels>) -> Option<usize> {
        let y = at.y - self.bounds?.origin.y;
        (px(0.0)..px(HEADER_H))
            .contains(&y)
            .then(|| self.col_at(at.x))
            .flatten()
    }

    fn on_scrollbar(&self, at: Point<Pixels>) -> bool {
        self.bounds
            .is_some_and(|b| at.x >= b.origin.x + b.size.width - px(SCROLLBAR_W))
    }

    fn selected_row(&self) -> Option<u64> {
        self.selected.and_then(|f| self.row_of_frame(f))
    }

    fn row_at_y(&self, window_y: f64) -> Option<u64> {
        let b = self.bounds?;
        let local = window_y - f64::from(b.origin.y) - HEADER_H as f64;
        if local < 0.0 || self.row_count() == 0 {
            return None;
        }
        let a = map_scroll_y_dpi(
            self.scroll_y + local,
            self.logical_row_h(),
            self.scale,
            self.row_count(),
            CHUNK,
        );
        (a.global_first_row < self.row_count()).then_some(a.global_first_row)
    }

    fn scrollbar_drag(&mut self, window_y: f64) {
        let Some(b) = self.bounds else { return };
        let body_h = self.body_h();
        let thumb = thumb_h(body_h, self.row_count(), self.row_h());
        let local = window_y - f64::from(b.origin.y) - HEADER_H as f64 - thumb / 2.0;
        let ratio = (local / (body_h - thumb).max(1.0)).clamp(0.0, 1.0);
        self.scroll_y = ratio * self.max_scroll();
        self.update_follow();
    }
}

fn thumb_h(body_h: f64, rows: u64, row_h: f64) -> f64 {
    let content = rows as f64 * row_h;
    if content <= 0.0 {
        return body_h;
    }
    (body_h * body_h / content).clamp(MIN_THUMB.min(body_h), body_h)
}

pub enum TableEvent {
    Selected(Option<u64>),
    /// The context menu of a cell of the selected row was asked for, at this point.
    Menu {
        col: usize,
        at: Point<Pixels>,
    },
    /// The context menu of a column's title.
    TitleMenu {
        col: usize,
        at: Point<Pixels>,
    },
    /// Why the list can't be sorted by a column.
    CantSort(String),
}

pub struct PacketTable {
    pub state: Rc<RefCell<TableState>>,
    pub focus: FocusHandle,
}

impl EventEmitter<TableEvent> for PacketTable {}

impl PacketTable {
    pub fn new(cx: &mut Context<Self>) -> Self {
        Self {
            state: Rc::new(RefCell::new(TableState::new())),
            focus: cx.focus_handle(),
        }
    }

    fn select(&mut self, row: u64, cx: &mut Context<Self>) {
        let f = self.state.borrow_mut().select_row(row);
        cx.emit(TableEvent::Selected(f));
        cx.notify();
    }

    /// Selects the next packet shown (`by` 1) or the one before (-1).
    pub fn step(&mut self, by: i64, cx: &mut Context<Self>) {
        let row = {
            let s = self.state.borrow();
            let Some(last) = s.row_count().checked_sub(1) else {
                return;
            };
            s.selected_row()
                .map_or(0, |r| r.saturating_add_signed(by).min(last))
        };
        self.select(row, cx);
    }

    /// A click on the title of `col`.
    pub fn sort_by(&mut self, col: usize, cx: &mut Context<Self>) {
        let mut s = self.state.borrow_mut();
        if s.live && s.capture.as_ref().is_some_and(|c| c.is_indexing()) {
            cx.emit(TableEvent::CantSort(
                "The list can be sorted once the capture is stopped.".into(),
            ));
            return;
        }
        let sort = s.sort.clicked(col);
        // The present order stays where another isn't possible.
        if let Some(why) = s.too_many(sort) {
            cx.emit(TableEvent::CantSort(why));
            return;
        }
        s.unsort();
        s.sort = sort;
        if sort.is_natural()
            && let Some(f) = s.selected
        {
            s.go_to_frame(f);
        }
        cx.notify();
    }

    /// Sorts what is shown if it isn't, once that is possible.
    fn keep_sorted(&mut self, cx: &mut Context<Self>) {
        let mut s = self.state.borrow_mut();
        let by = s.sort;
        let count = s.row_count();
        if by.is_natural() || s.sorting.is_some() || !s.settled || s.order().is_some() {
            return;
        }
        let Some(c) = s.capture.clone().filter(|c| !c.is_indexing()) else {
            return;
        };
        if let Some(why) = s.too_many(by).or_else(|| order::never(&c, by)) {
            s.sort = Sort::default();
            cx.emit(TableEvent::CantSort(why));
            return;
        }
        if !order::is_ready(&c, by) {
            return;
        }
        let progress = Arc::new(order::Progress::default());
        s.sorting = Some(progress.clone());
        // Its progress shows in the status bar.
        let (seen, sorting) = (progress.clone(), self.state.clone());
        cx.spawn(async move |this, cx| {
            loop {
                let wait = cx.background_executor().timer(PROGRESS_EVERY);
                wait.await;
                let on = |s: &TableState| {
                    let now = s.sorting.as_ref();
                    now.is_some_and(|p| Arc::ptr_eq(p, &seen))
                };
                if !on(&sorting.borrow()) || this.update(cx, |_, cx| cx.notify()).is_err() {
                    break;
                }
            }
        })
        .detach();
        let (rows, state) = (s.rows.clone(), self.state.clone());
        cx.spawn(async move |this, cx| {
            let p = progress.clone();
            let r = cx
                .background_spawn(async move {
                    order::sort(&c, rows.as_deref().map(|r| r.as_slice()), count, by, &p)
                })
                .await;
            let _ = this.update(cx, |_, cx| {
                let mut s = state.borrow_mut();
                // Anything that changed the rows or the sort has taken this one off.
                if !s
                    .sorting
                    .as_ref()
                    .is_some_and(|p| Arc::ptr_eq(p, &progress))
                {
                    return;
                }
                s.sorting = None;
                match r {
                    Ok(Some(o)) => {
                        s.order = Some(Arc::new(o));
                        match s.selected {
                            Some(f) => {
                                s.go_to_frame(f);
                            }
                            None => s.scroll_y = 0.0,
                        }
                    }
                    Ok(None) => {}
                    Err(e) => {
                        s.sort = Sort::default();
                        cx.emit(TableEvent::CantSort(format!(
                            "The list couldn't be sorted: {e}."
                        )));
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    /// The context menu of the selected row, from the keyboard.
    fn on_menu_key(&mut self, cx: &mut Context<Self>) {
        let at = {
            let s = self.state.borrow();
            let (Some(b), Some(row)) = (s.bounds, s.selected_row()) else {
                return;
            };
            let y = (row + 1) as f64 * s.row_h() - s.scroll_y;
            let y = y.clamp(0.0, s.body_h()) as f32 + HEADER_H;
            let x = s.cells[s.col].0 + CELL_PAD;
            (s.col, b.origin + point(px(x), px(y)))
        };
        cx.emit(TableEvent::Menu {
            col: at.0,
            at: at.1,
        });
    }

    fn on_key(&mut self, ev: &KeyDownEvent, cx: &mut Context<Self>) {
        if ev.keystroke.key == "menu" {
            cx.stop_propagation();
            return self.on_menu_key(cx);
        }
        if ev.keystroke.modifiers.modified() {
            return;
        }
        let (count, cur, page) = {
            let s = self.state.borrow();
            (
                s.row_count(),
                s.selected_row(),
                s.visible_rows().saturating_sub(1).max(1),
            )
        };
        if count == 0 {
            return;
        }
        let last = count - 1;
        let target = match ev.keystroke.key.as_str() {
            "down" => cur.map_or(0, |r| (r + 1).min(last)),
            "up" => cur.map_or(0, |r| r.saturating_sub(1)),
            "pagedown" => cur.map_or(0, |r| (r + page).min(last)),
            "pageup" => cur.map_or(0, |r| r.saturating_sub(page)),
            "home" => 0,
            "end" => last,
            key @ ("left" | "right") => {
                let by = if key == "left" { -48.0 } else { 48.0 };
                self.state.borrow_mut().scroll_x_by(by);
                cx.stop_propagation();
                return cx.notify();
            }
            _ => return,
        };
        cx.stop_propagation();
        self.select(target, cx);
    }
}

impl Render for PacketTable {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        self.keep_sorted(cx);
        let state = self.state.clone();
        let focused = self.focus.is_focused(window);
        let edge = {
            let s = state.borrow();
            s.over_edge || s.resizing.is_some()
        };
        div()
            .id("packet-table")
            .key_context("PacketTable")
            .track_focus(&self.focus)
            .size_full()
            .overflow_hidden()
            .when(edge, |d| d.cursor_col_resize())
            .on_key_down(cx.listener(|this, ev: &KeyDownEvent, _, cx| this.on_key(ev, cx)))
            .on_action(cx.listener(|this, _: &ShowContextMenu, _, cx| this.on_menu_key(cx)))
            .on_mouse_down(
                MouseButton::Right,
                cx.listener(|this, ev: &MouseDownEvent, window, cx| {
                    window.focus(&this.focus, cx);
                    let (row, col) = {
                        let s = this.state.borrow();
                        if let Some(col) = s.title_at(ev.position) {
                            cx.stop_propagation();
                            let at = ev.position;
                            return cx.emit(TableEvent::TitleMenu { col, at });
                        }
                        if s.on_scrollbar(ev.position) {
                            return;
                        }
                        (
                            s.row_at_y(f64::from(ev.position.y)),
                            s.col_at(ev.position.x).unwrap_or(order::INFO),
                        )
                    };
                    let Some(row) = row else { return };
                    cx.stop_propagation();
                    this.state.borrow_mut().col = col;
                    // Acts on the row it is over, so that one is selected.
                    if this.state.borrow().selected_row() != Some(row) {
                        this.select(row, cx);
                    }
                    cx.emit(TableEvent::Menu {
                        col,
                        at: ev.position,
                    });
                }),
            )
            .on_scroll(cx.listener(|this, ev: &ScrollEvent, _, cx| {
                let mut s = this.state.borrow_mut();
                let (mut dx, mut dy) = match ev.delta {
                    ScrollDelta::Pixels(p) => (-f64::from(p.x), -f64::from(p.y)),
                    ScrollDelta::Lines(l) => {
                        let step = s.row_h() * 3.0;
                        (-(l.x as f64) * step, -(l.y as f64) * step)
                    }
                };
                if ev.modifiers.shift && dx == 0.0 {
                    (dx, dy) = (dy, 0.0);
                }
                if dy != 0.0 {
                    s.scroll_by(dy);
                }
                s.scroll_x_by(dx as f32);
                cx.notify();
            }))
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|this, ev: &MouseDownEvent, window, cx| {
                    window.focus(&this.focus, cx);
                    let edge = this.state.borrow().edge_at(ev.position);
                    if let Some(col) = edge {
                        let mut s = this.state.borrow_mut();
                        if ev.click_count == 2 {
                            // To the text on screen, as in any list.
                            s.sized[col] = false;
                            s.widths[col] = MIN_COL;
                            match col.checked_sub(OWN) {
                                Some(i) => s.own[i].fitted = false,
                                None => s.fit = Fit::Grow,
                            }
                        } else if let Some(b) = s.bounds {
                            let end = s.cells[col].0 + s.cells[col].1;
                            s.resizing = Some((col, f32::from(ev.position.x - b.origin.x) - end));
                        }
                        return cx.notify();
                    }
                    let (title, on_bar, row) = {
                        let s = this.state.borrow();
                        (
                            s.title_at(ev.position),
                            s.on_scrollbar(ev.position),
                            s.row_at_y(f64::from(ev.position.y)),
                        )
                    };
                    if let Some(col) = title {
                        this.sort_by(col, cx);
                    } else if on_bar {
                        let mut s = this.state.borrow_mut();
                        s.dragging_scrollbar = true;
                        s.scrollbar_drag(f64::from(ev.position.y));
                        cx.notify();
                    } else if let Some(r) = row {
                        let col = this.state.borrow().col_at(ev.position.x);
                        if let Some(col) = col {
                            this.state.borrow_mut().col = col;
                        }
                        this.select(r, cx);
                    }
                }),
            )
            .on_mouse_move(cx.listener(|this, ev: &MouseMoveEvent, _, cx| {
                let mut s = this.state.borrow_mut();
                if s.resizing.is_some() {
                    if ev.pressed_button == Some(MouseButton::Left) {
                        s.resize(ev.position.x);
                    } else {
                        s.resizing = None;
                    }
                    return cx.notify();
                }
                if s.dragging_scrollbar {
                    if ev.pressed_button != Some(MouseButton::Left) {
                        s.dragging_scrollbar = false;
                    } else {
                        s.scrollbar_drag(f64::from(ev.position.y));
                    }
                    cx.notify();
                    return;
                }
                let over = s.on_scrollbar(ev.position);
                let row = (!over)
                    .then(|| s.row_at_y(f64::from(ev.position.y)))
                    .flatten();
                let edge = s.edge_at(ev.position).is_some();
                let title = s.title_at(ev.position).filter(|_| !edge);
                if (over, row, title, edge)
                    != (s.over_scrollbar, s.hovered, s.over_title, s.over_edge)
                {
                    (s.over_scrollbar, s.hovered, s.over_title) = (over, row, title);
                    s.over_edge = edge;
                    cx.notify();
                }
            }))
            .on_hover(cx.listener(|this, on: &bool, _, cx| {
                if !on {
                    let mut s = this.state.borrow_mut();
                    (s.over_scrollbar, s.hovered, s.over_title) = (false, None, None);
                    s.over_edge = false;
                    cx.notify();
                }
            }))
            .on_mouse_up_out(
                MouseButton::Left,
                cx.listener(|this, _, _, cx| {
                    let mut s = this.state.borrow_mut();
                    s.dragging_scrollbar = false;
                    s.resizing = None;
                    cx.notify();
                }),
            )
            .on_mouse_up(
                MouseButton::Left,
                cx.listener(|this, _, _, cx| {
                    let mut s = this.state.borrow_mut();
                    s.dragging_scrollbar = false;
                    s.resizing = None;
                    cx.notify();
                }),
            )
            .child(TableElement { state, focused })
    }
}

struct TableElement {
    state: Rc<RefCell<TableState>>,
    focused: bool,
}

impl Element for TableElement {
    type RequestLayoutState = ();
    type PrepaintState = ();

    fn id(&self) -> Option<ElementId> {
        None
    }

    fn source_location(&self) -> Option<&'static core::panic::Location<'static>> {
        None
    }

    fn request_layout(
        &mut self,
        _: Option<&GlobalElementId>,
        _: Option<&InspectorElementId>,
        window: &mut Window,
        cx: &mut App,
    ) -> (LayoutId, ()) {
        let mut style = Style::default();
        style.size.width = relative(1.0).into();
        style.size.height = relative(1.0).into();
        (window.request_layout(style, [], cx), ())
    }

    fn prepaint(
        &mut self,
        _: Option<&GlobalElementId>,
        _: Option<&InspectorElementId>,
        bounds: Bounds<Pixels>,
        _: &mut (),
        window: &mut Window,
        _cx: &mut App,
    ) {
        let mut s = self.state.borrow_mut();
        s.bounds = Some(bounds);
        s.scale = sanitize_scale_factor(window.scale_factor());
        let max = s.max_scroll();
        if s.live && s.follow_tail {
            s.scroll_y = max;
        }
        s.scroll_y = s.scroll_y.clamp(0.0, max);
        if s.row_count() > 0 && s.capture.as_ref().is_some_and(|c| !c.is_indexing()) {
            let page = s.body_h() * 1.37;
            let max = s.max_scroll();
            if let Some(b) = &mut s.bench
                && b.left > 0
            {
                b.left -= 1;
                s.scroll_y = (s.scroll_y + page) % max.max(1.0);
                window.request_animation_frame();
            }
        }
        let size = settings::get().data_px;
        if s.widths_px != size {
            // Zoomed: columns keep their size in characters.
            let k = size / s.widths_px;
            s.widths.iter_mut().for_each(|w| *w *= k);
            s.widths_px = size;
        }
        s.atlas.ensure_built(&theme::data_font(), px(size), window);
    }

    fn paint(
        &mut self,
        _: Option<&GlobalElementId>,
        _: Option<&InspectorElementId>,
        bounds: Bounds<Pixels>,
        _: &mut (),
        _: &mut (),
        window: &mut Window,
        cx: &mut App,
    ) {
        let p = palette();
        let set = settings::get();
        let t0 = Instant::now();
        let mut guard = self.state.borrow_mut();
        let s = &mut *guard;
        let data = theme::data_font();
        let data_px = px(set.data_px);
        let ui = theme::ui_medium();
        let phys = px(1.0 / s.scale);
        let header_h = px(HEADER_H);
        let content_w = (f32::from(bounds.size.width) - SCROLLBAR_W).max(0.0);
        let advance = f32::from(s.atlas.advance_px()).max(1.0);

        window.paint_quad(fill(bounds, p.surface));

        let count = s.row_count();
        // The highest packet number always fits.
        let total = s.capture.as_ref().map_or(0, |c| c.frame_count());
        let digits = total.max(1).ilog10() as usize + 1;
        if !s.sized[0] {
            s.widths[0] = s.widths[0].max(fit_width(0, digits, advance));
        }
        // Info has none of its own.
        s.widths[order::INFO] = 0.0;
        let fixed: f32 = s.widths.iter().sum();
        let info = (content_w - fixed).max(MIN_INFO);
        s.max_x = (fixed + info - content_w).max(0.0);
        s.scroll_x = s.scroll_x.clamp(0.0, s.max_x);
        let mut x = -s.scroll_x;
        // Each column's left edge and width.
        let own = s.own.len();
        let mut cells = vec![(0.0, 0.0); OWN + own];
        for i in in_order(own) {
            let w = if i == order::INFO { info } else { s.widths[i] };
            cells[i] = (x, w);
            x += w;
        }
        s.cells.clone_from(&cells);

        // Header
        let header = Bounds::new(bounds.origin, size(bounds.size.width, header_h));
        window.paint_quad(fill(header, p.raised));
        window.paint_quad(fill(
            Bounds::new(
                point(bounds.origin.x, bounds.origin.y + header_h - phys),
                size(bounds.size.width, phys),
            ),
            p.border,
        ));
        if let Some(i) = s.over_title {
            let (x, w) = cells[i];
            let over = Bounds::new(
                point(bounds.origin.x + px(x), bounds.origin.y),
                size(px(w), header_h - phys),
            );
            window.paint_quad(fill(over.intersect(&header), p.hover));
        }
        if s.over_edge || s.resizing.is_some() {
            // Where the columns end, while one can be dragged.
            for i in in_order(own).filter(|i| *i != order::INFO) {
                let (x, w) = cells[i];
                let at = point(
                    bounds.origin.x + px(x + w) - phys,
                    bounds.origin.y + px(5.0),
                );
                let line = Bounds::new(at, size(phys, header_h - px(10.0)));
                window.paint_quad(fill(line.intersect(&header), p.border_strong));
            }
        }
        // Dim until the rows are in that order.
        let sort = s.sort;
        let arrow = if sort.is_natural() || s.order().is_some() {
            p.text
        } else {
            p.disabled
        };
        let mut titles = vec![0.0f32; cells.len()];
        for (i, (x, w)) in cells.iter().copied().enumerate() {
            let (title, right) = match i.checked_sub(OWN) {
                None => (COLS[i].0, COLS[i].1),
                Some(i) => (s.own[i].title.as_str(), false),
            };
            let cell = Bounds::new(
                point(bounds.origin.x + px(x + CELL_PAD), bounds.origin.y),
                size(px((w - 2.0 * CELL_PAD).max(0.0)), header_h),
            )
            .intersect(&header);
            if cell.size.width <= px(0.0) {
                continue;
            }
            window.with_content_mask(Some(ContentMask { bounds: cell }), |window| {
                let line = s.text_cache.get_or_shape(
                    TextStyleId::HeaderText,
                    title,
                    &ui,
                    LABEL,
                    p.secondary,
                    window,
                );
                let dx = if right {
                    (cell.size.width - line.width).max(px(0.0))
                } else {
                    px(0.0)
                };
                titles[i] = f32::from(line.width).ceil() + 2.0 * CELL_PAD;
                let mut dx = dx;
                if sort.col == i {
                    titles[i] += ARROW_W;
                    // After the title, or at the edge where the title ends at it.
                    let mut x = dx + line.width + px(4.0);
                    if right {
                        dx -= px(ARROW_W);
                        x -= px(ARROW_W);
                    }
                    let y = cell.origin.y + px(12.0);
                    let (base, tip) = if sort.desc { (-2.5, 2.5) } else { (2.5, -2.5) };
                    let at = |x2: f32, y2: f32| point(cell.origin.x + x + px(x2), y + px(y2));
                    let mut b = PathBuilder::fill();
                    b.move_to(at(0.0, base));
                    b.line_to(at(8.0, base));
                    b.line_to(at(4.0, tip));
                    b.close();
                    if let Ok(path) = b.build() {
                        window.paint_path(path, arrow);
                    }
                }
                let _ = line.paint(
                    point(cell.origin.x + dx, cell.origin.y + px(4.0)),
                    px(16.0),
                    TextAlign::Left,
                    None,
                    window,
                    cx,
                );
            });
        }
        // The title is as wide at any zoom.
        for (i, title) in titles.into_iter().enumerate() {
            let w = &mut s.widths[i];
            if i != order::INFO && *w < title && !s.sized[i] {
                *w = title;
                window.request_animation_frame();
            }
        }
        if self.focused {
            window.paint_quad(fill(
                Bounds::new(bounds.origin, size(bounds.size.width, px(1.0))),
                p.focus,
            ));
        }

        let body = Bounds::new(
            point(bounds.origin.x, bounds.origin.y + header_h),
            size(
                bounds.size.width,
                (bounds.size.height - header_h).max(px(0.0)),
            ),
        );
        let body_content = Bounds::new(body.origin, size(px(content_w), body.size.height));
        let Some(capture) = s.capture.clone() else {
            return;
        };
        if count == 0 {
            return;
        }

        let a = map_scroll_y_dpi(s.scroll_y, s.logical_row_h(), s.scale, count, CHUNK);
        let row_h = a.effective_row_height_px;
        let line_h = px(row_h);
        let visible = ((f32::from(body.size.height) / row_h).ceil() as u64 + 2)
            .min(count - a.global_first_row);
        let dissect = capture.dissection();
        capture.next_frame();
        if let Some(d) = &dissect {
            d.next_frame();
        }
        // Rows about to scroll into view: asked for early, so they rarely change on screen.
        if let Some(d) = &dissect {
            for near in [
                a.global_first_row.saturating_sub(visible),
                (a.global_first_row + 2 * visible).min(count - 1),
            ] {
                if let Some(f) = s.frame_at(near) {
                    d.final_row(f);
                }
            }
        }
        let selected = s.selected;
        let natural = s.sort.is_natural();
        let kept = s.related.take();
        let related = kept.as_ref().filter(|r| selected == Some(r.frame));
        let hovered = s.hovered.filter(|_| !s.dragging_scrollbar);
        let has_iface_names = capture.interface(0).is_some();
        // Longest text on screen per column, and whether every row had its columns.
        let mut longest = vec![0usize; OWN + own];
        let mut complete = true;
        // The same for the user's own ones.
        let mut own_complete = true;
        let mut scratch = std::mem::take(&mut s.s);
        let [s_no, s_time, s_delta, s_len, s_info] = &mut scratch;

        window.with_content_mask(
            Some(ContentMask {
                bounds: body_content,
            }),
            |window| {
                for i in 0..visible {
                    let row = a.global_first_row + i;
                    let y = body.origin.y + px(a.subpixel_y + i as f32 * row_h);
                    let rb = Bounds::new(point(body.origin.x, y), size(px(content_w), line_h));
                    let Some(frame) = s.frame_at(row) else {
                        continue;
                    };
                    let is_sel = selected == Some(frame);
                    let line = |x: f32, w: f32| {
                        Bounds::new(point(body.origin.x + px(x), y), size(px(w), line_h))
                    };
                    let Some(e) = capture.entry(frame) else {
                        // Block still loading: quiet skeleton bars, no text.
                        complete = false;
                        for (ci, w) in [32.0, 64.0, 56.0, 96.0, 96.0, 48.0, 24.0]
                            .into_iter()
                            .enumerate()
                        {
                            window.paint_quad(fill(
                                Bounds::new(
                                    point(
                                        body.origin.x + px(cells[ci].0 + CELL_PAD),
                                        y + px(row_h / 2.0 - 3.0),
                                    ),
                                    size(px(w), px(6.0)),
                                ),
                                p.raised,
                            ));
                        }
                        continue;
                    };
                    s_no.clear();
                    let _ = write!(s_no, "{}", frame + 1);
                    s_time.clear();
                    match s.time(&capture, frame, &e) {
                        Some(t) => s_time.push_str(&t),
                        None => complete = false,
                    }
                    s_delta.clear();
                    if let Some(before) = s.shown_before(frame) {
                        match capture.entry(before) {
                            Some(b) => {
                                if let Some(t) = capture.time_between(&b, &e) {
                                    let _ = write!(s_delta, "{t}");
                                }
                            }
                            None => complete = false,
                        }
                    }
                    s_len.clear();
                    let _ = write!(s_len, "{}", e.orig_len);
                    s_info.clear();
                    if e.cap_len < e.orig_len {
                        s_info.push_str("[Packet size limited during capture]");
                    }
                    let cols = dissect.as_ref().and_then(|d| d.block(frame));
                    let mut row_cols = cols
                        .as_ref()
                        .and_then(|b| b.row((frame % BLOCK_ROWS) as usize));
                    let last = dissect.as_ref().and_then(|d| d.final_row(frame));
                    if let Some(r) = &mut row_cols
                        && let Some(f) = last.as_ref().and_then(|l| l.row())
                    {
                        (r.src, r.dst, r.protocol, r.info) = (&f.src, &f.dst, &f.protocol, &f.info);
                        r.fg = f.color.map(|c| c.fg);
                        r.bg = f.color.map(|c| c.bg);
                        r.severity = f.severity;
                    }
                    let link_proto = if has_iface_names {
                        capture
                            .interface(e.global_iface_id())
                            .map(|i| link_type_name(i.link_type))
                            .unwrap_or("")
                    } else {
                        ""
                    };
                    let colors = row_cols
                        .as_ref()
                        .and_then(|r| row_colors(r.fg?, r.bg?, r.protocol));

                    // A marked packet is the other way round: light on dark or dark on light.
                    let marked = s.marked.has(frame);

                    // Fill: the selection's, or else the mark's or the colouring rule's tint.
                    if is_sel {
                        window.paint_quad(fill(
                            rb,
                            if self.focused {
                                p.selected
                            } else {
                                p.selected_unfocused
                            },
                        ));
                        let bar = if self.focused { 2.0 } else { 0.0 };
                        if marked {
                            window.paint_quad(fill(line(bar, 3.0), p.text));
                        } else if let Some(c) = &colors {
                            window.paint_quad(fill(line(bar, 3.0), c.stripe));
                        }
                        if self.focused {
                            window.paint_quad(fill(line(0.0, bar), p.accent));
                        }
                    } else if marked {
                        let ink = if hovered == Some(row) { 0.75 } else { 0.85 };
                        window.paint_quad(fill(rb, p.text.opacity(ink)));
                    } else {
                        if let Some(c) = &colors {
                            window.paint_quad(fill(rb, c.bg));
                        }
                        if hovered == Some(row) {
                            // Over a tint this lightens it, so the rule still shows.
                            window.paint_quad(fill(
                                rb,
                                if colors.is_some() {
                                    p.text.opacity(0.07)
                                } else {
                                    p.hover
                                },
                            ));
                        }
                    }
                    // Not analyzed yet: a dotted left edge until it is.
                    if dissect.is_some() && row_cols.is_none() && !is_sel {
                        let mut dy = 0.0;
                        while dy < row_h {
                            window.paint_quad(fill(
                                Bounds::new(
                                    point(body.origin.x, y + px(dy)),
                                    size(px(1.0), px(2.0_f32.min(row_h - dy))),
                                ),
                                p.accent,
                            ));
                            dy += 4.0;
                        }
                    }

                    if let Some(r) = related {
                        // In the No. column, which may be scrolled out of sight.
                        let left = body.origin.x + px(cells[0].0);
                        let rb = Bounds::new(point(left, y), rb.size);
                        // A line between two packets means something only while they are in
                        // the order they came in.
                        let conv = last.as_ref().and_then(|l| l.row()).map(|r| r.conversation);
                        if natural && let Some(l) = r.line(frame, conv) {
                            let ink = if l == related::Line::Past {
                                p.secondary
                            } else {
                                p.accent
                            };
                            related::paint_line(l, rb, ink, window);
                        }
                        if let Some(k) = r.relation(frame) {
                            related::paint_relation(k, rb, p.secondary, window);
                        }
                    }

                    let quarantined = row_cols.as_ref().is_some_and(|r| r.quarantined);
                    let fg = if is_sel {
                        p.text
                    } else if marked {
                        p.surface
                    } else if quarantined {
                        p.danger
                    } else {
                        colors.and_then(|c| c.fg).unwrap_or(p.text)
                    };
                    let no_fg = if is_sel || marked || colors.is_some_and(|c| c.fg.is_some()) {
                        fg
                    } else {
                        p.secondary
                    };
                    let (src, dst, proto) = match &row_cols {
                        Some(r) => (r.src, r.dst, r.protocol),
                        None => {
                            complete &= dissect.is_none();
                            ("", "", link_proto)
                        }
                    };
                    if let Some(r) = &row_cols {
                        s_info.clear();
                        s_info.push_str(r.info);
                    }
                    let early = if row_cols.is_some() || marked {
                        fg
                    } else {
                        p.secondary
                    };
                    let texts: [(&str, Hsla); 8] = [
                        (s_no, no_fg),
                        (s_time, fg),
                        (s_delta, fg),
                        (src, fg),
                        (dst, fg),
                        (proto, early),
                        (s_len, fg),
                        (s_info, early),
                    ];
                    let style = if is_sel {
                        TextStyleId::RowSelectedText
                    } else {
                        TextStyleId::RowDarkText
                    };
                    let mine = match &dissect {
                        Some(d) if own > 0 => d.cells(frame),
                        _ => None,
                    };
                    own_complete &= mine.is_some();
                    let mine = mine.iter().flat_map(|m| m.iter()).take(own);
                    let mine = mine.map(|t| (t.as_str(), early));
                    for (ci, (txt, color)) in texts.into_iter().chain(mine).enumerate() {
                        if txt.is_empty() {
                            continue;
                        }
                        let (x, w) = cells[ci];
                        let inner = w - 2.0 * CELL_PAD;
                        let room = (inner / advance + 0.01).floor().max(0.0) as usize;
                        // Other scripts have their own widths: where the text must be cut
                        // to leave room for the "…", in bytes, if it must.
                        let mut cut_at = None;
                        let chars = if txt.is_ascii() {
                            txt.len()
                        } else {
                            let l = s
                                .text_cache
                                .get_or_shape(style, txt, &data, data_px, color, window);
                            if f32::from(l.width) > inner + 0.5 {
                                let end = px((inner - advance).max(0.0));
                                let mut i = l.index_for_x(end).unwrap_or(0).min(txt.len());
                                while !txt.is_char_boundary(i) {
                                    i -= 1;
                                }
                                cut_at = Some((i, l.x_for_index(i)));
                            }
                            (f32::from(l.width) / advance).ceil() as usize
                        };
                        if let Some(l) = longest.get_mut(ci) {
                            *l = (*l).max(chars);
                        }
                        if room == 0 {
                            continue;
                        }
                        // What is shown, and where its "…" goes.
                        let (shown, cut) = match cut_at {
                            Some((end, x)) => (&txt[..end], Some(x)),
                            None if txt.is_ascii() && chars > room => {
                                (&txt[..room - 1], Some(px((room - 1) as f32 * advance)))
                            }
                            None => (txt, None),
                        };
                        let left = body.origin.x + px(x + CELL_PAD);
                        let right = COLS.get(ci).is_some_and(|c| c.1);
                        let at = if right && cut.is_none() {
                            left + px(inner - chars as f32 * advance)
                        } else {
                            left
                        };
                        let clip =
                            Bounds::new(point(left, y), size(px(inner + CELL_PAD * 0.5), line_h))
                                .intersect(&body_content);
                        if clip.size.width <= px(0.0) {
                            continue;
                        }
                        window.with_content_mask(Some(ContentMask { bounds: clip }), |window| {
                            let mut paint = |t: &str, x: Pixels, window: &mut Window| {
                                s.atlas.paint_ascii_or_cached(
                                    &mut s.text_cache,
                                    style,
                                    t,
                                    point(x, y),
                                    line_h,
                                    &data,
                                    data_px,
                                    color,
                                    window,
                                    cx,
                                );
                            };
                            paint(shown, at, window);
                            if let Some(x) = cut {
                                paint("…", at + x, window);
                            }
                        });
                    }
                }
            },
        );

        // Numbers cut short say something else, so those columns grow with what is shown, the
        // times at once to the last packet's.
        if s.fit != Fit::No
            && !capture.is_indexing()
            && let Some(t) = capture
                .entry(total.saturating_sub(1))
                .and_then(|e| s.time(&capture, total - 1, &e))
        {
            longest[order::TIME] = longest[order::TIME].max(t.len());
        }
        for (i, chars) in longest.iter().take(order::INFO).enumerate() {
            let want = fit_width(i, *chars, advance);
            if COLS[i].1 && !s.sized[i] && s.widths[i] < want {
                s.widths[i] = want;
                window.request_animation_frame();
            }
        }
        if s.fit != Fit::No && complete {
            for (i, chars) in longest.iter().take(order::INFO).copied().enumerate() {
                if s.sized[i] {
                    continue;
                }
                let want = fit_width(i, chars.max(COLS[i].0.len()), advance);
                s.widths[i] = match s.fit {
                    Fit::Exact => want,
                    _ => s.widths[i].max(want),
                };
            }
            s.fit = Fit::No;
            window.request_animation_frame();
        }
        if own_complete {
            for i in OWN..OWN + own {
                let o = &mut s.own[i - OWN];
                if !std::mem::replace(&mut o.fitted, true) && !s.sized[i] {
                    s.widths[i] = fit_width(i, longest[i].max(o.title.chars().count()), advance);
                    window.request_animation_frame();
                }
            }
        }
        s.s = scratch;
        s.related = kept;
        if let Some(b) = &mut s.bench
            && s.capture.as_ref().is_some_and(|c| !c.is_indexing())
        {
            b.paint_us.push(t0.elapsed().as_micros() as u64);
            if let Some(l) = b.last {
                b.interval_us.push(l.elapsed().as_micros() as u64);
            }
            b.last = Some(Instant::now());
            if b.left == 0 && !b.paint_us.is_empty() {
                let pct = |v: &mut Vec<u64>, q: f64| {
                    v.sort_unstable();
                    v.get(((v.len() - 1) as f64 * q) as usize)
                        .copied()
                        .unwrap_or(0)
                };
                let (mut pu, mut iu) = (
                    std::mem::take(&mut b.paint_us),
                    std::mem::take(&mut b.interval_us),
                );
                eprintln!(
                    "BENCH table paint: frames={} median={}us p99={}us max={}us | frame interval median={}us p99={}us",
                    pu.len(),
                    pct(&mut pu, 0.5),
                    pct(&mut pu, 0.99),
                    pu.last().copied().unwrap_or(0),
                    pct(&mut iu, 0.5),
                    pct(&mut iu, 0.99)
                );
                s.bench = None;
            }
        }

        // Scrollbar, with marks where the errors are.
        let track_x = body.origin.x + body.size.width - px(SCROLLBAR_W);
        let body_h = f64::from(body.size.height);
        if let Some(o) = dissect.as_ref().and_then(|d| d.overview()) {
            let same_rows = |a: &Option<Arc<Vec<u64>>>, b: &Option<Arc<Vec<u64>>>| match (a, b) {
                (Some(a), Some(b)) => Arc::ptr_eq(a, b),
                (None, None) => true,
                _ => false,
            };
            let order = s.order().cloned();
            let same_order = |a: &Option<Arc<Order>>| match (a, &order) {
                (Some(a), Some(b)) => Arc::ptr_eq(a, b),
                (None, None) => true,
                _ => false,
            };
            let fresh = s.marks.as_ref().is_some_and(|m| {
                Arc::ptr_eq(&m.overview, &o)
                    && same_rows(&m.rows, &s.rows)
                    && m.count == count
                    && same_order(&m.order)
            });
            if !fresh {
                s.marks = Some(Marks {
                    steps: mark_steps(
                        &o.errors,
                        s.rows.as_deref().map(|r| r.as_slice()),
                        count,
                        order.as_deref(),
                    ),
                    order,
                    overview: o,
                    rows: s.rows.clone(),
                    count,
                });
            }
            let mut last = -1;
            for i in s
                .marks
                .iter()
                .flat_map(|m| m.steps.iter().enumerate().filter(|(_, on)| **on))
                .map(|(i, _)| i)
            {
                let y = ((body_h - 2.0) * i as f64 / MARK_STEPS as f64) as i32;
                if y != last {
                    last = y;
                    window.paint_quad(fill(
                        Bounds::new(
                            point(track_x + px(2.0), body.origin.y + px(y as f32)),
                            size(px(6.0), px(2.0)),
                        ),
                        p.danger,
                    ));
                }
            }
        }
        let th = thumb_h(body_h, count, row_h as f64);
        let max = max_scroll_y_dpi(count, body_h, s.logical_row_h(), s.scale).max(1.0);
        let ratio = (s.scroll_y / max).clamp(0.0, 1.0);
        let ty = (body_h - th) * ratio;
        if th < body_h {
            window.paint_quad(
                fill(
                    Bounds::new(
                        point(track_x + px(2.0), body.origin.y + px(ty as f32)),
                        size(px(6.0), px(th as f32)),
                    ),
                    if s.dragging_scrollbar || s.over_scrollbar {
                        p.secondary
                    } else {
                        p.border_strong
                    },
                )
                .corner_radii(px(3.0)),
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{COLS, MARK_STEPS, MIN_THUMB, Order, fit_width, in_order, mark_steps, thumb_h};

    #[test]
    fn the_users_columns_are_before_info() {
        assert!(in_order(0).eq(0..COLS.len()));
        assert!(in_order(2).eq([0, 1, 2, 3, 4, 5, 6, 8, 9, 7]));
    }

    #[test]
    fn columns_fit_their_text() {
        assert_eq!(fit_width(1, 10, 7.5), 91.0);
        // An IPv6 address fits; a runaway name doesn't take over the list.
        assert_eq!(fit_width(2, 39, 7.5), 293.0 + 16.0);
        assert_eq!(fit_width(2, 500, 7.5), 300.0 + 16.0);
    }

    #[test]
    fn marks_land_where_the_rows_are() {
        let on = |v: Vec<bool>| -> Vec<usize> {
            v.iter()
                .enumerate()
                .filter(|(_, b)| **b)
                .map(|(i, _)| i)
                .collect()
        };
        let n = MARK_STEPS as u64;
        assert_eq!(
            on(mark_steps(&[0, n], None, 2 * n, None)),
            [0, MARK_STEPS / 2]
        );
        // Filtered: frame 7 is row 1 of 2, whichever list is shorter.
        assert_eq!(
            on(mark_steps(&[7], Some(&[3, 7]), 2, None)),
            [MARK_STEPS / 2]
        );
        assert_eq!(
            on(mark_steps(&[1, 2, 7, 9], Some(&[3, 7]), 2, None)),
            [MARK_STEPS / 2]
        );
        assert!(on(mark_steps(&[1], None, 0, None)).is_empty());
        // Sorted the other way round, the last packet's mark is at the top.
        let back = Order::Reversed(n);
        assert_eq!(on(mark_steps(&[n - 1], None, n, Some(&back))), [0]);
    }

    #[test]
    fn the_thumb_stays_grabbable() {
        assert_eq!(thumb_h(500.0, 60_000_000, 20.0), MIN_THUMB);
        assert_eq!(thumb_h(500.0, 1, 20.0), 500.0);
        assert_eq!(thumb_h(10.0, 60_000_000, 20.0), 10.0);
    }
}
