//! The packet list: the M0 benchmark's custom-painted table, re-skinned for Tokyo Night and fed
//! from [`Capture`] instead of synthetic data.
//!
//! Per the motion rules, rows never animate. The only motion here is a smooth scroll for short
//! jumps (go-to, live follow) and a one-off flash on a go-to target.

use std::cell::RefCell;
use std::fmt::Write as _;
use std::rc::Rc;
use std::sync::Arc;
use std::time::{Duration, Instant};

use gpui_kit::*;

use crate::dissect::rgb16;
use crate::model::{BLOCK_ROWS, Capture, link_type_name};
use crate::motion::{self, Motion};
use crate::render::addressing::{
    DEFAULT_ROW_HEIGHT_PX, effective_row_height_px_f64, map_scroll_y_dpi, max_scroll_y_dpi,
    sanitize_scale_factor,
};
use crate::render::text_cache::{
    AsciiMonoAtlas, DEFAULT_SHAPED_CACHE_CAPACITY, ShapedLineCache, TextStyleId,
};
use crate::theme::{MONO_FONT, PALETTE, UI_FONT};

pub const HEADER_H: f32 = 26.0;
const SCROLLBAR_W: f32 = 10.0;
const CHUNK: u32 = BLOCK_ROWS as u32;
/// (title, x offset). Info takes the rest.
const COLS: [(&str, f32); 7] = [
    ("No.", 12.0),
    ("Time", 96.0),
    ("Source", 206.0),
    ("Destination", 376.0),
    ("Protocol", 546.0),
    ("Length", 666.0),
    ("Info", 742.0),
];

struct ScrollAnim {
    from: f64,
    to: f64,
    start: Instant,
    dur: Duration,
    ease: Rc<dyn Fn(f32) -> f32>,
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
    pub scroll_y: f64,
    /// Selected frame, 0-based.
    pub selected: Option<u64>,
    pub live: bool,
    pub follow_tail: bool,
    /// Row count when the user scrolled away from the live tail.
    pub unseen_from: Option<u64>,
    bounds: Option<Bounds<Pixels>>,
    scale: f32,
    anim: Option<ScrollAnim>,
    flash: Option<(u64, Instant, Duration)>,
    dragging_scrollbar: bool,
    text_cache: ShapedLineCache,
    atlas: AsciiMonoAtlas,
    s: [String; 4],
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
            scroll_y: 0.0,
            selected: None,
            live: false,
            follow_tail: false,
            unseen_from: None,
            bounds: None,
            scale: 1.0,
            anim: None,
            flash: None,
            dragging_scrollbar: false,
            text_cache: ShapedLineCache::new(DEFAULT_SHAPED_CACHE_CAPACITY),
            atlas: AsciiMonoAtlas::new(),
            s: Default::default(),
        }
    }

    pub fn row_count(&self) -> u64 {
        match (&self.rows, &self.capture) {
            (Some(r), _) => r.len() as u64,
            (None, Some(c)) => c.frame_count(),
            _ => 0,
        }
    }

    pub fn frame_at(&self, row: u64) -> Option<u64> {
        match &self.rows {
            Some(r) => r.get(row as usize).copied(),
            None => (row < self.row_count()).then_some(row),
        }
    }

    pub fn row_of_frame(&self, frame: u64) -> Option<u64> {
        match &self.rows {
            Some(r) => r.binary_search(&frame).ok().map(|i| i as u64),
            None => (frame < self.row_count()).then_some(frame),
        }
    }

    fn row_h(&self) -> f64 {
        effective_row_height_px_f64(DEFAULT_ROW_HEIGHT_PX, self.scale)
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
            DEFAULT_ROW_HEIGHT_PX,
            self.scale,
        )
    }

    fn visible_rows(&self) -> u64 {
        (self.body_h() / self.row_h()).floor().max(1.0) as u64
    }

    pub fn scroll_by(&mut self, dy: f64) {
        self.anim = None;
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

    /// Smooth scroll when the target is within about one screen, otherwise jump (plan rule).
    fn scroll_to(&mut self, y: f64, cx: &App) {
        let y = y.clamp(0.0, self.max_scroll());
        let (dur, ease) = motion::curve(Motion::Move, cx);
        if dur.is_zero() || (y - self.scroll_y).abs() > self.body_h() * 1.2 {
            self.anim = None;
            self.scroll_y = y;
        } else {
            self.anim = Some(ScrollAnim {
                from: self.scroll_y,
                to: y,
                start: Instant::now(),
                dur,
                ease,
            });
        }
    }

    /// Instant: keyboard navigation must never lag.
    fn ensure_visible(&mut self, row: u64) {
        let rh = self.row_h();
        let top = row as f64 * rh;
        if top < self.scroll_y {
            self.scroll_y = top;
        } else if top + rh > self.scroll_y + self.body_h() {
            self.scroll_y = top + rh - self.body_h();
        }
        self.anim = None;
        self.scroll_y = self.scroll_y.clamp(0.0, self.max_scroll());
        self.update_follow();
    }

    /// Go to packet: centre it, smooth or jump by distance, then flash it once.
    pub fn go_to_frame(&mut self, frame: u64, cx: &App) -> bool {
        let Some(row) = self.row_of_frame(frame) else {
            return false;
        };
        self.selected = Some(frame);
        let target = row as f64 * self.row_h() - (self.body_h() - self.row_h()) / 2.0;
        self.scroll_to(target, cx);
        let (dur, _) = motion::curve(Motion::Emphasis, cx);
        self.flash = (!dur.is_zero()).then(|| (frame, Instant::now(), dur));
        true
    }

    pub fn jump_to_tail(&mut self, cx: &App) {
        self.follow_tail = true;
        self.unseen_from = None;
        let m = self.max_scroll();
        self.scroll_to(m, cx);
    }

    /// Replaces the displayed rows (filter applied or cleared), staying on the selection when
    /// it is still displayed.
    pub fn set_rows(&mut self, rows: Option<Arc<Vec<u64>>>) {
        let keep = self.selected;
        self.rows = rows;
        self.anim = None;
        match keep.and_then(|f| self.row_of_frame(f)) {
            Some(row) => {
                let target = row as f64 * self.row_h() - (self.body_h() - self.row_h()) / 2.0;
                self.scroll_y = target.clamp(0.0, self.max_scroll());
            }
            None => {
                self.selected = None;
                self.scroll_y = 0.0;
            }
        }
    }

    fn select_row(&mut self, row: u64) -> Option<u64> {
        let f = self.frame_at(row)?;
        self.selected = Some(f);
        self.ensure_visible(row);
        Some(f)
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
            DEFAULT_ROW_HEIGHT_PX,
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
        self.anim = None;
        self.scroll_y = ratio * self.max_scroll();
        self.update_follow();
    }
}

fn thumb_h(body_h: f64, rows: u64, row_h: f64) -> f64 {
    let content = rows as f64 * row_h;
    if content <= 0.0 {
        return body_h;
    }
    (body_h * body_h / content).clamp(28.0_f64.min(body_h), body_h)
}

pub enum TableEvent {
    Selected(Option<u64>),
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

    fn on_key(&mut self, ev: &KeyDownEvent, cx: &mut Context<Self>) {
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
            _ => return,
        };
        cx.stop_propagation();
        self.select(target, cx);
    }
}

impl Render for PacketTable {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let state = self.state.clone();
        div()
            .id("packet-table")
            .key_context("PacketTable")
            .track_focus(&self.focus)
            .size_full()
            .overflow_hidden()
            .on_key_down(cx.listener(|this, ev: &KeyDownEvent, _, cx| this.on_key(ev, cx)))
            .on_scroll(cx.listener(|this, ev: &ScrollEvent, _, cx| {
                let mut s = this.state.borrow_mut();
                let dy = match ev.delta {
                    ScrollDelta::Pixels(p) => -f64::from(p.y),
                    ScrollDelta::Lines(l) => -(l.y as f64) * s.row_h() * 3.0,
                };
                s.scroll_by(dy);
                cx.notify();
            }))
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|this, ev: &MouseDownEvent, window, cx| {
                    window.focus(&this.focus, cx);
                    let (on_bar, row) = {
                        let s = this.state.borrow();
                        let on_bar = s.bounds.is_some_and(|b| {
                            f32::from(ev.position.x)
                                >= f32::from(b.origin.x + b.size.width) - SCROLLBAR_W - 4.0
                        });
                        (on_bar, s.row_at_y(f64::from(ev.position.y)))
                    };
                    if on_bar {
                        let mut s = this.state.borrow_mut();
                        s.dragging_scrollbar = true;
                        s.scrollbar_drag(f64::from(ev.position.y));
                        cx.notify();
                    } else if let Some(r) = row {
                        this.select(r, cx);
                    }
                }),
            )
            .on_mouse_move(cx.listener(|this, ev: &MouseMoveEvent, _, cx| {
                let mut s = this.state.borrow_mut();
                if s.dragging_scrollbar {
                    if ev.pressed_button != Some(MouseButton::Left) {
                        s.dragging_scrollbar = false;
                    } else {
                        s.scrollbar_drag(f64::from(ev.position.y));
                    }
                    cx.notify();
                }
            }))
            .on_mouse_up_out(
                MouseButton::Left,
                cx.listener(|this, _, _, cx| {
                    this.state.borrow_mut().dragging_scrollbar = false;
                    cx.notify();
                }),
            )
            .on_mouse_up(
                MouseButton::Left,
                cx.listener(|this, _, _, cx| {
                    this.state.borrow_mut().dragging_scrollbar = false;
                    cx.notify();
                }),
            )
            .child(TableElement { state })
    }
}

struct TableElement {
    state: Rc<RefCell<TableState>>,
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
        cx: &mut App,
    ) {
        let mut s = self.state.borrow_mut();
        s.bounds = Some(bounds);
        s.scale = sanitize_scale_factor(window.scale_factor());
        let max = s.max_scroll();
        // Live follow: glide to the new tail with the move curve.
        if s.live && s.follow_tail && s.scroll_y < max - 0.5 {
            match &mut s.anim {
                Some(a) => a.to = max,
                None => {
                    let (dur, ease) = motion::curve(Motion::Move, cx);
                    if dur.is_zero() {
                        s.scroll_y = max;
                    } else {
                        let from = s.scroll_y;
                        s.anim = Some(ScrollAnim {
                            from,
                            to: max,
                            start: Instant::now(),
                            dur,
                            ease,
                        });
                    }
                }
            }
        }
        if let Some(a) = &s.anim {
            let t = (a.start.elapsed().as_secs_f32() / a.dur.as_secs_f32()).min(1.0);
            let y = a.from + (a.to - a.from) * (a.ease)(t) as f64;
            let done = t >= 1.0;
            s.scroll_y = y;
            if done {
                s.anim = None;
            } else {
                window.request_animation_frame();
            }
        }
        s.scroll_y = s.scroll_y.clamp(0.0, max);
        if s.flash
            .as_ref()
            .is_some_and(|(_, at, d)| at.elapsed() >= *d)
        {
            s.flash = None;
        }
        if s.flash.is_some() {
            window.request_animation_frame();
        }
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
        let mono = font(MONO_FONT);
        s.atlas.ensure_built(&mono, px(12.0), window);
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
        let p = PALETTE();
        let t0 = Instant::now();
        let mut guard = self.state.borrow_mut();
        let s = &mut *guard;
        let mono = font(MONO_FONT);
        let ui = Font {
            weight: FontWeight::MEDIUM,
            ..font(UI_FONT)
        };
        let phys = px(1.0 / s.scale);
        let header_h = px(HEADER_H);
        let total_w = f32::from(bounds.size.width);
        let content_w = (total_w - SCROLLBAR_W).max(0.0);

        window.paint_quad(fill(bounds, p.bg));

        // Header
        let header = Bounds::new(bounds.origin, size(bounds.size.width, header_h));
        window.paint_quad(fill(header, p.bg_dark));
        window.paint_quad(fill(
            Bounds::new(
                point(bounds.origin.x, bounds.origin.y + header_h - phys),
                size(bounds.size.width, phys),
            ),
            p.border,
        ));
        let col_w = |i: usize| -> f32 {
            let end = if i + 1 < COLS.len() {
                COLS[i + 1].1 - 10.0
            } else {
                content_w
            };
            (end - COLS[i].1).max(0.0)
        };
        for (i, (title, x)) in COLS.iter().enumerate() {
            let cell = Bounds::new(
                point(bounds.origin.x + px(*x), bounds.origin.y),
                size(px(col_w(i)), header_h),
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
                    px(12.0),
                    p.muted,
                    window,
                );
                let _ = line.paint(
                    point(cell.origin.x, cell.origin.y + px(5.0)),
                    px(16.0),
                    TextAlign::Left,
                    None,
                    window,
                    cx,
                );
            });
            if i > 0 {
                window.paint_quad(fill(
                    Bounds::new(
                        point(bounds.origin.x + px(x - 6.0), bounds.origin.y + px(7.0)),
                        size(phys, header_h - px(14.0)),
                    ),
                    p.border,
                ));
            }
        }

        let body = Bounds::new(
            point(bounds.origin.x, bounds.origin.y + header_h),
            size(
                bounds.size.width,
                (bounds.size.height - header_h).max(px(0.0)),
            ),
        );
        let body_content = Bounds::new(body.origin, size(px(content_w), body.size.height));
        let count = s.row_count();
        let Some(capture) = s.capture.clone() else {
            return;
        };
        if count == 0 {
            return;
        }

        let a = map_scroll_y_dpi(s.scroll_y, DEFAULT_ROW_HEIGHT_PX, s.scale, count, CHUNK);
        let row_h = a.effective_row_height_px;
        let line_h = px(row_h);
        let visible = ((f32::from(body.size.height) / row_h).ceil() as u64 + 2)
            .min(count - a.global_first_row);
        let dissect = capture.dissection();
        if let Some(f) = s.frame_at(a.global_first_row) {
            capture.set_focus_block(f / BLOCK_ROWS);
            if let Some(d) = &dissect {
                d.set_focus_block(f / BLOCK_ROWS);
            }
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
        let flash = s.flash.as_ref().map(|(f, at, d)| {
            (
                *f,
                1.0 - (at.elapsed().as_secs_f32() / d.as_secs_f32()).min(1.0),
            )
        });
        let has_iface_names = capture.interface(0).is_some();
        let mut scratch = std::mem::take(&mut s.s);
        let [s_no, s_time, s_len, s_info] = &mut scratch;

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
                    let entry = capture.entry(frame);
                    if is_sel {
                        window.paint_quad(fill(rb, p.selection));
                        window.paint_quad(fill(
                            Bounds::new(rb.origin, size(px(2.0), line_h)),
                            p.accent,
                        ));
                    }
                    if let Some((ff, k)) = flash
                        && ff == frame
                    {
                        window.paint_quad(fill(rb, p.accent.opacity(0.35 * k)));
                    }
                    window.paint_quad(fill(
                        Bounds::new(
                            point(body.origin.x, y + line_h - phys),
                            size(px(content_w), phys),
                        ),
                        p.row_border,
                    ));
                    let Some(e) = entry else {
                        // Block still loading: quiet skeleton bars, no text.
                        for (ci, (_, x)) in COLS.iter().enumerate().take(6) {
                            let w = [40.0, 72.0, 96.0, 96.0, 56.0, 32.0][ci];
                            window.paint_quad(
                                fill(
                                    Bounds::new(
                                        point(body.origin.x + px(*x), y + px(row_h / 2.0 - 4.0)),
                                        size(px(w), px(8.0)),
                                    ),
                                    p.surface,
                                )
                                .corner_radii(px(4.0)),
                            );
                        }
                        continue;
                    };
                    s_no.clear();
                    let _ = write!(s_no, "{}", frame + 1);
                    s_time.clear();
                    match capture.relative_time(&e) {
                        Some(t) => {
                            let _ = write!(s_time, "{t:.6}");
                        }
                        None => s_time.push('-'),
                    }
                    s_len.clear();
                    let _ = write!(s_len, "{}", e.orig_len);
                    s_info.clear();
                    if e.cap_len < e.orig_len {
                        s_info.push_str("[Packet size limited during capture]");
                    }
                    let cols = dissect.as_ref().and_then(|d| d.block(frame));
                    let mut row = cols
                        .as_ref()
                        .and_then(|b| b.row((frame % BLOCK_ROWS) as usize));
                    let last = dissect.as_ref().and_then(|d| d.final_row(frame));
                    if let Some(r) = &mut row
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
                    // Wireshark's colouring rules are pastel backgrounds for a light theme:
                    // here they tint the row, and only a bright rule foreground (the
                    // "bad packet" rules) recolours the text.
                    let base_fg = if is_sel { p.fg } else { p.fg.opacity(0.92) };
                    let mut text_fg = base_fg;
                    if let Some(r) = &row {
                        if r.quarantined {
                            text_fg = p.red;
                        } else if let Some(bg) = r.bg
                            && !is_sel
                        {
                            let bg = rgb16(bg);
                            let a = if bg.l < 0.25 { 0.45 } else { 0.13 };
                            window.paint_quad(fill(
                                Bounds::new(rb.origin, size(px(content_w), line_h - phys)),
                                bg.opacity(a),
                            ));
                        }
                        if let Some(fg) = r.fg {
                            let fg = rgb16(fg);
                            if fg.l > 0.35 && fg.s > 0.3 {
                                text_fg = fg;
                            }
                        }
                    }
                    let fg = text_fg;
                    let (src, dst, proto, proto_color) = match &row {
                        Some(r) => (r.src, r.dst, r.protocol, p.cyan),
                        None => ("", "", link_proto, p.subtle),
                    };
                    if let Some(r) = &row {
                        s_info.clear();
                        s_info.push_str(r.info);
                    }
                    let info_color = if row.is_some() { fg } else { p.yellow };
                    let cells: [(&str, Hsla); 7] = [
                        (s_no, p.muted),
                        (s_time, fg),
                        (src, fg),
                        (dst, fg),
                        (proto, if fg != base_fg { fg } else { proto_color }),
                        (s_len, fg),
                        (s_info, info_color),
                    ];
                    for (ci, (txt, color)) in cells.iter().enumerate() {
                        if txt.is_empty() {
                            continue;
                        }
                        let x = body.origin.x + px(COLS[ci].1);
                        let clip = Bounds::new(point(x, y), size(px(col_w(ci)), line_h))
                            .intersect(&body_content);
                        if clip.size.width <= px(0.0) {
                            continue;
                        }
                        let style = if is_sel {
                            TextStyleId::RowSelectedText
                        } else {
                            TextStyleId::RowDarkText
                        };
                        window.with_content_mask(Some(ContentMask { bounds: clip }), |window| {
                            s.atlas.paint_ascii_or_cached(
                                &mut s.text_cache,
                                style,
                                txt,
                                point(x, y),
                                line_h,
                                &mono,
                                px(12.0),
                                *color,
                                window,
                                cx,
                            );
                        });
                    }
                }
            },
        );

        s.s = scratch;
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

        // Scrollbar
        let track_x = body.origin.x + body.size.width - px(SCROLLBAR_W);
        let body_h = f64::from(body.size.height);
        let th = thumb_h(body_h, count, row_h as f64);
        let max = max_scroll_y_dpi(count, body_h, DEFAULT_ROW_HEIGHT_PX, s.scale).max(1.0);
        let ratio = (s.scroll_y / max).clamp(0.0, 1.0);
        let ty = (body_h - th) * ratio;
        if th < body_h {
            window.paint_quad(
                fill(
                    Bounds::new(
                        point(track_x + px(3.0), body.origin.y + px(ty as f32)),
                        size(px(5.0), px(th as f32)),
                    ),
                    if s.dragging_scrollbar {
                        p.accent
                    } else {
                        p.subtle.opacity(0.6)
                    },
                )
                .corner_radii(px(3.0)),
            );
        }
    }
}
