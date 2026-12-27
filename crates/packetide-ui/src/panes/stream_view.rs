//! A followed stream: what both sides said, in their colours, as text or in hexadecimal. A
//! click goes to the packet the byte came with.

use std::ops::Range;

use gpui_kit::component::button::{Button, ButtonVariants as _};
use gpui_kit::component::input::{Input, InputEvent, InputState};
use gpui_kit::component::scroll::ScrollableElement as _;
use gpui_kit::component::{Disableable as _, Sizable as _, h_flex, v_flex};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;
use packetide_engine::{Stream, StreamPart};

use crate::app::{CopyFocused, FindNext, FindPacket, FindPrevious};
use crate::assets::icon;
use crate::panes::focus_line;
use crate::recents::thousands;
use crate::settings;
use crate::stream_text::{Show, StreamText};
use crate::theme::{self, BODY, LABEL, Palette, palette};

/// No more of a stream is shown: it is all in memory.
pub const MAX_BYTES: usize = 32 << 20;
/// Up to here a new width rewraps the text at once, and not only once it stays.
const QUICK: usize = 2 << 20;

const PAD_X: f32 = 12.0;

const SHOWS: [(&str, &str, Show); 4] = [
    ("ASCII", "Other bytes as dots", Show::Ascii),
    ("UTF-8", "Text in any script", Show::Utf8),
    ("Hex", "Hex dump", Show::Hex),
    ("Raw", "Hex digits. Saves the bytes themselves", Show::Raw),
];

pub enum StreamEvent {
    Close,
    /// Go to this packet (from 1).
    Packet(u32),
    /// Follow this stream instead, by number and sub-stream.
    Step(u32, Option<u32>),
    /// Hide its packets.
    FilterOut,
    Save(Vec<u8>),
    /// All of [`MAX_BYTES`] are there.
    Full,
}

impl EventEmitter<StreamEvent> for StreamView {}

enum State {
    Running,
    Done,
    /// There is more than is shown.
    Full,
    /// It ended early, for this reason.
    Failed(SharedString),
}

pub struct StreamView {
    pub focus: FocusHandle,
    /// The protocol's name.
    name: String,
    stream: Stream,
    text: StreamText,
    state: State,
    /// Columns the text is to be wrapped at.
    cols: usize,
    /// Selected from one byte to the other.
    selected: Range<usize>,
    /// Where the button went down, and whether the pointer has moved off that byte since.
    drag: Option<(usize, bool)>,
    find: Entity<InputState>,
    not_found: bool,
    scroll: UniformListScrollHandle,
    _rewrap: Option<Task<()>>,
    _sub: Subscription,
}

/// "2.1 kB", as sizes of streams are read.
fn size(n: u64) -> String {
    match n {
        0..10_000 => format!("{} bytes", thousands(n)),
        10_000..10_000_000 => format!("{} kB", thousands(n / 1000)),
        _ => format!("{} MB", thousands(n / 1_000_000)),
    }
}

impl StreamView {
    pub fn new(name: String, window: &mut Window, cx: &mut Context<Self>) -> Self {
        let find = cx.new(|cx| InputState::new(window, cx).placeholder("Find in stream…"));
        let sub = cx.subscribe_in(&find, window, |this, _, ev: &InputEvent, _, cx| match ev {
            InputEvent::PressEnter { shift, .. } => this.find_go(*shift, cx),
            InputEvent::Change => {
                this.not_found = false;
                cx.notify();
            }
            _ => {}
        });
        Self {
            focus: cx.focus_handle(),
            name,
            stream: Stream::default(),
            text: StreamText::new(Show::Ascii),
            state: State::Running,
            cols: 80,
            selected: 0..0,
            drag: None,
            find,
            not_found: false,
            scroll: UniformListScrollHandle::new(),
            _rewrap: None,
            _sub: sub,
        }
    }

    pub fn stream(&self) -> &Stream {
        &self.stream
    }

    /// Starts over with another stream.
    pub fn restart(&mut self, cx: &mut Context<Self>) {
        let (show, only) = (self.text.show(), self.text.only());
        self.text = StreamText::new(show);
        self.text.set(show, only, self.cols);
        self.state = State::Running;
        self.selected = 0..0;
        self.drag = None;
        self.not_found = false;
        self.scroll.scroll_to_item(0, ScrollStrategy::Top);
        cx.notify();
    }

    pub fn set_stream(&mut self, stream: Stream, cx: &mut Context<Self>) {
        self.stream = stream;
        cx.notify();
    }

    pub fn push(&mut self, parts: &[StreamPart], cx: &mut Context<Self>) {
        if matches!(self.state, State::Full) {
            return;
        }
        for p in parts {
            let room = MAX_BYTES - self.text.len();
            self.text
                .push(p.from_server, p.frame, &p.data[..p.data.len().min(room)]);
            if p.data.len() > room {
                self.state = State::Full;
                cx.emit(StreamEvent::Full);
                break;
            }
        }
        self.lay(cx);
    }

    /// It has ended; `error` says why, if it isn't all there.
    pub fn done(&mut self, error: Option<String>, cx: &mut Context<Self>) {
        if !matches!(self.state, State::Full) {
            self.state = match error {
                Some(e) => State::Failed(e.into()),
                None => State::Done,
            };
        }
        cx.notify();
    }

    fn lay(&mut self, cx: &mut Context<Self>) {
        self.text.set(self.text.show(), self.text.only(), self.cols);
        cx.notify();
    }

    /// Shows it otherwise, with the same bytes in view.
    fn set(&mut self, show: Show, only: Option<bool>, cx: &mut Context<Self>) {
        let first = self.first_row();
        let at = self.text.byte_at(first, 0.0);
        self.text.set(show, only, self.cols);
        let to = if first == 0 { 0 } else { self.text.line_of(at) };
        self.scroll.scroll_to_item_strict(to, ScrollStrategy::Top);
        cx.notify();
    }

    fn row_h(&self) -> f32 {
        settings::get().hex_row_h()
    }

    fn first_row(&self) -> usize {
        let handle = self.scroll.0.borrow().base_handle.clone();
        (-f32::from(handle.offset().y) / self.row_h()).max(0.0) as usize
    }

    fn set_width(&mut self, width: Pixels, advance: Pixels, cx: &mut Context<Self>) {
        let cols = ((width - px(2.0 * PAD_X)) / advance).floor().max(20.0) as usize;
        if cols == self.cols {
            return;
        }
        self.cols = cols;
        if self.text.len() <= QUICK {
            let (show, only) = (self.text.show(), self.text.only());
            return self.set(show, only, cx);
        }
        self._rewrap = Some(cx.spawn(async move |this, cx| {
            let wait = std::time::Duration::from_millis(200);
            cx.background_executor().timer(wait).await;
            let _ = this.update(cx, |this, cx| {
                this.set(this.text.show(), this.text.only(), cx)
            });
        }));
    }

    // ---------------------------------------------------------------- mouse and keys

    fn byte_under(&self, at: Point<Pixels>, window: &Window) -> usize {
        let set = settings::get();
        let text = window.text_system();
        let font = text.resolve_font(&theme::data_font());
        let advance = text
            .ch_advance(font, px(set.data_px))
            .unwrap_or(px(set.data_px * 0.6));
        let handle = self.scroll.0.borrow().base_handle.clone();
        let from = at - handle.bounds().origin - handle.offset();
        let row = (from.y / px(self.row_h())).floor();
        if row < 0.0 {
            return 0;
        }
        self.text
            .byte_at(row as usize, (from.x - px(PAD_X)) / advance)
    }

    fn on_down(&mut self, ev: &MouseDownEvent, window: &mut Window, cx: &mut Context<Self>) {
        window.focus(&self.focus, cx);
        let at = self.byte_under(ev.position, window);
        if ev.modifiers.shift {
            let from = self.drag.map_or(self.selected.start, |d| d.0);
            self.selected = from.min(at)..from.max(at);
            self.drag = Some((from, true));
        } else {
            self.selected = at..at;
            self.drag = Some((at, false));
        }
        cx.notify();
    }

    fn on_drag(&mut self, ev: &MouseMoveEvent, window: &mut Window, cx: &mut Context<Self>) {
        let Some((from, moved)) = self.drag else {
            return;
        };
        if ev.pressed_button != Some(MouseButton::Left) {
            self.drag = None;
            return;
        }
        let at = self.byte_under(ev.position, window);
        // Past an edge the text comes along.
        let bounds = self.scroll.0.borrow().base_handle.bounds();
        if ev.position.y < bounds.top() {
            self.scroll_by(-self.row_h());
        } else if ev.position.y > bounds.bottom() {
            self.scroll_by(self.row_h());
        }
        if at != from || moved {
            self.selected = from.min(at)..from.max(at);
            self.drag = Some((from, true));
            cx.notify();
        }
    }

    fn on_up(&mut self, cx: &mut Context<Self>) {
        // A click, and nothing selected: the packet it is from.
        if let Some((at, false)) = self.drag.take()
            && let Some((frame, _)) = self.text.origin(at.min(self.text.len().max(1) - 1))
        {
            cx.emit(StreamEvent::Packet(frame));
        }
    }

    fn scroll_by(&self, by: f32) {
        let handle = self.scroll.0.borrow().base_handle.clone();
        let all = self.text.lines() as f32 * self.row_h();
        let most = (all - f32::from(handle.bounds().size.height)).max(0.0);
        let to = (-f32::from(handle.offset().y) + by).clamp(0.0, most);
        handle.set_offset(point(handle.offset().x, px(-to)));
    }

    fn on_key(&mut self, ev: &KeyDownEvent, cx: &mut Context<Self>) {
        let m = ev.keystroke.modifiers;
        let key = ev.keystroke.key.as_str();
        if m.control && !m.shift && !m.alt && key == "a" {
            self.selected = 0..self.text.len();
            cx.stop_propagation();
            return cx.notify();
        }
        if m.modified() {
            return;
        }
        let row = self.row_h();
        let view = f32::from(self.scroll.0.borrow().base_handle.bounds().size.height);
        let page = (view - row).max(row);
        match key {
            "down" => self.scroll_by(row),
            "up" => self.scroll_by(-row),
            "pagedown" | "space" => self.scroll_by(page),
            "pageup" => self.scroll_by(-page),
            "home" => self.scroll_by(f32::MIN),
            "end" => self.scroll_by(f32::MAX),
            _ => return,
        }
        cx.stop_propagation();
        cx.notify();
    }

    fn copy(&self, cx: &mut Context<Self>) {
        let range = match self.selected.is_empty() {
            true => 0..self.text.len(),
            false => self.selected.clone(),
        };
        cx.write_to_clipboard(ClipboardItem::new_string(self.text.text(range)));
    }

    fn start_find(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.find.update(cx, |i, cx| {
            i.focus(window, cx);
            i.select_all(window, cx);
        });
    }

    fn find_go(&mut self, back: bool, cx: &mut Context<Self>) {
        let what = self.find.read(cx).value().to_string();
        if what.is_empty() {
            return;
        }
        let re = regex::bytes::RegexBuilder::new(&regex::escape(&what))
            .case_insensitive(true)
            .build();
        let from = match (back, self.selected.is_empty()) {
            (false, false) => self.selected.start + 1,
            _ => self.selected.start,
        };
        match re.ok().and_then(|re| self.text.find(&re, from, back)) {
            Some(hit) => {
                let row = self.text.line_of(hit.start);
                self.scroll.scroll_to_item(row, ScrollStrategy::Center);
                self.selected = hit;
                self.not_found = false;
            }
            None => self.not_found = true,
        }
        cx.notify();
    }

    // ---------------------------------------------------------------- looks

    fn status(&self) -> (SharedString, bool) {
        match &self.state {
            State::Running if self.text.len() == 0 => ("Collecting…".into(), false),
            State::Running => (
                format!("Collecting… {}", size(self.text.len() as u64)).into(),
                false,
            ),
            State::Failed(e) => (e.clone(), true),
            State::Full => (
                format!("Only the first {} are shown", size(MAX_BYTES as u64)).into(),
                true,
            ),
            State::Done if self.text.len() == 0 => ("No data in this stream".into(), false),
            State::Done => ("Click the text to go to its packet".into(), false),
        }
    }

    fn header(&self, window: &Window, cx: &mut Context<Self>) -> impl IntoElement + use<> {
        let p = palette();
        let set = settings::get();
        let s = &self.stream;
        let group = || {
            h_flex()
                .flex_none()
                .gap(px(2.0))
                .p(px(1.0))
                .rounded(px(theme::tide::radius::MD))
                .border_1()
                .border_color(p.border)
        };
        let step = |id: &'static str, img, tip: &'static str, to: Option<(u32, Option<u32>)>| {
            Button::new(id)
                .ghost()
                .small()
                .tooltip(tip)
                .disabled(to.is_none())
                .child(icon(img).size(px(14.0)).text_color(if to.is_some() {
                    p.secondary
                } else {
                    p.disabled
                }))
                .on_click(cx.listener(move |_, _, _, cx| {
                    if let Some((n, sub)) = to {
                        cx.emit(StreamEvent::Step(n, sub));
                    }
                }))
        };
        let of = match s.streams {
            0 => String::new(),
            n => format!(" of {}", thousands(u64::from(n))),
        };
        let first = |n: u32| (n, s.sub_stream.map(|_| 0));
        let before = s.number.checked_sub(1).map(first);
        let after = (s.number + 1 < s.streams).then(|| first(s.number + 1));
        let title = h_flex()
            .flex_none()
            .gap_1()
            .child(
                div()
                    .font(theme::ui_medium())
                    .text_size(BODY)
                    .pr_1()
                    .child(format!("{} stream {}{of}", self.name, s.number)),
            )
            .child(step("stream-prev", "back", "Previous stream", before))
            .child(step("stream-next", "fwd", "Next stream", after))
            .when_some(s.sub_stream, |d, sub| {
                let to = |n: Option<u32>| n.map(|n| (s.number, Some(n)));
                d.child(
                    div()
                        .pl_2()
                        .pr_1()
                        .text_size(BODY)
                        .child(format!("Sub-stream {sub}")),
                )
                .child(step(
                    "sub-prev",
                    "back",
                    "Previous sub-stream",
                    to(s.before),
                ))
                .child(step("sub-next", "fwd", "Next sub-stream", to(s.after)))
            });

        let [client, server] = self.text.totals();
        let only = self.text.only();
        let side = |id: &'static str, label: String, tip: String, color, value: Option<bool>| {
            Button::new(id)
                .ghost()
                .small()
                .tooltip(tip)
                .child(div().text_color(color).child(label))
                .when(only == value, |b| b.bg(p.hover))
                .on_click(cx.listener(move |this, _, _, cx| this.set(this.text.show(), value, cx)))
        };
        let ends = |from: &str, to: &str| match from {
            "" => "Only this side".to_string(),
            _ => format!("Only what {from} sent to {to}"),
        };
        let sides = group()
            .child(side(
                "both",
                "Both".into(),
                "Both sides".into(),
                p.text,
                None,
            ))
            .child(side(
                "client",
                format!("Client {}", size(client)),
                ends(&s.client, &s.server),
                ink(false, &p),
                Some(false),
            ))
            .child(side(
                "server",
                format!("Server {}", size(server)),
                ends(&s.server, &s.client),
                ink(true, &p),
                Some(true),
            ));
        let shows = group().children(SHOWS.map(|(label, tip, show)| {
            Button::new(label)
                .ghost()
                .small()
                .label(label)
                .tooltip(tip)
                .when(self.text.show() == show, |b| {
                    b.bg(p.hover).text_color(p.text)
                })
                .on_click(cx.listener(move |this, _, _, cx| this.set(show, this.text.only(), cx)))
        }));

        let focused = self.find.read(cx).focus_handle(cx).is_focused(window);
        let find = h_flex()
            .flex_1()
            .min_w(px(150.0))
            .max_w(px(320.0))
            .h(px(set.filter_h() - 4.0))
            .px_2()
            .gap_2()
            .rounded(px(theme::tide::radius::MD))
            .border_1()
            .border_color(match (self.not_found, focused) {
                (true, _) => p.danger,
                (_, true) => p.focus,
                _ => p.border_strong,
            })
            .bg(p.input)
            .child(icon("find").size(px(14.0)).text_color(p.secondary))
            .child(
                div().flex_1().min_w_0().child(
                    Input::new(&self.find)
                        .appearance(false)
                        .px_0()
                        .text_size(BODY),
                ),
            )
            .when(self.not_found, |d| {
                d.child(
                    div()
                        .flex_none()
                        .text_size(LABEL)
                        .text_color(p.danger)
                        .child("Not found"),
                )
            });

        let (status, bad) = self.status();
        let button = |id: &'static str, label: &'static str, tip: &'static str| {
            Button::new(id).ghost().small().label(label).tooltip(tip)
        };
        let row = || h_flex().w_full().px_3().gap_2().min_w_0();
        v_flex()
            .flex_none()
            .py(px(4.0))
            .gap(px(4.0))
            .border_b_1()
            .border_color(p.border)
            .child(
                row()
                    .child(title)
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .truncate()
                            .text_size(LABEL)
                            .text_color(if bad { p.danger } else { p.secondary })
                            .child(status),
                    )
                    .child(
                        button("stream-out", "Filter out", "Hide this stream's packets")
                            .disabled(s.filter.is_empty())
                            .on_click(cx.listener(|_, _, _, cx| cx.emit(StreamEvent::FilterOut))),
                    )
                    .child(
                        button(
                            "stream-copy",
                            "Copy",
                            "Copy what is selected, or all (Ctrl+C)",
                        )
                        .on_click(cx.listener(|this, _, _, cx| this.copy(cx))),
                    )
                    .child(
                        button("stream-save", "Save…", "Save the stream as it is shown")
                            .disabled(self.text.len() == 0)
                            .on_click(cx.listener(|this, _, _, cx| {
                                cx.emit(StreamEvent::Save(this.text.file()))
                            })),
                    )
                    .child(
                        Button::new("stream-close")
                            .ghost()
                            .small()
                            .tooltip("Close, and go back to the filter before (Esc)")
                            .child(icon("close").size(px(14.0)).text_color(p.secondary))
                            .on_click(cx.listener(|_, _, _, cx| cx.emit(StreamEvent::Close))),
                    ),
            )
            .child(row().child(sides).child(shows).child(find))
    }
}

/// The colour of a side.
fn ink(from_server: bool, p: &Palette) -> Hsla {
    if from_server { p.info } else { p.accent_text }
}

impl Render for StreamView {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let p = palette();
        let set = settings::get();
        let row_h = px(self.row_h());
        let header = self.header(window, cx);
        let view = cx.entity();
        let sized = view.clone();
        let text = window.text_system();
        let advance = text
            .ch_advance(text.resolve_font(&theme::data_font()), px(set.data_px))
            .unwrap_or(px(set.data_px * 0.6));
        let rows = uniform_list("stream-rows", self.text.lines(), move |range, _, cx| {
            let this = view.read(cx);
            range
                .map(|i| {
                    div()
                        .h(row_h)
                        .line_height(row_h)
                        .px(px(PAD_X))
                        .whitespace_nowrap()
                        .child(this.row(i, &p))
                })
                .collect()
        })
        .track_scroll(&self.scroll)
        .size_full()
        .font(theme::data_font())
        .text_size(px(set.data_px));
        v_flex()
            .id("stream")
            .size_full()
            .bg(p.surface)
            .capture_key_down(cx.listener(|_, ev: &KeyDownEvent, _, cx| {
                if ev.keystroke.key == "escape" {
                    cx.stop_propagation();
                    cx.emit(StreamEvent::Close);
                }
            }))
            .on_action(cx.listener(|this, _: &FindPacket, window, cx| this.start_find(window, cx)))
            .on_action(cx.listener(|this, _: &FindNext, _, cx| this.find_go(false, cx)))
            .on_action(cx.listener(|this, _: &FindPrevious, _, cx| this.find_go(true, cx)))
            .on_action(cx.listener(|this, _: &CopyFocused, _, cx| this.copy(cx)))
            .child(header)
            .child(
                div()
                    .id("stream-text")
                    .key_context("Stream")
                    .track_focus(&self.focus)
                    .relative()
                    .flex_1()
                    .min_h_0()
                    .cursor_text()
                    .on_key_down(cx.listener(|this, ev: &KeyDownEvent, _, cx| this.on_key(ev, cx)))
                    .on_mouse_down(MouseButton::Left, cx.listener(Self::on_down))
                    .on_mouse_up(
                        MouseButton::Left,
                        cx.listener(|this, _, _, cx| this.on_up(cx)),
                    )
                    .on_mouse_up_out(
                        MouseButton::Left,
                        cx.listener(|this, _, _, _| this.drag = None),
                    )
                    .on_mouse_move(cx.listener(Self::on_drag))
                    .child(
                        canvas(
                            move |bounds, window, cx| {
                                window.defer(cx, move |_, cx| {
                                    sized.update(cx, |this, cx| {
                                        this.set_width(bounds.size.width, advance, cx)
                                    })
                                })
                            },
                            |_, _, _, _| {},
                        )
                        .absolute()
                        .size_full(),
                    )
                    .child(rows)
                    .when(self.focus.is_focused(window), |d| d.child(focus_line()))
                    .vertical_scrollbar(&self.scroll),
            )
    }
}

impl StreamView {
    fn row(&self, i: usize, p: &Palette) -> StyledText {
        let (text, cells) = self.text.row(i);
        let color = if cells.is_empty() {
            p.text
        } else {
            ink(self.text.is_server(i), p)
        };
        let mut runs: Vec<TextRun> = Vec::new();
        for (k, c) in cells.iter().enumerate() {
            let picked = |b: Option<usize>| b.is_some_and(|b| self.selected.contains(&b));
            // The gap between two selected bytes is selected too.
            let on = picked(c.byte)
                || (c.byte.is_none()
                    && k > 0
                    && picked(cells[k - 1].byte)
                    && cells.get(k + 1).is_some_and(|n| picked(n.byte)));
            let color = if c.dim { p.disabled } else { color };
            let bg = on.then_some(p.hex_highlight);
            match runs.last_mut() {
                Some(r) if r.color == color && r.background_color == bg => r.len += c.len,
                _ => runs.push(TextRun {
                    len: c.len,
                    font: theme::data_font(),
                    color,
                    background_color: bg,
                    underline: None,
                    strikethrough: None,
                }),
            }
        }
        StyledText::new(text).with_runs(runs)
    }
}
