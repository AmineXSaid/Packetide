//! The window: state, what the user can do, and the pieces every screen shares. The start
//! page, the analyzer and the menus are drawn by the submodules.

mod analyzer;
mod menus;
mod welcome;

use std::collections::{HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use gpui_kit::component::Disableable as _;
use gpui_kit::component::button::{Button, ButtonVariants as _};
use gpui_kit::component::input::{Input, InputEvent, InputState};
use gpui_kit::component::notification::Notification;
use gpui_kit::component::{Sizable as _, TitleBar, WindowExt as _, h_flex, v_flex};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;
use packetide_capture::dumpcap::{DumpcapInterface, DumpcapStats, run_dumpcap_list_interfaces};

use crate::dissect::Dissection;
use crate::filter::{self, Check};
use crate::model::{Capture, OpenState};
use crate::motion::{self, Motion};
use crate::panes::detail_tree::{DetailEvent, DetailTree, Selected};
use crate::panes::hex_view::{HexView, Source as HexSource};
use crate::panes::packet_table::{PacketTable, TableEvent};
use crate::recents::{self, Recent, thousands};
use crate::settings::{self, Density, Layout, Settings, ThemeChoice};
use crate::theme::{self, BODY, CAPTION, LABEL, TITLE, palette};
use packetide_engine::{FilterCheck, FilterEvent, Pass1State};

pub use menus::bind_keys;
use menus::*;

/// Wait this long before showing any loading UI.
const LOADING_GRACE: Duration = Duration::from_millis(150);

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Screen {
    Welcome,
    Analyzer,
}

enum Ifaces {
    Loading,
    Ready(Vec<DumpcapInterface>),
    Unavailable(String),
}

/// How the filter bar looks for its current text.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Look {
    Empty,
    Valid,
    /// Runs, but there is something to know about it.
    Warn,
    Invalid,
    /// The packet list shows this filter's result.
    Applied,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum NoteKind {
    Error,
    Warn,
    Info,
}

/// A message under the filter bar.
#[derive(Clone)]
struct Note {
    text: SharedString,
    kind: NoteKind,
    /// The part of the filter it is about, in bytes: (start, length).
    span: Option<(usize, usize)>,
    gen_: u64,
}

/// Packets visited, for Back and Forward.
#[derive(Default)]
struct History {
    frames: Vec<u64>,
    at: usize,
}

impl History {
    const MAX: usize = 1000;

    fn visit(&mut self, f: u64) {
        if self.frames.get(self.at) == Some(&f) {
            return;
        }
        self.frames.truncate(self.at + 1);
        self.frames.push(f);
        if self.frames.len() > Self::MAX {
            self.frames.remove(0);
        }
        self.at = self.frames.len() - 1;
    }

    fn can_go(&self, by: isize) -> bool {
        self.at
            .checked_add_signed(by)
            .is_some_and(|i| i < self.frames.len())
    }

    fn go(&mut self, by: isize) -> Option<u64> {
        if !self.can_go(by) {
            return None;
        }
        self.at = self.at.checked_add_signed(by)?;
        self.frames.get(self.at).copied()
    }
}

/// Recent traffic on one interface, one sample a second.
#[derive(Default)]
struct Rate {
    last: Option<u64>,
    samples: VecDeque<u64>,
}

const RATE_SAMPLES: usize = 40;

impl Rate {
    fn add(&mut self, received: u64) {
        // dumpcap prints the total so far, which starts over if the interface does.
        if let Some(last) = self.last.replace(received) {
            self.samples.push_back(received.saturating_sub(last));
            if self.samples.len() > RATE_SAMPLES {
                self.samples.pop_front();
            }
        }
    }
}

struct FilterJob {
    gen_: u64,
    cancel: Arc<AtomicBool>,
    scanned: Arc<AtomicU64>,
    /// A libwireshark filter running in the worker: cancelled there, not by `cancel`.
    engine: Option<(Arc<Dissection>, u32)>,
    /// It didn't finish within the grace period: show progress.
    slow: bool,
    /// The rows shown before this filter's matches started to stream in.
    before: Option<Option<Arc<Vec<u64>>>>,
    _task: Task<()>,
}

/// One completion: (field, description, runs without the worker).
type Completion = (SharedString, SharedString, bool);

struct Autocomplete {
    items: Vec<Completion>,
    sel: usize,
    gen_: u64,
}

pub struct Shell {
    focus: FocusHandle,
    screen: Screen,
    screen_gen: u64,
    gen_: u64,
    /// Title the window has now.
    title: String,

    capture: Option<Arc<Capture>>,
    opened_at: Instant,
    /// How long the last file took until every row was final.
    load_time: Option<Duration>,
    table: Entity<PacketTable>,
    details: Entity<DetailTree>,
    hex: Entity<HexView>,
    _selected_task: Option<Task<()>>,
    history: History,

    filter: Entity<InputState>,
    check: Check,
    look: Look,
    note: Option<Note>,
    job: Option<FilterJob>,
    /// Text of the filter the packet list shows.
    applied: Option<String>,
    ac: Option<Autocomplete>,
    /// libwireshark's verdict on the filter text it was asked about.
    wcheck: Option<(String, FilterCheck)>,
    /// Plainer words for its error: (filter text, message, where).
    explained: Option<(String, String, (usize, usize))>,
    _wcheck_task: Option<Task<()>>,
    /// Every protocol and field the worker knows, sorted, for autocomplete.
    wfields: Option<Arc<Vec<packetide_engine::Field>>>,
    _wfields_task: Option<Task<()>>,

    recents: Vec<Recent>,
    dumpcap: Option<PathBuf>,
    ifaces: Ifaces,
    last_iface: Option<usize>,
    open_error: Option<SharedString>,
    /// Traffic on each interface, by dumpcap's name; collected while the start page is open.
    rates: HashMap<String, Rate>,
    stats: Option<(DumpcapStats, Task<()>)>,

    pending_error: Option<String>,
    pending_toast: Option<PathBuf>,
    /// Npcap refused the capture (admin-only mode): offer to restart elevated on this interface.
    pending_elevate: Option<String>,
    /// Interface to start capturing on once dumpcap has listed interfaces (`--capture`).
    capture_on_ready: Option<String>,

    wake: async_channel::Sender<()>,
    _tasks: Vec<Task<()>>,
    _subs: Vec<Subscription>,
}

impl Shell {
    pub fn new(window: &mut Window, cx: &mut Context<Self>) -> Self {
        let table = cx.new(PacketTable::new);
        let details = cx.new(DetailTree::new);
        let hex = cx.new(HexView::new);
        let filter =
            cx.new(|cx| InputState::new(window, cx).placeholder("Apply a display filter…"));

        let (wake, wake_rx) = async_channel::bounded::<()>(1);
        let mut tasks = Vec::new();
        tasks.push(cx.spawn(async move |this, cx| {
            while wake_rx.recv().await.is_ok() {
                if this.update(cx, |this, cx| this.on_wake(cx)).is_err() {
                    break;
                }
                // Coalesce bursts of block loads into one frame.
                cx.background_executor()
                    .timer(Duration::from_millis(8))
                    .await;
            }
        }));

        let dumpcap = find_dumpcap();
        if let Some(dc) = dumpcap.clone() {
            tasks.push(cx.spawn_in(window, async move |this, cx| {
                let r = cx
                    .background_spawn(async move { run_dumpcap_list_interfaces(&dc) })
                    .await;
                let _ = this.update_in(cx, |this, window, cx| {
                    this.ifaces = match r {
                        Ok(v) => Ifaces::Ready(v),
                        Err(e) => {
                            Ifaces::Unavailable(format!("dumpcap could not list interfaces: {e}"))
                        }
                    };
                    if let (Some(name), Ifaces::Ready(list)) =
                        (this.capture_on_ready.take(), &this.ifaces)
                    {
                        match list.iter().position(|i| i.name == name) {
                            Some(idx) => this.start_capture(idx, window, cx),
                            None => window.push_notification(
                                Notification::error(format!("Interface {name} isn't available.")),
                                cx,
                            ),
                        }
                    }
                    this.watch_interfaces(cx);
                    cx.notify();
                });
            }));
        }

        let subs = vec![
            cx.observe_window_appearance(window, |_, _, cx| theme::apply(cx)),
            cx.subscribe(&details, |this, _, ev: &DetailEvent, cx| match ev {
                DetailEvent::Marks { picked, hovered } => {
                    let (picked, hovered) = (*picked, *hovered);
                    this.hex
                        .update(cx, |x, cx| x.set_marks(picked, hovered, cx));
                    cx.notify();
                }
            }),
            cx.subscribe(&table, |this, _, ev: &TableEvent, cx| match ev {
                TableEvent::Selected(f) => this.on_select(*f, cx),
            }),
            cx.subscribe_in(
                &filter,
                window,
                |this, input, ev: &InputEvent, window, cx| match ev {
                    InputEvent::Change => {
                        let text = input.read(cx).value().to_string();
                        this.on_filter_change(&text, cx);
                    }
                    InputEvent::PressEnter { .. } => {
                        if this.ac.is_none() {
                            this.apply_filter(window, cx);
                        }
                    }
                    InputEvent::Blur => {
                        this.ac = None;
                        cx.notify();
                    }
                    _ => {}
                },
            ),
        ];

        Self {
            focus: cx.focus_handle(),
            screen: Screen::Welcome,
            screen_gen: 0,
            gen_: 1,
            title: String::new(),
            capture: None,
            opened_at: Instant::now(),
            load_time: None,
            table,
            details,
            hex,
            _selected_task: None,
            history: History::default(),
            filter,
            check: Check::Empty,
            look: Look::Empty,
            note: None,
            job: None,
            applied: None,
            ac: None,
            wcheck: None,
            explained: None,
            _wcheck_task: None,
            wfields: None,
            _wfields_task: None,
            recents: recents::load(),
            ifaces: if dumpcap.is_some() {
                Ifaces::Loading
            } else {
                Ifaces::Unavailable("dumpcap was not found. Install Wireshark (with Npcap on Windows) to capture live traffic.".into())
            },
            dumpcap,
            last_iface: None,
            open_error: None,
            rates: HashMap::new(),
            stats: None,
            pending_error: None,
            pending_toast: None,
            pending_elevate: None,
            capture_on_ready: None,
            wake,
            _tasks: tasks,
            _subs: subs,
        }
    }

    fn next_gen(&mut self) -> u64 {
        self.gen_ += 1;
        self.gen_
    }

    fn waker(&self) -> impl Fn() + Send + Sync + 'static {
        let tx = self.wake.clone();
        move || {
            let _ = tx.try_send(());
        }
    }

    // ---------------------------------------------------------------- screens

    fn go_to(&mut self, target: Screen, window: &mut Window, cx: &mut Context<Self>) {
        if self.screen == target {
            return;
        }
        self.screen = target;
        self.screen_gen = self.next_gen();
        match target {
            Screen::Welcome => {
                self.reset_analyzer(cx);
                window.focus(&self.focus, cx);
                self.watch_interfaces(cx);
            }
            Screen::Analyzer => {
                self.stats = None;
                self.rates.clear();
                let f = self.table.read(cx).focus.clone();
                window.focus(&f, cx);
            }
        }
        cx.notify();
    }

    /// Starts sampling each interface's traffic for the start page. Without it the page only
    /// lacks its sparklines, so a failure is fine.
    fn watch_interfaces(&mut self, cx: &mut Context<Self>) {
        let (Some(dc), Ifaces::Ready(_), Screen::Welcome, None) =
            (&self.dumpcap, &self.ifaces, self.screen, &self.stats)
        else {
            return;
        };
        let (tx, rx) = async_channel::bounded::<(String, u64)>(256);
        let Ok(child) =
            DumpcapStats::spawn(dc, move |name, n| match tx.try_send((name.into(), n)) {
                Ok(()) | Err(async_channel::TrySendError::Full(_)) => true,
                Err(async_channel::TrySendError::Closed(_)) => false,
            })
        else {
            return;
        };
        let task = cx.spawn(async move |this, cx| {
            while let Ok((name, n)) = rx.recv().await {
                let r = this.update(cx, |this, cx| {
                    this.rates.entry(name).or_default().add(n);
                    cx.notify();
                });
                if r.is_err() {
                    break;
                }
            }
        });
        self.stats = Some((child, task));
    }

    fn reset_analyzer(&mut self, cx: &mut Context<Self>) {
        // A late bytes reply must not paint the previous file into the new one.
        self._selected_task = None;
        if let Some(c) = self.capture.take() {
            c.close_dissection();
        }
        self.job = None;
        self.note = None;
        self.applied = None;
        self.load_time = None;
        self.history = History::default();
        self.table.update(cx, |t, _| {
            let mut s = t.state.borrow_mut();
            s.capture = None;
            s.rows = None;
            s.selected = None;
            s.scroll_y = 0.0;
            s.live = false;
            s.follow_tail = false;
            s.unseen_from = None;
        });
        self.details
            .update(cx, |d, cx| d.set_selected(None, None, cx));
        self.hex.update(cx, |h, cx| h.set_bytes(None, cx));
    }

    fn open_path(&mut self, path: PathBuf, window: &mut Window, cx: &mut Context<Self>) {
        // Opening the open file again: its cache must be free first, or the new engine would
        // have to dissect the file from scratch. Whatever happens next, this capture goes.
        if let Some(c) = &self.capture
            && std::fs::canonicalize(&path).is_ok_and(|p| p == c.path)
        {
            c.close_dissection();
        }
        match Capture::open(&path, self.waker()) {
            Ok(c) => {
                self.open_error = None;
                self.attach(c, false, window, cx);
            }
            Err(e) => {
                let name = path
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_default();
                let msg = match e.kind() {
                    std::io::ErrorKind::NotFound => format!("{name} was moved or deleted."),
                    std::io::ErrorKind::PermissionDenied => {
                        format!("{name} can't be read with your permissions.")
                    }
                    _ => format!("{name} can't be opened: {e}"),
                };
                self.show_open_error(msg, window, cx);
            }
        }
    }

    fn show_open_error(&mut self, msg: String, window: &mut Window, cx: &mut Context<Self>) {
        self.open_error = Some(msg.into());
        self.go_to(Screen::Welcome, window, cx);
        cx.notify();
    }

    fn attach(&mut self, c: Arc<Capture>, live: bool, window: &mut Window, cx: &mut Context<Self>) {
        self.reset_analyzer(cx);
        self.opened_at = Instant::now();
        self.filter.update(cx, |f, cx| f.set_value("", window, cx));
        self.check = Check::Empty;
        self.table.update(cx, |t, _| {
            let mut s = t.state.borrow_mut();
            s.capture = Some(c.clone());
            s.live = live;
            s.follow_tail = live;
            s.reset_columns();
        });
        self.capture = Some(c);
        self.start_ticker(cx);
        self.go_to(Screen::Analyzer, window, cx);
        // Re-render at the grace deadline so a slow open shows its skeleton then, not earlier.
        cx.spawn(async move |this, cx| {
            cx.background_executor().timer(LOADING_GRACE).await;
            let _ = this.update(cx, |_, cx| cx.notify());
        })
        .detach();
    }

    /// Repaints progress and counts while a capture is indexing or live.
    fn start_ticker(&mut self, cx: &mut Context<Self>) {
        let Some(c) = self.capture.clone() else {
            return;
        };
        let weak = Arc::downgrade(&c);
        self._tasks.push(cx.spawn(async move |this, cx| {
            loop {
                cx.background_executor()
                    .timer(Duration::from_millis(100))
                    .await;
                let Some(c) = weak.upgrade() else { break };
                let running = c.is_indexing() || c.dissection().is_some_and(|d| d.is_busy());
                if this.update(cx, |this, cx| this.tick(&c, cx)).is_err() || !running {
                    break;
                }
            }
        }));
    }

    fn tick(&mut self, c: &Arc<Capture>, cx: &mut Context<Self>) {
        if self.capture.as_ref().is_some_and(|cur| Arc::ptr_eq(cur, c)) {
            self.check_loaded(c);
            cx.notify();
        }
    }

    fn check_loaded(&mut self, c: &Capture) {
        let done = !c.is_indexing() && !c.dissection().is_some_and(|d| d.is_running());
        if done && self.load_time.is_none() {
            self.load_time = Some(self.opened_at.elapsed());
        }
    }

    fn on_wake(&mut self, cx: &mut Context<Self>) {
        let Some(c) = self.capture.clone() else {
            return;
        };
        self.check_loaded(&c);
        if !c.is_indexing() {
            let state = std::mem::replace(&mut *c.state.lock().unwrap(), OpenState::Cancelled);
            match state {
                OpenState::Ready { .. } => {
                    if c.live.is_some() {
                        self.pending_toast = Some(c.path.clone());
                    } else {
                        recents::touch(&mut self.recents, &c.path, c.file_len, c.frame_count());
                        recents::save(&self.recents);
                    }
                }
                OpenState::Failed(msg) => {
                    if let Some(l) = &c.live
                        && l.admin_only.load(Ordering::Relaxed)
                    {
                        self.pending_elevate = Some(l.iface_name.clone());
                        cx.notify();
                        return;
                    }
                    if c.frame_count() == 0 {
                        self.pending_error = Some(msg);
                    } else {
                        self.say(
                            NoteKind::Error,
                            format!("Stopped early: {msg}. The packets read so far are shown."),
                        );
                    }
                }
                OpenState::Cancelled | OpenState::Indexing => {}
            }
        }
        // A provisional tree (from the peek worker) is replaced by the real one once the
        // stateful worker has caught up.
        if self.details.read(cx).is_provisional() && c.dissection().is_some_and(|d| !d.is_busy()) {
            let sel = self.table.read(cx).state.borrow().selected;
            self.on_select(sel, cx);
        }
        cx.notify();
    }

    fn say(&mut self, kind: NoteKind, text: impl Into<SharedString>) -> u64 {
        let gen_ = self.next_gen();
        self.note = Some(Note {
            text: text.into(),
            kind,
            span: None,
            gen_,
        });
        gen_
    }

    // ---------------------------------------------------------------- look

    fn change_settings(&mut self, s: Settings, cx: &mut Context<Self>) {
        let theme = settings::get().theme != s.theme;
        settings::set(s);
        if theme {
            theme::apply(cx);
        }
        self.repaint_panes(cx);
    }

    fn repaint_panes(&mut self, cx: &mut Context<Self>) {
        self.table.update(cx, |_, cx| cx.notify());
        self.details.update(cx, |_, cx| cx.notify());
        self.hex.update(cx, |_, cx| cx.notify());
        cx.notify();
    }

    fn resize_columns(&mut self, cx: &mut Context<Self>) {
        self.table.update(cx, |t, cx| {
            t.state.borrow_mut().fit_columns();
            cx.notify();
        });
    }

    /// F6 moves between the packet list, the details and the bytes.
    fn focus_pane(&mut self, by: isize, window: &mut Window, cx: &mut Context<Self>) {
        if self.screen != Screen::Analyzer {
            return;
        }
        let panes = [
            self.table.read(cx).focus.clone(),
            self.details.read(cx).focus.clone(),
            self.hex.read(cx).focus.clone(),
        ];
        let next = match panes.iter().position(|p| p.is_focused(window)) {
            Some(i) => (i as isize + by).rem_euclid(3) as usize,
            None if by > 0 => 0,
            None => 2,
        };
        window.focus(&panes[next], cx);
        self.repaint_panes(cx);
    }

    // ---------------------------------------------------------------- selection

    fn on_select(&mut self, frame: Option<u64>, cx: &mut Context<Self>) {
        let Some(c) = self.capture.clone() else {
            return;
        };
        let Some(f) = frame else {
            self._selected_task = None;
            self.details
                .update(cx, |d, cx| d.set_selected(None, None, cx));
            self.hex.update(cx, |h, cx| h.set_bytes(None, cx));
            return;
        };
        self.history.visit(f);
        let Some(e) = c.entry(f) else {
            // Block not cached yet (far go-to): read the one entry off the UI thread, then retry.
            self._selected_task = Some(cx.spawn(async move |this, cx| {
                let c2 = c.clone();
                let ok = cx
                    .background_spawn(async move { c2.entry_blocking(f).is_some() })
                    .await;
                if ok {
                    let _ = this.update(cx, |this, cx| {
                        if this.table.read(cx).state.borrow().selected == Some(f) {
                            this.on_select(Some(f), cx);
                        }
                    });
                }
            }));
            return;
        };
        let sel = Selected {
            frame: f,
            entry: e,
            iface: c.interface(e.global_iface_id()),
            rel_time: c.relative_time(&e),
        };
        let dissect = c.dissection();
        self.details
            .update(cx, |d, cx| d.set_selected(Some(sel), dissect.clone(), cx));
        self.hex.update(cx, |h, cx| h.set_loading(cx));
        self._selected_task = Some(cx.spawn(async move |this, cx| {
            // The raw frame first (instant), then the dissector's data sources, which add
            // reassembled and decrypted data once Pass 1 has reached this frame.
            let c2 = c.clone();
            let bytes = cx
                .background_spawn(async move { c2.read_packet(&e).ok().map(Arc::new) })
                .await;
            // Formats only libwiretap reads have no raw bytes here: stay loading until the
            // worker's arrive rather than flash an empty pane.
            if bytes.is_some() || dissect.is_none() {
                let _ = this.update(cx, |this, cx| {
                    this.hex.update(cx, |h, cx| h.set_bytes(bytes, cx))
                });
            }
            let Some(d) = dissect else { return };
            let off = e.block_offset();
            let r = cx
                .background_spawn(async move { d.engine.bytes(f, off, Duration::from_secs(60)) })
                .await;
            let Ok(b) = r else {
                let _ = this.update(cx, |this, cx| {
                    this.hex.update(cx, |h, cx| {
                        if h.is_loading() {
                            h.set_bytes(None, cx)
                        }
                    })
                });
                return;
            };
            {
                let sources = b
                    .sources
                    .into_iter()
                    .map(|s| HexSource {
                        name: s.name,
                        data: Arc::new(s.data),
                    })
                    .collect();
                let _ = this.update(cx, |this, cx| {
                    this.hex.update(cx, |h, cx| h.set_sources(sources, cx));
                    cx.notify();
                });
            }
        }));
        cx.notify();
    }

    // ---------------------------------------------------------------- filter

    /// How the bar looks for `text`; None while libwireshark is still checking it.
    fn filter_look(&self, text: &str) -> Option<Look> {
        if self.applied.as_deref() == Some(text) && self.job.is_none() {
            return Some(Look::Applied);
        }
        match &self.check {
            Check::Empty => return Some(Look::Empty),
            Check::Valid(_) => return Some(Look::Valid),
            _ => {}
        }
        if self.dissection().is_none() {
            return Some(match &self.check {
                Check::NeedsDissector { .. } => Look::Warn,
                _ => Look::Invalid,
            });
        }
        match &self.wcheck {
            Some((t, c)) if t == text => Some(match c {
                FilterCheck::Ok { warning: None } => Look::Valid,
                FilterCheck::Ok { warning: Some(_) } => Look::Warn,
                FilterCheck::Invalid { .. } => Look::Invalid,
            }),
            _ => None,
        }
    }

    /// The message under the bar: what the last Apply had to say, or else libwireshark's
    /// words about the text as it is typed.
    fn filter_note(&self, text: &str) -> Option<Note> {
        if self.note.is_some() {
            return self.note.clone();
        }
        if matches!(self.check, Check::Empty | Check::Valid(_)) {
            return None;
        }
        let (_, check) = self.wcheck.as_ref().filter(|(t, _)| t == text)?;
        match check {
            FilterCheck::Ok { warning } => warning.as_ref().map(|w| Note {
                text: w.clone().into(),
                kind: NoteKind::Warn,
                span: None,
                gen_: 0,
            }),
            FilterCheck::Invalid { message, span } => {
                let (text, span) = match &self.explained {
                    Some((t, m, at)) if t == text => (m, Some(*at)),
                    _ => (message, *span),
                };
                Some(Note {
                    text: text.clone().into(),
                    kind: NoteKind::Error,
                    span,
                    gen_: 0,
                })
            }
        }
    }

    /// Finds plainer words for libwireshark's error, once both it and the field list are here.
    fn explain_error(&mut self) {
        self.explained = match &self.wcheck {
            Some((t, FilterCheck::Invalid { message, span })) => {
                let names = self.wfields.as_deref().map_or(&[][..], |f| f.as_slice());
                suggestion(t, *span, message, names).map(|(m, at)| (t.clone(), m, at))
            }
            _ => None,
        };
    }

    fn dissection(&self) -> Option<Arc<Dissection>> {
        self.capture.as_ref().and_then(|c| c.dissection())
    }

    fn on_filter_change(&mut self, text: &str, cx: &mut Context<Self>) {
        self.check = filter::check(text);
        // Messages describe the last Apply; editing clears them.
        self.note = None;
        if let Some(d) = self.dissection()
            && !matches!(self.check, Check::Empty | Check::Valid(_))
            && self.wcheck.as_ref().is_none_or(|(t, _)| t != text)
        {
            let t = text.to_string();
            self._wcheck_task = Some(cx.spawn(async move |this, cx| {
                // Typing quickly: only ask about the text that's still there.
                cx.background_executor()
                    .timer(Duration::from_millis(60))
                    .await;
                let t2 = t.clone();
                let r = cx
                    .background_spawn(
                        async move { d.engine.check_filter(&t2, Duration::from_secs(10)) },
                    )
                    .await;
                let _ = this.update(cx, |this, cx| {
                    if let Ok(c) = r {
                        this.wcheck = Some((t, c));
                        this.explain_error();
                        cx.notify();
                    }
                });
            }));
        }
        self.ensure_fields(cx);
        let (_, word) = filter::word_at_end(text);
        let items = self.completions(word);
        self.ac = if items.is_empty() {
            None
        } else {
            let gen_ = match &self.ac {
                Some(a) => a.gen_,
                None => self.next_gen(),
            };
            Some(Autocomplete {
                items,
                sel: 0,
                gen_,
            })
        };
        cx.notify();
    }

    /// Loads libwireshark's field list once per capture, for autocomplete.
    fn ensure_fields(&mut self, cx: &mut Context<Self>) {
        if self.wfields.is_some() || self._wfields_task.is_some() {
            return;
        }
        let Some(d) = self.dissection() else { return };
        self._wfields_task = Some(cx.spawn(async move |this, cx| {
            let r = cx
                .background_spawn(async move { d.engine.fields(Duration::from_secs(30)) })
                .await;
            let _ = this.update(cx, |this, cx| {
                if let Ok(f) = r {
                    this.wfields = Some(f);
                    this.explain_error();
                    let text = this.filter.read(cx).value().to_string();
                    let (_, word) = filter::word_at_end(&text);
                    let items = this.completions(word);
                    if let Some(ac) = &mut this.ac {
                        ac.items = items;
                        ac.sel = 0;
                    }
                    cx.notify();
                }
            });
        }));
    }

    fn completions(&self, word: &str) -> Vec<Completion> {
        if word.is_empty() {
            return vec![];
        }
        let local = |n: &str| filter::FIELDS.iter().any(|(f, _, run)| *run && *f == n);
        if let Some(all) = &self.wfields {
            let start = all.partition_point(|f| f.abbrev.as_str() < word);
            let mut hits: Vec<&packetide_engine::Field> = all[start..]
                .iter()
                .take_while(|f| f.abbrev.starts_with(word))
                .filter(|f| f.abbrev != word)
                .take(400)
                .collect();
            // Shallow names first: "tcp.port" before "tcp.analysis.ack_rtt".
            hits.sort_by_key(|f| f.abbrev.matches('.').count());
            return hits
                .into_iter()
                .take(8)
                .map(|f| {
                    (
                        SharedString::from(f.abbrev.clone()),
                        SharedString::from(f.name.clone()),
                        local(&f.abbrev),
                    )
                })
                .collect();
        }
        filter::FIELDS
            .iter()
            .filter(|(n, _, _)| n.starts_with(word) && *n != word)
            .take(8)
            .map(|(n, d, r)| (SharedString::from(*n), SharedString::from(*d), *r))
            .collect()
    }

    fn accept_completion(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(ac) = self.ac.take() else { return };
        let text = self.filter.read(cx).value().to_string();
        let (start, _) = filter::word_at_end(&text);
        let field = ac.items[ac.sel].0.clone();
        let new = format!("{}{} ", &text[..start], field);
        self.filter
            .update(cx, |f, cx| f.set_value(new.clone(), window, cx));
        self.on_filter_change(&new, cx);
        self.ac = None;
    }

    fn on_filter_key(&mut self, ev: &KeyDownEvent, window: &mut Window, cx: &mut Context<Self>) {
        let key = ev.keystroke.key.as_str();
        if let Some(ac) = &mut self.ac {
            match key {
                "down" => ac.sel = (ac.sel + 1) % ac.items.len(),
                "up" => ac.sel = (ac.sel + ac.items.len() - 1) % ac.items.len(),
                "tab" | "enter" => {
                    self.accept_completion(window, cx);
                }
                "escape" => self.ac = None,
                _ => return,
            }
            cx.stop_propagation();
            cx.notify();
            return;
        }
        if key == "escape" {
            cx.stop_propagation();
            self.cancel_filter(cx);
        }
    }

    /// Esc while a filter runs: back to the previous view at once (0 ms).
    fn cancel_filter(&mut self, cx: &mut Context<Self>) {
        if let Some(job) = self.job.take() {
            job.cancel.store(true, Ordering::Relaxed);
            if let Some((d, req)) = &job.engine {
                d.engine.cancel_filter(*req);
            }
            // Matches that streamed in are not a result: back to what was applied before.
            if let Some(rows) = job.before {
                self.table
                    .update(cx, |t, _| t.state.borrow_mut().set_rows(rows));
            }
            cx.notify();
        }
    }

    fn apply_filter(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(c) = self.capture.clone() else {
            return;
        };
        let text = self.filter.read(cx).value().to_string();
        self.cancel_filter(cx);
        self.ac = None;
        let local = filter::check(&text);
        if !matches!(local, Check::Empty | Check::Valid(_))
            && let Some(d) = c.dissection()
        {
            match self.wcheck.clone() {
                // The bar already says what is wrong.
                Some((t, FilterCheck::Invalid { .. })) if t == text => self.note = None,
                _ => self.apply_engine_filter(d, text, cx),
            }
            cx.notify();
            return;
        }
        match local {
            Check::Empty => self.clear_filter(window, cx),
            Check::Invalid { message, span } => {
                self.say(NoteKind::Error, format!("{message}."));
                if let Some(n) = &mut self.note {
                    n.span = Some((span.start, span.len()));
                }
            }
            Check::NeedsDissector { field, .. } => {
                self.say(
                    NoteKind::Warn,
                    format!("`{field}` needs the dissection worker, which isn't running. Without it, filters can use frame.number, frame.len, frame.cap_len and frame.interface_id."),
                );
            }
            Check::Valid(expr) => {
                let gen_ = self.next_gen();
                let cancel = Arc::new(AtomicBool::new(false));
                let scanned = Arc::new(AtomicU64::new(0));
                let (cancel2, scanned2) = (cancel.clone(), scanned.clone());
                let task = cx.spawn(async move |this, cx| {
                    let job = cx.background_spawn(async move {
                        let mut rows = Vec::new();
                        let r = c.scan_entries(|i, e| {
                            if i.is_multiple_of(4096) {
                                scanned2.store(i, Ordering::Relaxed);
                                if cancel2.load(Ordering::Relaxed) {
                                    return false;
                                }
                            }
                            if filter::eval(&expr, i + 1, e) {
                                rows.push(i);
                            }
                            true
                        });
                        (!cancel2.load(Ordering::Relaxed)).then_some(r.map(|_| rows))
                    });
                    // Only show progress if the result isn't back within the grace period.
                    let grace = cx.background_executor().timer(LOADING_GRACE);
                    let mut job = std::pin::pin!(job);
                    let mut grace = std::pin::pin!(grace);
                    let out = futures_lite_select(&mut job, &mut grace).await;
                    let out = match out {
                        Some(o) => o,
                        None => {
                            let _ = this.update(cx, |this, cx| this.filter_is_slow(gen_, cx));
                            job.await
                        }
                    };
                    let _ = this.update(cx, |this, cx| this.finish_filter(gen_, text, out, cx));
                });
                self.job = Some(FilterJob {
                    gen_,
                    cancel,
                    scanned,
                    engine: None,
                    slow: false,
                    before: None,
                    _task: task,
                });
            }
        }
        cx.notify();
    }

    /// Runs `text` in the worker, showing matches as they stream in once the grace period
    /// has passed. The worker filters only once the whole file is dissected (as Wireshark
    /// does), so while it still is, say what the wait is for.
    fn apply_engine_filter(&mut self, d: Arc<Dissection>, text: String, cx: &mut Context<Self>) {
        let mut wait_gen = None;
        if d.is_busy() && !d.engine.is_live() {
            wait_gen = Some(self.say(
                NoteKind::Info,
                "Filtering starts once every packet is dissected; a packet can match because of packets after it.",
            ));
        }
        let gen_ = self.next_gen();
        let scanned = Arc::new(AtomicU64::new(0));
        let (tx, rx) = async_channel::unbounded::<FilterEvent>();
        let req = d.engine.apply_filter(&text, 0, move |ev| {
            let _ = tx.try_send(ev);
        });
        let scanned2 = scanned.clone();
        let task = cx.spawn(async move |this, cx| {
            let mut rows: Vec<u64> = Vec::new();
            let mut shown_at: Option<Instant> = None;
            let mut grace = std::pin::pin!(cx.background_executor().timer(LOADING_GRACE));
            let mut slow = false;
            loop {
                let mut next = std::pin::pin!(rx.recv());
                let ev = if slow {
                    next.await.ok()
                } else {
                    match futures_lite_select(&mut next, &mut grace).await {
                        Some(ev) => ev.ok(),
                        None => {
                            slow = true;
                            let _ = this.update(cx, |this, cx| this.filter_is_slow(gen_, cx));
                            continue;
                        }
                    }
                };
                match ev {
                    Some(FilterEvent::Matches(m)) => {
                        if let Some(&last) = m.last() {
                            scanned2.store(last + 1, Ordering::Relaxed);
                        }
                        rows.extend(m);
                        // A slow filter shows what it has found so far, a few times a second.
                        if slow && shown_at.is_none_or(|t| t.elapsed() > Duration::from_millis(250)) {
                            shown_at = Some(Instant::now());
                            let snap = Arc::new(rows.clone());
                            let _ = this.update(cx, |this, cx| {
                                let Some(job) = this.job.as_mut().filter(|j| j.gen_ == gen_) else {
                                    return;
                                };
                                let table = this.table.clone();
                                table.update(cx, |t, cx| {
                                    let mut s = t.state.borrow_mut();
                                    if job.before.is_none() {
                                        job.before = Some(s.rows.clone());
                                    }
                                    s.set_rows(Some(snap));
                                    cx.notify();
                                });
                                cx.notify();
                            });
                        }
                    }
                    Some(FilterEvent::Done { scanned_to, cancelled, one_pass, error, .. }) => {
                        let out = match (cancelled, error) {
                            (true, _) => None,
                            (_, Some(e)) => Some(Err(std::io::Error::other(e))),
                            _ => Some(Ok(std::mem::take(&mut rows))),
                        };
                        let _ = this.update(cx, |this, cx| {
                            let total = this.capture.as_ref().map_or(0, |c| c.frame_count());
                            this.finish_filter(gen_, text.clone(), out, cx);
                            if this.note.as_ref().is_some_and(|m| Some(m.gen_) == wait_gen) {
                                this.note = None;
                            }
                            if one_pass && !cancelled && this.note.is_none() {
                                this.say(
                                    NoteKind::Info,
                                    "Filtered as packets arrived. A packet can match differently once later packets are known; apply again after the capture stops.",
                                );
                            } else if scanned_to < total && !cancelled && this.note.is_none() {
                                this.say(
                                    NoteKind::Info,
                                    format!(
                                        "Filtered the first {} of {} packets; the rest are still being dissected. Apply again when dissection finishes.",
                                        thousands(scanned_to),
                                        thousands(total)
                                    ),
                                );
                            }
                        });
                        break;
                    }
                    None => {
                        let _ = this.update(cx, |this, cx| {
                            this.finish_filter(
                                gen_,
                                text.clone(),
                                Some(Err(std::io::Error::other("the dissection engine stopped"))),
                                cx,
                            )
                        });
                        break;
                    }
                }
            }
        });
        self.job = Some(FilterJob {
            gen_,
            cancel: Arc::new(AtomicBool::new(false)),
            scanned,
            engine: Some((d, req)),
            slow: false,
            before: None,
            _task: task,
        });
    }

    /// The filter outlived the grace period: its progress shows from now on.
    fn filter_is_slow(&mut self, gen_: u64, cx: &mut Context<Self>) {
        if let Some(j) = self.job.as_mut().filter(|j| j.gen_ == gen_) {
            j.slow = true;
            cx.notify();
        }
    }

    fn finish_filter(
        &mut self,
        gen_: u64,
        text: String,
        rows: Option<std::io::Result<Vec<u64>>>,
        cx: &mut Context<Self>,
    ) {
        let Some(job) = self.job.take_if(|j| j.gen_ == gen_) else {
            return;
        };
        let show = |this: &mut Self, rows, cx: &mut Context<Self>| {
            this.table
                .update(cx, |t, _| t.state.borrow_mut().set_rows(rows));
        };
        match rows {
            Some(Ok(rows)) => {
                show(self, Some(Arc::new(rows)), cx);
                self.applied = Some(text);
                self.sync_selection(cx);
            }
            stopped => {
                if let Some(before) = job.before {
                    show(self, before, cx);
                }
                if let Some(Err(e)) = stopped {
                    self.say(NoteKind::Error, format!("The filter stopped: {e}"));
                }
            }
        }
        cx.notify();
    }

    fn clear_filter(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.cancel_filter(cx);
        self.filter.update(cx, |f, cx| f.set_value("", window, cx));
        self.on_filter_change("", cx);
        self.applied = None;
        if self.table.read(cx).state.borrow().rows.is_some() {
            self.table
                .update(cx, |t, _| t.state.borrow_mut().set_rows(None));
            self.sync_selection(cx);
        }
        cx.notify();
    }

    fn sync_selection(&mut self, cx: &mut Context<Self>) {
        let sel = self.table.read(cx).state.borrow().selected;
        if sel.is_none() {
            self.on_select(None, cx);
        }
    }

    // ---------------------------------------------------------------- actions

    fn act_open(&mut self, _: &OpenFile, window: &mut Window, cx: &mut Context<Self>) {
        let rx = cx.prompt_for_paths(PathPromptOptions {
            files: true,
            directories: false,
            multiple: false,
            prompt: Some("Open capture".into()),
        });
        cx.spawn_in(window, async move |this, cx| {
            if let Ok(Ok(Some(paths))) = rx.await
                && let Some(p) = paths.into_iter().next()
            {
                let _ = this.update_in(cx, |this, window, cx| this.open_path(p, window, cx));
            }
        })
        .detach();
    }

    fn act_close(&mut self, _: &CloseFile, window: &mut Window, cx: &mut Context<Self>) {
        let Some(c) = self.capture.clone() else {
            return;
        };
        c.cancel();
        c.stop_live();
        if c.live.is_none() && !c.is_indexing() {
            recents::touch(&mut self.recents, &c.path, c.file_len, c.frame_count());
            recents::save(&self.recents);
        }
        self.go_to(Screen::Welcome, window, cx);
    }

    fn act_reload(&mut self, _: &Reload, window: &mut Window, cx: &mut Context<Self>) {
        match self.capture.as_ref() {
            Some(c) if c.live.is_some() && c.is_indexing() => {
                self.act_restart(&RestartCapture, window, cx)
            }
            Some(c) => {
                let path = c.path.clone();
                self.open_path(path, window, cx)
            }
            None => {}
        }
    }

    fn act_restart(&mut self, _: &RestartCapture, window: &mut Window, cx: &mut Context<Self>) {
        if let (Some(c), Some(i)) = (&self.capture, self.last_iface)
            && c.live.is_some()
        {
            c.stop_live();
            self.start_capture(i, window, cx);
        }
    }

    fn act_auto_scroll(&mut self, cx: &mut Context<Self>) {
        self.table.update(cx, |t, cx| {
            let mut s = t.state.borrow_mut();
            if !s.live {
                return;
            }
            if s.follow_tail {
                s.follow_tail = false;
            } else {
                s.jump_to_tail();
            }
            cx.notify();
        });
        cx.notify();
    }

    fn act_history(&mut self, by: isize, cx: &mut Context<Self>) {
        // Packets the current filter hides are passed over.
        while let Some(f) = self.history.go(by) {
            let ok = self.table.update(cx, |t, cx| {
                let ok = t.state.borrow_mut().go_to_frame(f);
                cx.notify();
                ok
            });
            if ok {
                self.on_select(Some(f), cx);
                return;
            }
        }
    }

    fn act_toggle_capture(
        &mut self,
        _: &ToggleCapture,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if let Some(c) = &self.capture
            && c.live.is_some()
            && c.is_indexing()
        {
            c.stop_live();
            cx.notify();
            return;
        }
        match self.last_iface {
            Some(i) => self.start_capture(i, window, cx),
            None => self.act_capture_options(&CaptureOptions, window, cx),
        }
    }

    fn start_capture(&mut self, idx: usize, window: &mut Window, cx: &mut Context<Self>) {
        let (Some(dc), Ifaces::Ready(list)) = (self.dumpcap.clone(), &self.ifaces) else {
            return;
        };
        let Some(iface) = list.get(idx).cloned() else {
            return;
        };
        self.last_iface = Some(idx);
        window.close_all_dialogs(cx);
        let label = iface_label(&iface);
        match Capture::open_live(&dc, &iface.name, &label, self.waker()) {
            Ok(c) => {
                self.attach(c, true, window, cx);
            }
            Err(e) => {
                window.push_notification(
                    Notification::error(format!("Capture didn't start: {e}")),
                    cx,
                );
            }
        }
    }

    fn act_capture_options(
        &mut self,
        _: &CaptureOptions,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let this = cx.entity().downgrade();
        let sel = std::rc::Rc::new(std::cell::Cell::new(self.last_iface.unwrap_or(0)));
        window.open_dialog(cx, move |dialog, _window, cx| {
            let p = palette();
            let Some(shell) = this.upgrade() else {
                return dialog;
            };
            let note =
                |t: SharedString| vec![div().text_color(p.secondary).child(t).into_any_element()];
            let (rows, can_start): (Vec<AnyElement>, bool) = match &shell.read(cx).ifaces {
                Ifaces::Loading => (note("Looking for interfaces…".into()), false),
                Ifaces::Unavailable(m) => (note(m.clone().into()), false),
                Ifaces::Ready(list) if list.is_empty() => (note(NO_INTERFACES.into()), false),
                Ifaces::Ready(list) => (
                    list.iter()
                        .enumerate()
                        .map(|(i, f)| {
                            let active = sel.get() == i;
                            let (sel2, this2) = (sel.clone(), this.clone());
                            pressable(("iface", i), cx)
                                .relative()
                                .h(px(36.0))
                                .px_3()
                                .gap_3()
                                .map(|d| {
                                    if active {
                                        d.bg(p.selected).child(
                                            div()
                                                .absolute()
                                                .left_0()
                                                .top_0()
                                                .bottom_0()
                                                .w(px(2.0))
                                                .bg(p.accent),
                                        )
                                    } else {
                                        d.hover(|d| d.bg(p.hover))
                                    }
                                })
                                .child(div().flex_1().min_w_0().truncate().child(iface_label(f)))
                                .child(
                                    div()
                                        .max_w(px(220.0))
                                        .truncate()
                                        .text_size(LABEL)
                                        .text_color(p.secondary)
                                        .font_family(theme::tide::font::DATA)
                                        .child(f.name.clone()),
                                )
                                .on_click(move |ev, window, cx| {
                                    sel2.set(i);
                                    if ev.click_count() >= 2 {
                                        let _ = this2
                                            .update(cx, |s, cx| s.start_capture(i, window, cx));
                                    }
                                    window.refresh();
                                })
                                .into_any_element()
                        })
                        .collect(),
                    true,
                ),
            };
            let (this3, sel4) = (this.clone(), sel.clone());
            tide_dialog(dialog, "Start a capture")
                .w(px(520.0))
                .child(
                    v_flex()
                        .child(
                            div()
                                .text_color(p.secondary)
                                .mb_3()
                                .child("Choose an interface. Double-click to start right away."),
                        )
                        .child(
                            v_flex()
                                .id("iface-list")
                                .max_h(px(360.0))
                                .overflow_y_scroll()
                                .children(rows),
                        ),
                )
                .footer(
                    dialog_buttons().child(cancel_button()).child(
                        Button::new("start")
                            .label("Start capture")
                            .primary()
                            .disabled(!can_start)
                            .on_click(move |_, window, cx| {
                                let _ = this3
                                    .update(cx, |s, cx| s.start_capture(sel4.get(), window, cx));
                            }),
                    ),
                )
        });
    }

    fn act_about(&mut self, _: &About, window: &mut Window, cx: &mut Context<Self>) {
        window.open_dialog(cx, |dialog, _, _| {
            let p = palette();
            dialog.w(px(420.0)).p_6().bg(p.raised).text_size(BODY).child(
                v_flex()
                    .gap_3()
                    .child(
                        h_flex()
                            .gap_3()
                            .child(img(crate::assets::APP_ICON).size(px(32.0)))
                            .child(wordmark()),
                    )
                    .child(format!("Version {}", env!("CARGO_PKG_VERSION")))
                    .child(div().text_color(p.secondary).child(
                        "A native packet analyzer for Windows. Packets are dissected by libwireshark and captured by dumpcap, both from the Wireshark project.",
                    )),
            )
        });
    }

    fn act_go_to(&mut self, _: &GoToPacket, window: &mut Window, cx: &mut Context<Self>) {
        if self.capture.is_none() {
            return;
        }
        let input = cx.new(|cx| InputState::new(window, cx).placeholder("Packet number"));
        input.update(cx, |i, cx| i.focus(window, cx));
        let this = cx.entity().downgrade();
        let submit = {
            let (input, this) = (input.clone(), this.clone());
            move |window: &mut Window, cx: &mut App| {
                let text = input.read(cx).value().trim().replace(',', "");
                let Ok(n) = text.parse::<u64>() else { return };
                window.close_dialog(cx);
                let _ = this.update(cx, |s, cx| s.go_to_packet(n, window, cx));
            }
        };
        let submit = std::rc::Rc::new(submit);
        let sub = {
            let submit = submit.clone();
            cx.subscribe_in(&input, window, move |_, _, ev: &InputEvent, window, cx| {
                if let InputEvent::PressEnter { .. } = ev {
                    submit(window, cx);
                }
            })
        };
        self._subs.push(sub);
        window.open_dialog(cx, move |dialog, _, _| {
            let submit = submit.clone();
            tide_dialog(dialog, "Go to packet")
                .w(px(360.0))
                .child(Input::new(&input))
                .footer(
                    dialog_buttons().child(cancel_button()).child(
                        Button::new("go")
                            .label("Go to packet")
                            .primary()
                            .on_click(move |_, window, cx| submit(window, cx)),
                    ),
                )
        });
    }

    fn go_to_packet(&mut self, n: u64, window: &mut Window, cx: &mut Context<Self>) {
        if n == 0 {
            return;
        }
        let ok = self.table.update(cx, |t, cx| {
            let ok = t.state.borrow_mut().go_to_frame(n - 1);
            cx.notify();
            ok
        });
        if ok {
            self.on_select(Some(n - 1), cx);
        } else {
            let total = self.capture.as_ref().map_or(0, |c| c.frame_count());
            let msg = if n > total {
                format!(
                    "Packet {} doesn't exist. This capture has {} packets{}.",
                    thousands(n),
                    thousands(total),
                    if self.capture.as_ref().is_some_and(|c| c.is_indexing()) {
                        " so far"
                    } else {
                        ""
                    }
                )
            } else {
                format!(
                    "Packet {} is hidden by the display filter. Clear the filter to reach it.",
                    thousands(n)
                )
            };
            window.push_notification(Notification::warning(msg), cx);
        }
    }

    fn act_go_edge(&mut self, last: bool, cx: &mut Context<Self>) {
        let target = self.table.update(cx, |t, cx| {
            let n = t.state.borrow().row_count();
            if n == 0 {
                return None;
            }
            let row = if last { n - 1 } else { 0 };
            let f = t.state.borrow().frame_at(row);
            if let Some(f) = f {
                t.state.borrow_mut().go_to_frame(f);
            }
            cx.notify();
            f
        });
        if target.is_some() {
            self.on_select(target, cx);
        }
    }

    fn render_title(&mut self, window: &mut Window) -> AnyElement {
        let p = palette();
        let name = match (self.screen, &self.capture) {
            (Screen::Analyzer, Some(c)) => Some(match &c.live {
                Some(l) if c.is_indexing() => format!("Capturing from {}", l.iface),
                _ => c.file_name(),
            }),
            _ => None,
        };
        let title = match name {
            Some(n) => format!("{n} — Packetide"),
            None => "Packetide".into(),
        };
        if title != self.title {
            window.set_window_title(&title);
            self.title.clone_from(&title);
        }
        TitleBar::new()
            .h(px(30.0))
            .bg(p.app)
            .border_b_0()
            .child(
                h_flex()
                    .gap_2()
                    .text_size(LABEL)
                    .text_color(p.secondary)
                    .child(img(crate::assets::APP_ICON).size(px(16.0)))
                    .child(title),
            )
            .into_any_element()
    }

    // Pending UI work that needs a Window (errors raised from background wakes, toasts).
    fn flush_pending(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(msg) = self.pending_error.take() {
            self.show_open_error(msg, window, cx);
        }
        if let Some(iface) = self.pending_elevate.take() {
            window.push_notification(
                Notification::warning(
                    "Npcap is installed for administrators only. Restart Packetide as administrator to capture.",
                )
                .title("Capture needs administrator rights")
                .autohide(false)
                .action(move |_, _, _| {
                    let iface = iface.clone();
                    Button::new("elevate").small().label("Restart as administrator").on_click(move |_, window, cx| {
                        match crate::elevate::restart_elevated(&["--capture".into(), iface.clone()]) {
                            Ok(()) => cx.quit(),
                            Err(e) => window.push_notification(
                                Notification::error(format!("Couldn't restart as administrator: {e}")),
                                cx,
                            ),
                        }
                    })
                }),
                cx,
            );
        }
        if let Some(path) = self.pending_toast.take() {
            let dir = path.parent().map(Path::to_path_buf).unwrap_or_default();
            window.push_notification(
                Notification::success(format!(
                    "Saved {}",
                    path.file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_default()
                ))
                .title("Capture stopped")
                .action(move |_, _, _| {
                    let dir = dir.clone();
                    Button::new("reveal")
                        .small()
                        .label("Show in folder")
                        .on_click(move |_, _, cx| cx.reveal_path(&dir))
                }),
                cx,
            );
        }
    }
}

impl Render for Shell {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        self.flush_pending(window, cx);
        let p = palette();
        let body = match self.screen {
            Screen::Welcome => self.render_welcome(cx),
            Screen::Analyzer => self.render_analyzer(window, cx),
        };
        let body = div()
            .flex_1()
            .min_h_0()
            .flex()
            .flex_col()
            .child(body)
            .with_animation(
                ("screen-in", self.screen_gen),
                motion::animation(Motion::Calm, cx),
                |d, t| d.opacity(t),
            );
        let title = self.render_title(window);

        let look = |f: fn(&mut Settings)| {
            move |this: &mut Self, cx: &mut Context<Self>| {
                let mut s = settings::get();
                f(&mut s);
                this.change_settings(s, cx);
            }
        };
        macro_rules! on {
            ($d:expr, $($action:ident => $f:expr),* $(,)?) => {
                $d$(.on_action(cx.listener({
                    let f = $f;
                    move |this, _: &$action, _, cx| f(this, cx)
                })))*
            };
        }
        let root = v_flex()
            .id("shell")
            .key_context("Packetide")
            .track_focus(&self.focus)
            .size_full()
            .bg(p.app)
            .text_color(p.text)
            .font(theme::ui_font())
            .text_size(BODY)
            .on_action(cx.listener(Self::act_open))
            .on_action(cx.listener(Self::act_close))
            .on_action(cx.listener(Self::act_reload))
            .on_action(cx.listener(|_, _: &Quit, _, cx| cx.quit()))
            .on_action(cx.listener(Self::act_toggle_capture))
            .on_action(cx.listener(Self::act_restart))
            .on_action(cx.listener(Self::act_capture_options))
            .on_action(cx.listener(Self::act_go_to))
            .on_action(cx.listener(Self::act_about))
            .on_action(cx.listener(|this, _: &FocusFilter, window, cx| {
                if this.screen == Screen::Analyzer {
                    this.filter.update(cx, |f, cx| f.focus(window, cx));
                }
            }))
            .on_action(
                cx.listener(|this, _: &FocusNextPane, window, cx| this.focus_pane(1, window, cx)),
            )
            .on_action(
                cx.listener(|this, _: &FocusPrevPane, window, cx| this.focus_pane(-1, window, cx)),
            );
        let root = on!(root,
            GoBack => |this: &mut Self, cx: &mut Context<Self>| this.act_history(-1, cx),
            GoForward => |this: &mut Self, cx: &mut Context<Self>| this.act_history(1, cx),
            GoFirst => |this: &mut Self, cx: &mut Context<Self>| this.act_go_edge(false, cx),
            GoLast => |this: &mut Self, cx: &mut Context<Self>| this.act_go_edge(true, cx),
            AutoScroll => Self::act_auto_scroll,
            ExpandAll => |this: &mut Self, cx: &mut Context<Self>| this.details.update(cx, |d, cx| d.set_all(true, cx)),
            CollapseAll => |this: &mut Self, cx: &mut Context<Self>| this.details.update(cx, |d, cx| d.set_all(false, cx)),
            ResizeColumns => Self::resize_columns,
            ToggleColorize => look(|s| s.colorize = !s.colorize),
            ZoomIn => look(|s| *s = s.zoomed(1)),
            ZoomOut => look(|s| *s = s.zoomed(-1)),
            ZoomReset => look(|s| s.data_px = Settings::default().data_px),
            ThemeSystem => look(|s| s.theme = ThemeChoice::System),
            ThemeDark => look(|s| s.theme = ThemeChoice::Dark),
            ThemeLight => look(|s| s.theme = ThemeChoice::Light),
            DensityCompact => look(|s| s.density = Density::Compact),
            DensityDefault => look(|s| s.density = Density::Default),
            DensityComfortable => look(|s| s.density = Density::Comfortable),
            LayoutStacked => look(|s| s.layout = Layout::Stacked),
            LayoutSide => look(|s| s.layout = Layout::Side),
        );
        root.on_drop(cx.listener(|this, paths: &ExternalPaths, window, cx| {
            if let Some(p) = paths.paths().first() {
                this.open_path(p.clone(), window, cx);
            }
        }))
        .child(title)
        .child(self.render_menu_bar(cx))
        .child(body)
    }
}

const NO_INTERFACES: &str = "No interfaces found. On Windows, install Npcap; on Linux, add yourself to the wireshark group.";

/// The name in the logo's typeface: start page and About only.
fn wordmark() -> Svg {
    // Martian Mono at 24 px.
    svg()
        .path(crate::assets::WORDMARK)
        .w(px(158.1))
        .h(px(21.5))
        .flex_none()
        .text_color(palette().text)
}

/// A small outlined label. Its text always says what the colour does.
pub(crate) fn badge(text: impl IntoElement, color: Hsla, text_color: Hsla) -> Div {
    h_flex()
        .flex_none()
        .h(px(18.0))
        .px_2()
        .gap(px(5.0))
        .rounded(px(theme::tide::radius::SM))
        .border_1()
        .border_color(color)
        .bg(color.opacity(0.1))
        .font(theme::ui_medium())
        .text_size(CAPTION)
        .text_color(text_color)
        .whitespace_nowrap()
        .child(text)
}

/// A row that works like a button, for the mouse and the keyboard.
fn pressable(id: impl Into<ElementId>, _cx: &App) -> Stateful<Div> {
    let p = palette();
    h_flex()
        .id(id)
        .tab_index(0)
        .cursor_pointer()
        .border_1()
        .border_color(transparent_black())
        .focus_visible(move |s| s.border_color(p.focus))
}

fn tide_dialog(
    dialog: gpui_kit::component::dialog::Dialog,
    title: &'static str,
) -> gpui_kit::component::dialog::Dialog {
    dialog.p_6().bg(palette().raised).text_size(BODY).title(
        div()
            .text_size(TITLE)
            .line_height(px(20.0))
            .font_weight(FontWeight::SEMIBOLD)
            .child(title),
    )
}

fn dialog_buttons() -> Div {
    h_flex().w_full().justify_end().gap_2()
}

fn cancel_button() -> Button {
    Button::new("cancel")
        .label("Cancel")
        .outline()
        .on_click(|_, window, cx| window.close_dialog(cx))
}

/// Plainer words for a misspelt field, and where it is in `text`:
/// "Unknown field `tcp.prot`. Did you mean `tcp.port`?"
fn suggestion(
    text: &str,
    span: Option<(usize, usize)>,
    message: &str,
    names: &[packetide_engine::Field],
) -> Option<(String, (usize, usize))> {
    let word = message
        .strip_suffix(" is not a valid protocol or protocol field.")?
        .strip_prefix('"')?
        .strip_suffix('"')?;
    // libwireshark marks the whole comparison; only the name is wrong.
    let from = span.map_or(0, |s| s.0);
    let at = from + text.get(from..)?.find(word)?;
    let near = filter::nearest(word, names.iter().map(|f| f.abbrev.as_str()));
    let text = match near {
        Some(n) => format!("Unknown field `{word}`. Did you mean `{n}`?"),
        None => format!("Unknown field `{word}`."),
    };
    Some((text, (at, word.len())))
}

fn iface_label(f: &DumpcapInterface) -> String {
    if f.description.is_empty() {
        f.name.clone()
    } else {
        f.description.clone()
    }
}

/// dumpcap from `PACKETIDE_DUMPCAP`, `PATH`, or the usual Wireshark install folders.
fn find_dumpcap() -> Option<PathBuf> {
    if let Some(p) = std::env::var_os("PACKETIDE_DUMPCAP").map(PathBuf::from)
        && p.is_file()
    {
        return Some(p);
    }
    let exe = if cfg!(windows) {
        "dumpcap.exe"
    } else {
        "dumpcap"
    };
    if let Some(path) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path) {
            let c = dir.join(exe);
            if c.is_file() {
                return Some(c);
            }
        }
    }
    let fixed: &[&str] = if cfg!(windows) {
        &[
            r"C:\Program Files\Wireshark\dumpcap.exe",
            r"C:\Program Files (x86)\Wireshark\dumpcap.exe",
        ]
    } else {
        &[
            "/usr/bin/dumpcap",
            "/usr/local/bin/dumpcap",
            "/Applications/Wireshark.app/Contents/MacOS/dumpcap",
        ]
    };
    fixed.iter().map(PathBuf::from).find(|p| p.is_file())
}

/// Resolves with `Some(a)` if `a` finishes first, `None` if `b` does.
async fn futures_lite_select<A: std::future::Future + Unpin, B: std::future::Future + Unpin>(
    a: &mut A,
    b: &mut B,
) -> Option<A::Output> {
    std::future::poll_fn(|cx| {
        if let std::task::Poll::Ready(v) = std::pin::Pin::new(&mut *a).poll(cx) {
            return std::task::Poll::Ready(Some(v));
        }
        if std::pin::Pin::new(&mut *b).poll(cx).is_ready() {
            return std::task::Poll::Ready(None);
        }
        std::task::Poll::Pending
    })
    .await
}

impl Shell {
    pub fn focus_handle(&self) -> FocusHandle {
        self.focus.clone()
    }

    pub fn open_from_cli(&mut self, p: PathBuf, window: &mut Window, cx: &mut Context<Self>) {
        self.open_path(p, window, cx);
    }

    /// Starts capturing on `iface` (dumpcap's name) as soon as interfaces are listed.
    pub fn capture_from_cli(&mut self, iface: String, cx: &mut Context<Self>) {
        self.capture_on_ready = Some(iface);
        cx.notify();
    }
}

/// Test hook: `PACKETIDE_SCRIPT="open:/f.pcapng;wait:800;filter:frame.len > 1000;apply"`
/// drives the UI the way a user would, for screenshots and smoke tests under Xvfb.
impl Shell {
    pub fn run_script(&mut self, script: String, window: &mut Window, cx: &mut Context<Self>) {
        cx.spawn_in(window, async move |this, cx| {
            for step in script.split(';').map(str::trim).filter(|s| !s.is_empty()) {
                let (cmd, arg) = step.split_once(':').unwrap_or((step, ""));
                let arg = arg.to_string();
                if cmd == "wait" {
                    let ms = arg.parse().unwrap_or(300);
                    cx.background_executor()
                        .timer(Duration::from_millis(ms))
                        .await;
                    continue;
                }
                let r = this.update_in(cx, |this, window, cx| {
                    match cmd {
                        "open" => this.open_path(PathBuf::from(&arg), window, cx),
                        "filter" => {
                            this.filter.update(cx, |f, cx| {
                                f.set_value(arg.clone(), window, cx);
                                f.focus(window, cx);
                            });
                            this.on_filter_change(&arg, cx);
                        }
                        "apply" => {
                            this.ac = None;
                            this.apply_filter(window, cx)
                        }
                        "clear" => this.clear_filter(window, cx),
                        "goto" => this.go_to_packet(arg.parse().unwrap_or(1), window, cx),
                        "gotodialog" => this.act_go_to(&GoToPacket, window, cx),
                        "options" => this.act_capture_options(&CaptureOptions, window, cx),
                        "live" => this.start_capture(arg.parse().unwrap_or(0), window, cx),
                        "stop" => this.act_toggle_capture(&ToggleCapture, window, cx),
                        "close" => this.act_close(&CloseFile, window, cx),
                        "tab" => this
                            .hex
                            .update(cx, |h, cx| h.set_active(arg.parse().unwrap_or(0), cx)),
                        "look" => {
                            // Settings as JSON, for example look:{"theme":"light"}
                            if let Ok(s) = serde_json::from_str(&arg) {
                                this.change_settings(s, cx)
                            }
                        }
                        "columns" => this.resize_columns(cx),
                        "pane" => this.focus_pane(1, window, cx),
                        "back" => this.act_history(-1, cx),
                        "about" => this.act_about(&About, window, cx),
                        "expand" => this.details.update(cx, |d, cx| d.set_all(true, cx)),
                        "pick" => this.details.update(cx, |d, cx| d.pick_abbrev(&arg, cx)),
                        "escape" => this.cancel_filter(cx),
                        "quit" => cx.quit(),
                        other => eprintln!("packetide script: unknown step {other}"),
                    }
                    cx.notify();
                });
                if r.is_err() {
                    break;
                }
            }
        })
        .detach();
    }
}

#[cfg(test)]
mod tests {
    use super::{History, Rate, suggestion};

    #[test]
    fn history_goes_back_and_forward() {
        let mut h = History::default();
        assert!(!h.can_go(-1) && !h.can_go(1));
        for f in [1, 5, 5, 9] {
            h.visit(f);
        }
        assert_eq!(h.go(-1), Some(5));
        // Showing the packet again doesn't add it.
        h.visit(5);
        assert_eq!(h.go(1), Some(9));
        assert_eq!(h.go(1), None);
        assert_eq!((h.go(-1), h.go(-1), h.go(-1)), (Some(5), Some(1), None));
        h.visit(7);
        assert!(!h.can_go(1), "a new packet drops what was ahead");
        for f in 100..3000 {
            h.visit(f);
        }
        assert_eq!(h.frames.len(), History::MAX);
    }

    #[test]
    fn rates_are_differences() {
        let mut r = Rate::default();
        for n in [100, 100, 130, 5] {
            r.add(n);
        }
        assert_eq!(r.samples, [0, 30, 0]);
    }

    #[test]
    fn unknown_fields_are_explained() {
        let f = |abbrev: &str| packetide_engine::Field {
            kind: packetide_engine::FieldKind::Field,
            abbrev: abbrev.into(),
            name: String::new(),
            type_name: String::new(),
        };
        let names = [f("tcp.port"), f("udp.port")];
        let msg = "\"tcp.prot\" is not a valid protocol or protocol field.";
        assert_eq!(
            suggestion("udp && tcp.prot == 443", Some((7, 15)), msg, &names),
            Some((
                "Unknown field `tcp.prot`. Did you mean `tcp.port`?".into(),
                (7, 8)
            ))
        );
        assert_eq!(
            suggestion("tcp.port ==", None, "Unexpected end", &names),
            None
        );
    }
}
