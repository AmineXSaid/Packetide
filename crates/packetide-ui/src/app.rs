//! The window: state, what the user can do, and the pieces every screen shares. The start
//! page, the analyzer and the menus are drawn by the submodules.

mod analyzer;
mod columns;
mod context;
mod decode;
mod export;
mod find;
mod menus;
mod packets;
mod preferences;
mod sessions;
#[cfg(test)]
mod smoke;
mod statistics;
mod stream;
mod welcome;

use std::collections::{HashMap, HashSet, VecDeque};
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
use crate::panes::detail_tree::{DetailEvent, DetailTree, FieldMenu, Selected};
use crate::panes::hex_view::{HexEvent, HexView, Source as HexSource};
use crate::panes::packet_table::{PacketTable, TableEvent};
use crate::panes::related::Related;
use crate::panes::stats_view::Page;
use crate::recents::{self, Recent, thousands};
use crate::settings::{self, Density, Layout, Memory, Settings, ThemeChoice, TimeFormat};
use crate::theme::{self, BODY, CAPTION, LABEL, TITLE, palette};
use packetide_engine::{FilterCheck, FilterEvent, Pass1State};

pub use menus::bind_keys;
use menus::*;
pub use menus::{CopyFocused, EditPreferences, FindNext, FindPacket, FindPrevious};
/// Actions that panes answer themselves while they have the focus.
#[cfg(test)]
pub use menus::{ExportPackets, ExportText, MergeCaptures};
use packets::What;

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
    /// libwireshark hasn't said yet.
    Checking,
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

/// A filter to run.
#[derive(Clone)]
struct Filter {
    text: String,
    /// The packet selected when it was applied: what `${field}` in it refers to.
    selected: Option<u64>,
}

/// The filter the packet list shows.
struct Applied {
    filter: Filter,
    /// The run that made the list, and whether that was its last word: a capture still
    /// growing, or a worker that was replaced, needs another one.
    settled: bool,
    /// The worker (its incarnation) that ran it last.
    by: Option<u64>,
}

struct FilterJob {
    gen_: u64,
    filter: Filter,
    /// Renews the applied filter's result: the list stays as it is until that is there.
    quiet: bool,
    /// Its matches are in the packet list.
    shown: bool,
    /// The note that says what it waits for.
    wait_gen: Option<u64>,
    cancel: Arc<AtomicBool>,
    scanned: Arc<AtomicU64>,
    /// A libwireshark filter running in the worker: cancelled there, not by `cancel`.
    engine: Option<(Arc<Dissection>, u32)>,
    /// It didn't finish within the grace period: show progress.
    slow: bool,
    /// What was shown before this filter's matches started to stream in: rows, scroll.
    before: Option<(Option<Arc<Vec<u64>>>, f64)>,
    _task: Task<()>,
}

/// One completion: (field, description, runs without the worker).
type Completion = (SharedString, SharedString, bool);

/// The field of a `${field}` in a filter: its value in the selected packet. Not
/// `${macro;arguments}`, nor a macro's bare name (fields worth comparing have a dot).
fn referenced_field(text: &str) -> Option<&str> {
    let (_, rest) = text.split_once("${")?;
    let (name, _) = rest.split_once('}')?;
    (name.contains('.') && !name.contains(';')).then_some(name)
}

/// Runs `expr` over the frame index, and over what is added to it while the capture grows.
async fn scan_locally(
    c: Arc<Capture>,
    expr: filter::Expr,
    cancel: Arc<AtomicBool>,
    tx: async_channel::Sender<FilterEvent>,
    executor: gpui::BackgroundExecutor,
) {
    let by_iface = expr.uses_interface();
    let mut at = 0;
    let mut matched = 0;
    let error = loop {
        // In this order: what was added before the end is still looked at.
        let growing = c.is_indexing();
        // A file's interfaces are known once it is read.
        if !(growing && by_iface && c.interface(0).is_none()) {
            let mut rows = Vec::new();
            let r = c.scan_entries(at, |i, e| {
                if i.is_multiple_of(4096) {
                    let _ = tx.try_send(FilterEvent::Matches(std::mem::take(&mut rows)));
                    let _ = tx.try_send(FilterEvent::Progress {
                        scanned_to: i,
                        caught_up: false,
                    });
                    if cancel.load(Ordering::Relaxed) {
                        return false;
                    }
                }
                let iface = if by_iface { c.interface_id(e) } else { None };
                if filter::eval(&expr, i + 1, e, iface) {
                    rows.push(i);
                    matched += 1;
                }
                true
            });
            match r {
                Ok(to) => at = to,
                Err(e) => break Some(e.to_string()),
            }
            let _ = tx.try_send(FilterEvent::Matches(rows));
            let _ = tx.try_send(FilterEvent::Progress {
                scanned_to: at,
                caught_up: growing,
            });
        }
        if !growing || cancel.load(Ordering::Relaxed) {
            break None;
        }
        executor.timer(Duration::from_millis(200)).await;
    };
    let _ = tx.try_send(FilterEvent::Done {
        scanned_to: at,
        matched,
        cancelled: cancel.load(Ordering::Relaxed),
        one_pass: false,
        error,
    });
}

/// What [`Shell::keep_related`] asked with.
#[derive(Clone, Copy, PartialEq)]
struct AboutState {
    frame: u64,
    incarnation: u64,
    reached: bool,
    done: bool,
    /// Packets dissected; more of them may belong to the conversation.
    rows: u64,
}

struct Autocomplete {
    items: Vec<Completion>,
    /// The one picked with the arrow keys: Enter takes it, and applies the filter otherwise.
    sel: Option<usize>,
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

    find: find::Find,
    /// Marks the worker hasn't been told of.
    marks_due: bool,
    /// The stream being followed.
    streaming: Option<stream::Following>,
    statistics: Option<statistics::Statistics>,
    sessions: Option<sessions::SessionsPane>,
    /// A step along a conversation under way.
    stepping: Option<(u64, Task<()>)>,

    filter: Entity<InputState>,
    check: Check,
    look: Look,
    note: Option<Note>,
    /// The filter being run for the user.
    job: Option<FilterJob>,
    /// The applied filter, going on as packets arrive or being run again.
    follow: Option<FilterJob>,
    /// Applied before the dissection could start, and the note that says so.
    queued: Option<(Filter, u64)>,
    applied: Option<Applied>,
    /// The worker and its progress (see [`Shell::details_state`]) that couldn't give the
    /// selected packet's details.
    details_failed: Option<(u64, bool)>,
    /// The packet whose conversation was last asked for, and what the worker knew then.
    about_state: Option<AboutState>,
    /// A question about it is on its way; and when the last one was asked.
    asking: bool,
    asked_at: Instant,
    ac: Option<Autocomplete>,
    /// libwireshark's verdict on the filter text it was asked about.
    wcheck: Option<(String, FilterCheck)>,
    /// Plainer words for its error: (filter text, message, where).
    explained: Option<(String, String, (usize, usize))>,
    _wcheck_task: Option<Task<()>>,
    /// Every protocol and field the worker knows, sorted, for autocomplete.
    wfields: Option<Arc<Vec<packetide_engine::Field>>>,
    _wfields_task: Option<Task<()>>,
    /// The options changed during a live capture.
    redissect_due: bool,

    recents: Vec<Recent>,
    dumpcap: Option<PathBuf>,
    ifaces: Ifaces,
    last_iface: Option<usize>,
    /// Why the last file or capture didn't open, and whether it was a capture.
    open_error: Option<(SharedString, bool)>,
    /// The packet to select again once a reloaded file has got to it.
    reselect: Option<u64>,
    menu: Option<menus::OpenMenu>,
    context: Option<context::ContextMenu>,
    /// Alt went down and nothing else has happened since.
    alt_alone: bool,
    /// The modifier keys held now.
    modifiers: Modifiers,
    /// Traffic on each interface, by dumpcap's name; collected while the start page is open.
    rates: HashMap<String, Rate>,
    stats: Option<(DumpcapStats, Task<()>)>,

    pending_error: Option<(String, bool)>,
    pending_toast: Option<PathBuf>,
    /// What libwireshark warned about while reading this capture, and what is still to be
    /// shown of it. The same warning isn't shown for every file: most are about the profile.
    notices: Vec<String>,
    /// A file to read again once it is complete.
    pending_reload: Option<std::sync::Weak<Capture>>,
    pending_notices: Vec<String>,
    /// The capture may not fit in memory: to ask about, once.
    pending_forecast: Option<packetide_engine::Forecast>,
    forecast_told: bool,
    /// The analysis went over to Bounded-RAM mode by itself: to say, once.
    pending_ran_out: bool,
    ran_out_told: bool,
    told: HashSet<String>,
    /// dumpcap is being started for this capture.
    starting: Option<u64>,
    /// Npcap refused the capture (admin-only mode): offer to restart elevated on this interface.
    pending_elevate: Option<String>,
    /// Interface to start capturing on once dumpcap has listed interfaces (`--capture`).
    capture_on_ready: Option<String>,

    wake: async_channel::Sender<()>,
    _tasks: Vec<Task<()>>,
    _subs: Vec<Subscription>,
}

/// Notifications about memory: a new one takes the place of the one before.
struct MemoryNote;

impl Shell {
    pub fn new(window: &mut Window, cx: &mut Context<Self>) -> Self {
        let table = cx.new(PacketTable::new);
        let details = cx.new(DetailTree::new);
        let hex = cx.new(HexView::new);
        let filter =
            cx.new(|cx| InputState::new(window, cx).placeholder("Apply a display filter…"));

        let find = find::Find::new(window, cx);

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
            // Alt+Tab: the other window gets the rest of the keys.
            cx.observe_window_activation(window, |this, _, _| {
                this.alt_alone = false;
                this.modifiers = Modifiers::default();
            }),
            cx.subscribe_in(
                &details,
                window,
                |this, _, ev: &DetailEvent, window, cx| match ev {
                    DetailEvent::Menu(m) => this.open_field_menu(m.clone(), window, cx),
                    DetailEvent::Marks { picked, hovered } => {
                        let (picked, hovered) = (*picked, *hovered);
                        this.hex
                            .update(cx, |x, cx| x.set_marks(picked, hovered, cx));
                        cx.notify();
                    }
                    DetailEvent::Problem(why) => {
                        window.push_notification(Notification::warning(why.clone()), cx)
                    }
                },
            ),
            cx.subscribe_in(
                &hex,
                window,
                |this, _, ev: &HexEvent, window, cx| match *ev {
                    HexEvent::Menu(at) => this.open_bytes_menu(at, window, cx),
                    HexEvent::Byte(source, at) => {
                        this.details.update(cx, |d, cx| d.pick_byte(source, at, cx))
                    }
                },
            ),
            cx.subscribe_in(
                &table,
                window,
                |this, _, ev: &TableEvent, window, cx| match ev {
                    TableEvent::Selected(f) => this.on_select(*f, cx),
                    TableEvent::Menu { col, at } => this.open_cell_menu(*col, *at, window, cx),
                    TableEvent::TitleMenu { col, at } => {
                        this.open_title_menu(*col, *at, window, cx)
                    }
                    TableEvent::CantSort(why) => {
                        window.push_notification(Notification::warning(why.clone()), cx)
                    }
                },
            ),
            cx.subscribe_in(
                &find.input,
                window,
                |this, _, ev: &InputEvent, window, cx| {
                    if let InputEvent::PressEnter { shift, .. } = ev {
                        this.find_go(*shift, window, cx)
                    }
                },
            ),
            cx.subscribe_in(
                &filter,
                window,
                |this, input, ev: &InputEvent, window, cx| match ev {
                    InputEvent::Change => {
                        let text = input.read(cx).value().to_string();
                        this.on_filter_change(&text, cx);
                    }
                    // Enter on a picked suggestion is AcceptSuggestion.
                    InputEvent::PressEnter { .. } => this.apply_filter(window, cx),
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
            find,
            marks_due: false,
            streaming: None,
            statistics: None,
            sessions: None,
            stepping: None,
            filter,
            check: Check::Empty,
            look: Look::Empty,
            note: None,
            job: None,
            follow: None,
            queued: None,
            applied: None,
            details_failed: None,
            about_state: None,
            asking: false,
            asked_at: Instant::now(),
            ac: None,
            wcheck: None,
            explained: None,
            _wcheck_task: None,
            wfields: None,
            _wfields_task: None,
            redissect_due: false,
            recents: recents::load(),
            ifaces: if dumpcap.is_some() {
                Ifaces::Loading
            } else {
                Ifaces::Unavailable("dumpcap was not found. Install Wireshark (with Npcap on Windows) to capture live traffic.".into())
            },
            dumpcap,
            last_iface: None,
            open_error: None,
            reselect: None,
            menu: None,
            context: None,
            alt_alone: false,
            modifiers: Modifiers::default(),
            rates: HashMap::new(),
            stats: None,
            pending_error: None,
            pending_toast: None,
            notices: Vec::new(),
            pending_reload: None,
            pending_notices: Vec::new(),
            pending_forecast: None,
            forecast_told: false,
            pending_ran_out: false,
            ran_out_told: false,
            told: HashSet::new(),
            starting: None,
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
                self.filter.update(cx, |f, cx| f.set_value("", window, cx));
                self.check = Check::Empty;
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
        self.follow = None;
        self.find.reset();
        self.marks_due = false;
        self.streaming = None;
        self.statistics = None;
        self.sessions = None;
        self.stepping = None;
        self.queued = None;
        self.ac = None;
        self.reselect = None;
        self.details_failed = None;
        self.about_state = None;
        self.context = None;
        self.notices.clear();
        self.pending_notices.clear();
        self.pending_forecast = None;
        self.forecast_told = false;
        self.pending_ran_out = false;
        self.ran_out_told = false;
        self.wcheck = None;
        self._wcheck_task = None;
        self.note = None;
        self.applied = None;
        self.load_time = None;
        self.history = History::default();
        self.redissect_due = false;
        self.table.update(cx, |t, _| {
            let mut s = t.state.borrow_mut();
            s.capture = None;
            s.rows = None;
            s.marked = Default::default();
            s.selected = None;
            s.related = None;
            s.scroll_y = 0.0;
            s.live = false;
            s.follow_tail = false;
            s.unseen_from = None;
        });
        self.details
            .update(cx, |d, cx| d.set_selected(None, None, cx));
        self.hex.update(cx, |h, cx| h.set_bytes(None, cx));
    }

    /// The capture is running.
    fn capturing(&self) -> bool {
        self.capture
            .as_ref()
            .is_some_and(|c| c.live.is_some() && c.is_indexing())
    }

    /// The filter the user applied last, whether or not it has a result yet.
    fn wanted_filter(&self) -> Option<Filter> {
        let job = self.job.as_ref().map(|j| &j.filter);
        let queued = self.queued.as_ref().map(|(f, _)| f);
        job.or(queued)
            .or(self.applied.as_ref().map(|a| &a.filter))
            .cloned()
    }

    fn open_path(&mut self, path: PathBuf, window: &mut Window, cx: &mut Context<Self>) {
        if !self.capturing() {
            return self.open_now(path, window, cx);
        }
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        // A file that can't be opened must not cost the capture.
        if let Err(e) = std::fs::File::open(&path) {
            window.push_notification(Notification::error(open_failure(&name, &e)), cx);
            return;
        }
        let this = cx.entity().downgrade();
        window.open_dialog(cx, move |dialog, _, _| {
            let (this, path) = (this.clone(), path.clone());
            let go = std::rc::Rc::new(move |window: &mut Window, cx: &mut App| {
                window.close_dialog(cx);
                let _ = this.update(cx, |s, cx| s.open_now(path.clone(), window, cx));
            });
            let go2 = go.clone();
            tide_dialog(dialog, "Stop capturing?")
                .w(px(420.0))
                .child(div().text_color(palette().secondary).child(format!(
                    "Opening {name} stops the running capture. Its packets stay under Recent files."
                )))
                .on_ok(move |_, window, cx| {
                    go2(window, cx);
                    false
                })
                .footer(
                    dialog_buttons().child(cancel_button()).child(
                        Button::new("stop-open")
                            .label("Stop and open")
                            .primary()
                            .on_click(move |_, window, cx| go(window, cx)),
                    ),
                )
        });
    }

    fn open_now(&mut self, path: PathBuf, window: &mut Window, cx: &mut Context<Self>) {
        // A capture still starting gives way.
        self.starting = None;
        // Opening the open file again: its cache must be free first, or the new engine would
        // have to dissect the file from scratch. Whatever happens next, this capture goes.
        if let Some(c) = &self.capture
            && std::fs::canonicalize(&path).is_ok_and(|p| crate::model::plain_path(p) == c.path)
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
                self.show_open_error(open_failure(&name, &e), false, window, cx);
            }
        }
    }

    fn show_open_error(
        &mut self,
        msg: String,
        live: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.open_error = Some((msg.into(), live));
        self.go_to(Screen::Welcome, window, cx);
        cx.notify();
    }

    fn attach(&mut self, c: Arc<Capture>, live: bool, window: &mut Window, cx: &mut Context<Self>) {
        // As in Wireshark the filter goes on to the next file, and a reloaded one keeps its
        // selection.
        let filter = self.wanted_filter();
        let same = self.capture.as_ref().is_some_and(|old| old.path == c.path);
        let selected = self.table.read(cx).state.borrow().selected;
        self.keep_live_recent();
        self.reset_analyzer(cx);
        self.reselect = selected.filter(|_| same);
        self.opened_at = Instant::now();
        self.table.update(cx, |t, _| {
            let mut s = t.state.borrow_mut();
            s.capture = Some(c.clone());
            s.live = live;
            s.follow_tail = live;
            s.reset_columns();
        });
        self.capture = Some(c);
        if let Some(f) = filter {
            let selected = f.selected.filter(|_| same);
            self.run_filter(Filter { selected, ..f }, cx);
        }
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
            self.restore_selection(c, cx);
            self.keep_marks(cx);
            self.keep_filter_current(c, cx);
            self.keep_related(cx);
            cx.notify();
        }
    }

    fn restore_selection(&mut self, c: &Capture, cx: &mut Context<Self>) {
        let Some(f) = self
            .reselect
            .take_if(|f| *f < c.frame_count() || !c.is_indexing())
        else {
            return;
        };
        let ok = self.table.update(cx, |t, _| {
            let mut s = t.state.borrow_mut();
            // The filter may have hidden it, or the user picked another.
            s.rows.is_none() && s.selected.is_none() && s.go_to_frame(f)
        });
        if ok {
            self.on_select(Some(f), cx);
        }
    }

    /// A capture that has packets is a recent file from when it ends, or is left.
    fn keep_live_recent(&mut self) {
        if let Some(c) = &self.capture
            && c.live.is_some()
            && c.frame_count() > 0
        {
            c.stop_live();
            let size = std::fs::metadata(&c.path).map_or(0, |m| m.len());
            recents::touch(&mut self.recents, &c.path, size, c.frame_count());
            recents::save(&self.recents);
        }
    }

    fn check_loaded(&mut self, c: &Capture) {
        let done = !c.is_indexing() && !c.dissection().is_some_and(|d| d.is_running());
        if done && self.load_time.is_none() {
            self.load_time = Some(self.opened_at.elapsed());
        }
    }

    /// Another program is still writing the file: reads it again once it has been left alone
    /// for a while.
    fn reload_when_complete(&mut self, c: &Arc<Capture>) {
        self.say(
            NoteKind::Warn,
            "Another program is still writing this file. It is read again once it is complete.",
        );
        self.pending_reload = Some(Arc::downgrade(c));
    }

    fn watch_for_completion(
        &mut self,
        c: std::sync::Weak<Capture>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        const QUIET: u32 = 3;
        cx.spawn_in(window, async move |this, cx| {
            let (mut last, mut quiet) = (None, 0);
            while quiet < QUIET {
                cx.background_executor().timer(Duration::from_secs(1)).await;
                let Some(path) = c.upgrade().map(|c| c.path.clone()) else {
                    return;
                };
                let m = cx.background_spawn(async move { std::fs::metadata(path) });
                let now = m.await.ok().map(|m| (m.len(), m.modified().ok()));
                quiet = if now.is_some() && now == last {
                    quiet + 1
                } else {
                    0
                };
                last = now;
            }
            let _ = this.update_in(cx, |this, window, cx| {
                let Some(c) = c.upgrade() else { return };
                if this.capture.as_ref().is_some_and(|n| Arc::ptr_eq(n, &c)) {
                    this.open_now(c.path.clone(), window, cx);
                }
            });
        })
        .detach();
    }

    /// Collects what libwireshark has warned about.
    fn hear_notices(&mut self, c: &Capture) {
        let Some(d) = c.dissection() else { return };
        for n in d.engine.take_notices() {
            if self.told.insert(n.clone()) {
                self.pending_notices.push(n.clone());
            }
            self.notices.push(n);
        }
        if let Some(f) = d.engine.memory_forecast()
            && !std::mem::replace(&mut self.forecast_told, true)
        {
            self.pending_forecast = Some(f);
        }
        if d.engine.ran_out_of_memory() && !std::mem::replace(&mut self.ran_out_told, true) {
            self.pending_forecast = None;
            self.pending_ran_out = true;
        }
    }

    fn on_wake(&mut self, cx: &mut Context<Self>) {
        let Some(c) = self.capture.clone() else {
            return;
        };
        self.hear_notices(&c);
        self.check_loaded(&c);
        self.restore_selection(&c, cx);
        if !c.is_indexing() {
            let state = std::mem::replace(&mut *c.state.lock().unwrap(), OpenState::Cancelled);
            match state {
                OpenState::Ready { .. } => {
                    // With the worker, the status bar has its word on a damaged file.
                    if let Some(why) = c.damage.lock().unwrap().clone()
                        && c.dissection().is_none()
                    {
                        self.say(
                            NoteKind::Warn,
                            format!(
                                "The file is damaged: {why}. The packets before that are shown."
                            ),
                        );
                    }
                    if c.live.is_some() {
                        self.keep_live_recent();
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
                        self.pending_error = Some((msg, c.live.is_some()));
                    } else {
                        self.keep_live_recent();
                        self.say(
                            NoteKind::Error,
                            format!(
                                "Stopped early: {}. The packets read so far are shown.",
                                msg.trim_end_matches('.')
                            ),
                        );
                    }
                }
                OpenState::Changed => self.reload_when_complete(&c),
                OpenState::Cancelled | OpenState::Indexing => {}
            }
        }
        // A provisional tree (from the peek worker) is replaced by the real one once the
        // stateful worker has caught up.
        // Details that couldn't be had are asked for again once the worker is another one or
        // has got to the packet.
        let sel = self.table.read(cx).state.borrow().selected;
        let state = self.details_state(sel);
        if self.details_failed.is_none() && self.details.read(cx).has_error() {
            self.details_failed = state;
        }
        let provisional =
            self.details.read(cx).is_provisional() && c.dissection().is_some_and(|d| !d.is_busy());
        let retry = self.details_failed.is_some() && self.details_failed != state;
        if provisional || retry {
            self.on_select(sel, cx);
        }
        self.keep_marks(cx);
        self.keep_filter_current(&c, cx);
        self.keep_related(cx);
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
        let memory = settings::get().memory != s.memory;
        let time = settings::get().time != s.time;
        settings::set(s);
        if memory && let Some(d) = self.dissection() {
            d.engine.set_memory(s.memory.into());
        }
        if theme {
            theme::apply(cx);
        }
        if time {
            self.table.read(cx).state.borrow_mut().time_changed();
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
        let table = self.table.read(cx).focus.clone();
        let other = match (&self.statistics, &self.streaming, &self.sessions) {
            (Some(s), ..) => Some(s.view.read(cx).focus.clone()),
            (_, Some(s), _) => Some(s.view.read(cx).focus.clone()),
            (.., Some(s)) => Some(s.view.read(cx).focus.clone()),
            _ => None,
        };
        let panes = match other {
            Some(other) => vec![table, other],
            None => vec![
                table,
                self.details.read(cx).focus.clone(),
                self.hex.read(cx).focus.clone(),
            ],
        };
        let next = match panes.iter().position(|p| p.is_focused(window)) {
            Some(i) => (i as isize + by).rem_euclid(panes.len() as isize) as usize,
            None if by > 0 => 0,
            None => panes.len() - 1,
        };
        window.focus(&panes[next], cx);
        self.repaint_panes(cx);
    }

    // ---------------------------------------------------------------- selection

    /// Which worker answers for packet `f`, and whether it has got to it.
    fn details_state(&self, f: Option<u64>) -> Option<(u64, bool)> {
        let d = self.dissection()?;
        Some((d.engine.incarnation(), d.engine.reached(f?)))
    }

    /// The details say when the previous *displayed* packet was: another filter, other
    /// details.
    fn refresh_details(&mut self, cx: &mut Context<Self>) {
        if self
            .details
            .read(cx)
            .has_field("frame.time_delta_displayed")
        {
            let sel = self.table.read(cx).state.borrow().selected;
            self.on_select(sel, cx);
        }
    }

    /// Asks what the selected packet belongs to, for the marks in the packet list: once it is
    /// dissected, and again as more of the capture is known (a reply may come later).
    fn keep_related(&mut self, cx: &mut Context<Self>) {
        let sel = self.table.read(cx).state.borrow().selected;
        let now = sel.zip(self.dissection()).map(|(f, d)| {
            let e = &d.engine;
            AboutState {
                frame: f,
                incarnation: e.incarnation(),
                reached: e.reached(f),
                done: e.session_done(),
                rows: if e.session_done() { 0 } else { e.rows() },
            }
        });
        if now == self.about_state {
            return;
        }
        // Only the count is another one: no hurry.
        let same = |a: &AboutState, b: &AboutState| {
            AboutState { rows: 0, ..*a } == AboutState { rows: 0, ..*b }
        };
        if let (Some(a), Some(b)) = (&now, &self.about_state)
            && same(a, b)
            && (self.asking || self.asked_at.elapsed() < Duration::from_millis(500))
        {
            return;
        }
        self.about_state = now;
        let (Some(asked), Some(d)) = (now, self.dissection()) else {
            self.table.read(cx).state.borrow_mut().related = None;
            return;
        };
        if !asked.reached {
            return;
        }
        let f = asked.frame;
        self.asking = true;
        self.asked_at = Instant::now();
        cx.spawn(async move |this, cx| {
            let r = cx
                .background_spawn(async move { d.engine.about(f, None, Duration::from_secs(60)) })
                .await;
            let _ = this.update(cx, |this, cx| {
                if this.about_state.as_ref().is_some_and(|n| same(n, &asked)) {
                    this.asking = false;
                    this.table.update(cx, |t, cx| {
                        t.state.borrow_mut().related = r.ok().map(|a| Related::new(f, a));
                        cx.notify();
                    });
                }
            });
        })
        .detach();
    }

    fn on_select(&mut self, frame: Option<u64>, cx: &mut Context<Self>) {
        self.details_failed = None;
        self.keep_related(cx);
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
            peek: c.peek_offset(&e),
        };
        let peek = sel.peek;
        let state = self.details_state(frame);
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
            let r = cx
                .background_spawn(async move { d.engine.bytes(f, peek, Duration::from_secs(60)) })
                .await;
            let Ok(b) = r else {
                let _ = this.update(cx, |this, cx| {
                    this.details_failed = state;
                    this.hex.update(cx, |h, cx| {
                        if h.is_loading() {
                            h.set_bytes(None, cx)
                        }
                    })
                });
                return;
            };
            let sources: Vec<_> = b
                .sources
                .into_iter()
                .map(|s| HexSource {
                    name: s.name,
                    data: Arc::new(s.data),
                })
                .collect();
            let _ = this.update(cx, |this, cx| {
                this.hex.update(cx, |h, cx| {
                    // No sources: the raw bytes, if there are any, are all there is.
                    if !sources.is_empty() || h.is_loading() {
                        h.set_sources(sources, cx)
                    }
                });
                cx.notify();
            });
        }));
        cx.notify();
    }

    // ---------------------------------------------------------------- filter

    /// How the bar looks for `text`; None while libwireshark is still checking it.
    fn filter_look(&self, text: &str) -> Option<Look> {
        if self.applied.as_ref().is_some_and(|a| a.filter.text == text) && self.job.is_none() {
            return Some(Look::Applied);
        }
        if self.check == Check::Empty {
            return Some(Look::Empty);
        }
        if self.filter_engine().is_none() && !self.engine_pending() {
            return Some(match &self.check {
                Check::Valid(_) => Look::Valid,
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
        if self.check == Check::Empty {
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

    /// The dissection, if it can run filters. libwireshark then decides what they mean; the
    /// few fields this process knows are for doing without it.
    fn filter_engine(&self) -> Option<Arc<Dissection>> {
        self.dissection().filter(|d| {
            !matches!(d.state(), packetide_engine::Pass1State::Failed(_)) || d.engine.session_done()
        })
    }

    fn engine_pending(&self) -> bool {
        self.capture
            .as_ref()
            .is_some_and(|c| c.dissection_pending())
    }

    fn on_filter_change(&mut self, text: &str, cx: &mut Context<Self>) {
        self.check = filter::check(text);
        // Messages describe the last Apply; editing clears them.
        self.note = None;
        self.check_with_engine(text, cx);
        self.ensure_fields(cx);
        let items = self.completions(text, cx);
        // Empty while the field list is on its way: it is filled then, if still wanted.
        self.ac = if items.is_empty() && (self.wfields.is_some() || self._wfields_task.is_none()) {
            None
        } else {
            let gen_ = match &self.ac {
                Some(a) => a.gen_,
                None => self.next_gen(),
            };
            Some(Autocomplete {
                items,
                sel: None,
                gen_,
            })
        };
        cx.notify();
    }

    /// Asks libwireshark about `text`, unless it has said already.
    fn check_with_engine(&mut self, text: &str, cx: &mut Context<Self>) {
        if let Some(d) = self.filter_engine()
            && self.check != Check::Empty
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
                let _ = this.update(cx, |this, cx| match r {
                    Ok(c) => {
                        this.wcheck = Some((t, c));
                        this.explain_error();
                        cx.notify();
                    }
                    // To be asked again.
                    Err(_) => this._wcheck_task = None,
                });
            }));
        }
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
                let Ok(f) = r else {
                    // To be asked again when more is typed.
                    this._wfields_task = None;
                    this.ac.take_if(|ac| ac.items.is_empty());
                    return;
                };
                this.wfields = Some(f);
                this.explain_error();
                let text = this.filter.read(cx).value().to_string();
                let items = this.completions(&text, cx);
                if let Some(ac) = &mut this.ac {
                    ac.items = items;
                    ac.sel = None;
                }
                this.ac.take_if(|ac| ac.items.is_empty());
                cx.notify();
            });
        }));
    }

    /// Fields that start with what is typed up to the cursor.
    fn completions(&self, text: &str, cx: &App) -> Vec<Completion> {
        let cursor = self.filter.read(cx).cursor();
        let Some(at) = filter::field_at(text, cursor) else {
            return vec![];
        };
        let word = &text[at.start..cursor];
        let local = |n: &str| filter::FIELDS.iter().any(|(f, _, run)| *run && *f == n);
        if let Some(all) = &self.wfields {
            // In any case: some names have capitals ("diameter.Origin-Host").
            let typed = |n: &str| {
                n.get(..word.len())
                    .is_some_and(|s| s.eq_ignore_ascii_case(word))
            };
            let mut hits: Vec<&packetide_engine::Field> = all
                .iter()
                .filter(|f| typed(&f.abbrev) && f.abbrev != word)
                .take(400)
                .collect();
            // Those written as typed first, then shallow names: "tcp.port" before
            // "tcp.analysis.ack_rtt".
            hits.sort_by_key(|f| (!f.abbrev.starts_with(word), f.abbrev.matches('.').count()));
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
        let cursor = self.filter.read(cx).cursor();
        let (Some(at), Some((field, ..))) = (
            filter::field_at(&text, cursor),
            ac.items.get(ac.sel.unwrap_or(0)),
        ) else {
            return;
        };
        let rest = &text[at.end..];
        let gap = if rest.starts_with([' ', ')', '}', ',']) {
            ""
        } else {
            " "
        };
        let new = format!("{}{field}{gap}{rest}", &text[..at.start]);
        let caret = at.start + field.len() + gap.len();
        self.filter.update(cx, |f, cx| {
            f.set_value(new.clone(), window, cx);
            f.set_selected_range(caret..caret, cx);
        });
        self.on_filter_change(&new, cx);
        self.ac = None;
    }

    fn on_filter_key(&mut self, ev: &KeyDownEvent, cx: &mut Context<Self>) {
        let key = ev.keystroke.key.as_str();
        if let Some(ac) = self.ac.as_mut().filter(|ac| !ac.items.is_empty()) {
            match key {
                "down" => ac.sel = Some(ac.sel.map_or(0, |i| (i + 1) % ac.items.len())),
                "up" => {
                    let n = ac.items.len();
                    ac.sel = Some(ac.sel.map_or(n - 1, |i| (i + n - 1) % n));
                }
                "escape" => self.ac = None,
                _ => return,
            }
            cx.stop_propagation();
            cx.notify();
            return;
        }
        if key == "escape" {
            self.ac = None;
            cx.stop_propagation();
            self.cancel_filter(cx);
        }
    }

    /// Esc while a filter runs or waits: back to the previous view at once (0 ms).
    fn cancel_filter(&mut self, cx: &mut Context<Self>) {
        let mut waited = self.queued.take().map(|(_, gen_)| gen_);
        if let Some(job) = self.job.take() {
            waited = waited.or(job.wait_gen);
            self.drop_job(job, cx);
        } else if waited.is_none() {
            return;
        }
        if waited.is_some() && self.note.as_ref().map(|n| n.gen_) == waited {
            self.note = None;
        }
        // Its predecessor stopped following new packets when this one took over.
        if let Some(c) = self.capture.clone() {
            self.keep_filter_current(&c, cx);
        }
        cx.notify();
    }

    /// Stops `job` and takes back what it showed.
    fn drop_job(&mut self, job: FilterJob, cx: &mut Context<Self>) {
        job.cancel.store(true, Ordering::Relaxed);
        if let Some((d, req)) = &job.engine {
            d.engine.cancel_filter(*req);
        }
        // Matches that streamed in are not a result: back to what was applied before.
        if let Some((rows, scroll)) = job.before {
            self.table.update(cx, |t, cx| {
                let mut s = t.state.borrow_mut();
                s.set_rows(rows);
                let back = scroll - s.scroll_y;
                s.scroll_by(back);
                cx.notify();
            });
        }
    }

    fn apply_filter(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let text = self.filter.read(cx).value().to_string();
        self.ac = None;
        if filter::check(&text) == Check::Empty {
            self.clear_filter(window, cx);
        } else if self.capture.is_some() {
            self.cancel_filter(cx);
            self.note = None;
            let selected = self.table.read(cx).state.borrow().selected;
            self.run_filter(Filter { text, selected }, cx);
        }
        cx.notify();
    }

    /// Applies `f` for the user.
    fn run_filter(&mut self, f: Filter, cx: &mut Context<Self>) {
        if self.engine_pending() {
            let gen_ = self.say(
                NoteKind::Info,
                "The filter is applied when the first packets arrive.",
            );
            self.queued = Some((f, gen_));
            return;
        }
        if let Some(d) = self.filter_engine() {
            // The bar already says what is wrong.
            if !matches!(&self.wcheck, Some((t, FilterCheck::Invalid { .. })) if *t == f.text) {
                if f.selected.is_none()
                    && let Some(field) = referenced_field(&f.text)
                {
                    let text = format!(
                        "`${{{field}}}` is the value in the selected packet. Select one, then apply the filter again."
                    );
                    self.say(NoteKind::Warn, text);
                }
                self.start_filter(f, Some(d), None, false, cx);
            }
            return;
        }
        match filter::check(&f.text) {
            Check::Empty => {}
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
            Check::Valid(expr) => self.start_filter(f, None, Some(expr), false, cx),
        }
    }

    /// Runs the applied filter again if its result is out of date (the capture has ended, or
    /// the worker is a new one), and a queued one once it can run.
    fn keep_filter_current(&mut self, c: &Arc<Capture>, cx: &mut Context<Self>) {
        if let Some((f, note)) = self.queued.take_if(|_| !c.dissection_pending()) {
            if self.note.as_ref().is_some_and(|n| n.gen_ == note) {
                self.note = None;
            }
            self.run_filter(f, cx);
        }
        if self.wcheck.is_none() && self._wcheck_task.is_none() {
            // Typed before there was a worker to ask.
            let text = self.filter.read(cx).value().to_string();
            self.check_with_engine(&text, cx);
        }
        if self.job.is_some() || self.follow.is_some() {
            return;
        }
        let Some(a) = &self.applied else { return };
        let engine = self.filter_engine();
        let now = engine.as_ref().map(|d| d.engine.incarnation());
        if a.settled && a.by == now {
            return;
        }
        let f = a.filter.clone();
        match (engine, filter::check(&f.text)) {
            (Some(d), _) => self.start_filter(f, Some(d), None, true, cx),
            (None, Check::Valid(expr)) if a.by.is_none() => {
                self.start_filter(f, None, Some(expr), true, cx)
            }
            _ => {}
        }
    }

    /// Runs `f` in the worker, or without one (`expr`) over the frame index. Matches show as
    /// they come in once the grace period has passed. While the capture still grows, the run
    /// goes on after it has caught up. A `quiet` run renews the applied filter's result.
    ///
    /// The worker filters a file only once all of it is dissected (as Wireshark does), so
    /// until then a note says what the wait is for.
    fn start_filter(
        &mut self,
        f: Filter,
        engine: Option<Arc<Dissection>>,
        expr: Option<filter::Expr>,
        quiet: bool,
        cx: &mut Context<Self>,
    ) {
        let Some(c) = self.capture.clone() else {
            return;
        };
        // One run at a time; `applied` remembers that its follower was stopped.
        if let Some(old) = self.follow.take() {
            self.drop_job(old, cx);
            if let Some(a) = &mut self.applied {
                a.settled = false;
            }
        }
        if let Some(a) = self.applied.as_mut().filter(|_| quiet) {
            a.settled = true;
            a.by = engine.as_ref().map(|d| d.engine.incarnation());
        }
        let mut wait_gen = None;
        if !quiet
            && self.note.is_none()
            && engine
                .as_ref()
                .is_some_and(|d| d.is_busy() && !d.engine.is_live())
        {
            wait_gen = Some(self.say(
                NoteKind::Info,
                "Filtering starts once every packet is dissected; a packet can match because of packets after it.",
            ));
        }
        let gen_ = self.next_gen();
        let scanned = Arc::new(AtomicU64::new(0));
        let cancel = Arc::new(AtomicBool::new(false));
        let (tx, rx) = async_channel::unbounded::<FilterEvent>();
        let engine = match (engine, expr) {
            (Some(d), _) => {
                let selected = f.selected.filter(|_| f.text.contains("${"));
                let req = d.engine.apply_filter(&f.text, 0, selected, move |ev| {
                    let _ = tx.try_send(ev);
                });
                Some((d, req))
            }
            (None, Some(expr)) => {
                let (cancel, timer) = (cancel.clone(), cx.background_executor().clone());
                cx.background_spawn(scan_locally(c, expr, cancel, tx, timer))
                    .detach();
                None
            }
            (None, None) => return,
        };
        let progress = scanned.clone();
        let task = cx.spawn(async move |this, cx| {
            // Matches not in the packet list yet.
            let mut rows: Vec<u64> = Vec::new();
            let mut shown_at: Option<Instant> = None;
            let mut grace = std::pin::pin!(cx.background_executor().timer(LOADING_GRACE));
            let mut slow = false;
            let mut caught_up = false;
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
                    Some(FilterEvent::Matches(m)) => rows.extend(m),
                    Some(FilterEvent::Progress {
                        scanned_to,
                        caught_up: all,
                    }) => {
                        progress.store(scanned_to, Ordering::Relaxed);
                        caught_up |= all;
                        // A slow filter shows what it has found so far, a few times a second.
                        let due = slow
                            && shown_at.is_none_or(|t| t.elapsed() > Duration::from_millis(250));
                        if (due && !rows.is_empty()) || caught_up {
                            shown_at = Some(Instant::now());
                            let more = std::mem::take(&mut rows);
                            let r = this.update(cx, |this, cx| {
                                this.show_matches(gen_, more, caught_up, cx)
                            });
                            // A quiet run holds them back until it has all.
                            if let Ok(Some(back)) = r {
                                rows = back;
                            }
                        }
                    }
                    Some(FilterEvent::Done {
                        cancelled,
                        one_pass,
                        error,
                        ..
                    }) => {
                        let out = match (cancelled, error) {
                            (true, _) => None,
                            (_, Some(e)) => Some(Err(e)),
                            _ => Some(Ok(rows)),
                        };
                        let _ =
                            this.update(cx, |this, cx| this.finish_filter(gen_, out, one_pass, cx));
                        break;
                    }
                    None => {
                        let e = Some(Err("the dissection engine stopped".into()));
                        let _ = this.update(cx, |this, cx| this.finish_filter(gen_, e, false, cx));
                        break;
                    }
                }
            }
        });
        let job = FilterJob {
            gen_,
            filter: f,
            quiet,
            shown: false,
            wait_gen,
            cancel,
            scanned,
            engine,
            slow: false,
            before: None,
            _task: task,
        };
        if quiet {
            self.follow = Some(job);
        } else {
            self.job = Some(job);
        }
    }

    /// The filter outlived the grace period: its progress shows from now on.
    fn filter_is_slow(&mut self, gen_: u64, cx: &mut Context<Self>) {
        if let Some(j) = self.job.as_mut().filter(|j| j.gen_ == gen_) {
            j.slow = true;
            cx.notify();
        }
    }

    /// Adds matches of run `gen_` to the packet list. `caught_up`: every packet so far was
    /// checked, so this is the filter's result until more arrive. Gives the matches back if
    /// they aren't to be shown yet.
    fn show_matches(
        &mut self,
        gen_: u64,
        more: Vec<u64>,
        caught_up: bool,
        cx: &mut Context<Self>,
    ) -> Option<Vec<u64>> {
        let running = self.job.as_ref().is_some_and(|j| j.gen_ == gen_);
        let job = if running {
            &mut self.job
        } else {
            &mut self.follow
        };
        let job = job.as_mut().filter(|j| j.gen_ == gen_)?;
        if job.quiet && !job.shown && !caught_up {
            return Some(more);
        }
        let first = !std::mem::replace(&mut job.shown, true);
        let quiet = job.quiet;
        let settle = running && caught_up;
        let before = self.table.update(cx, |t, cx| {
            cx.notify();
            let mut s = t.state.borrow_mut();
            let mut before = None;
            match (first, quiet) {
                (false, _) => s.extend_rows(more),
                (true, true) => s.refresh_rows(more),
                (true, false) => {
                    before = Some((s.rows.clone(), s.scroll_y));
                    s.begin_rows(more);
                }
            }
            if settle {
                s.settle_rows();
            }
            before
        });
        if before.is_some() {
            job.before = before;
        }
        if settle && let Some(mut job) = self.job.take() {
            // It has a result; from here on it follows the capture.
            job.before = None;
            job.quiet = true;
            self.applied_by(&job, false, cx);
            self.follow = Some(job);
        } else if quiet && first {
            self.sync_selection(cx);
        }
        cx.notify();
        None
    }

    /// The packet list now shows `job`'s result.
    fn applied_by(&mut self, job: &FilterJob, settled: bool, cx: &mut Context<Self>) {
        self.applied = Some(Applied {
            filter: job.filter.clone(),
            settled,
            by: job.engine.as_ref().map(|(d, _)| d.engine.incarnation()),
        });
        if self
            .note
            .as_ref()
            .is_some_and(|n| Some(n.gen_) == job.wait_gen)
        {
            self.note = None;
        }
        self.sync_selection(cx);
        self.refresh_details(cx);
    }

    fn finish_filter(
        &mut self,
        gen_: u64,
        rest: Option<Result<Vec<u64>, String>>,
        one_pass: bool,
        cx: &mut Context<Self>,
    ) {
        let job = self.job.take_if(|j| j.gen_ == gen_);
        let Some(mut job) = job.or_else(|| self.follow.take_if(|j| j.gen_ == gen_)) else {
            return;
        };
        match rest {
            Some(Ok(rest)) => {
                self.table.update(cx, |t, cx| {
                    let mut s = t.state.borrow_mut();
                    match (job.shown, job.quiet) {
                        (true, _) => {
                            s.extend_rows(rest);
                            if !job.quiet {
                                s.settle_rows();
                            }
                        }
                        (false, true) => s.refresh_rows(rest),
                        (false, false) => s.set_rows(Some(Arc::new(rest))),
                    }
                    cx.notify();
                });
                // Matches found as packets arrived can change now that all are known.
                self.applied_by(&job, !one_pass, cx);
                if let Some(c) = self.capture.clone().filter(|_| one_pass) {
                    self.keep_filter_current(&c, cx);
                }
            }
            stopped => {
                let failed = stopped.and_then(|r| r.err());
                if !job.quiet {
                    if let Some(e) = &failed {
                        self.say(NoteKind::Error, format!("The filter stopped: {e}"));
                    }
                    if let Some(a) = &mut self.applied {
                        a.settled = false;
                    }
                }
                job.wait_gen = None;
                self.drop_job(job, cx);
            }
        }
        cx.notify();
    }

    fn clear_filter(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.cancel_filter(cx);
        self.filter.update(cx, |f, cx| f.set_value("", window, cx));
        self.on_filter_change("", cx);
        if let Some(job) = self.follow.take() {
            self.drop_job(job, cx);
        }
        let was = self.applied.take();
        if self.table.read(cx).state.borrow().rows.is_some() {
            self.table
                .update(cx, |t, _| t.state.borrow_mut().set_rows(None));
            self.sync_selection(cx);
        }
        // The worker's details go back to counting every packet as displayed.
        if let Some(d) = self.filter_engine().filter(|_| was.is_some()) {
            let (tx, rx) = async_channel::unbounded::<()>();
            let req = d.engine.apply_filter("", 0, None, move |ev| {
                if !matches!(
                    ev,
                    FilterEvent::Matches(_)
                        | FilterEvent::Progress {
                            caught_up: false,
                            ..
                        }
                ) {
                    let _ = tx.try_send(());
                }
            });
            cx.spawn(async move |this, cx| {
                let _ = rx.recv().await;
                d.engine.cancel_filter(req);
                let _ = this.update(cx, |this, cx| {
                    if this.applied.is_none() {
                        this.refresh_details(cx);
                    }
                });
            })
            .detach();
        }
        cx.notify();
    }

    fn sync_selection(&mut self, cx: &mut Context<Self>) {
        let sel = self.table.read(cx).state.borrow().selected;
        if sel != self.details.read(cx).frame() {
            self.on_select(sel, cx);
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
        self.keep_live_recent();
        if c.live.is_none() && !c.is_indexing() {
            recents::touch(&mut self.recents, &c.path, c.file_len, c.frame_count());
            recents::save(&self.recents);
        }
        self.go_to(Screen::Welcome, window, cx);
    }

    /// Copies the capture file to where the user says.
    fn act_save_as(&mut self, _: &SaveAs, window: &mut Window, cx: &mut Context<Self>) {
        let Some(c) = self.capture.as_ref().filter(|_| !self.capturing()) else {
            return;
        };
        let from = c.path.clone();
        let dir = std::env::home_dir().unwrap_or_default();
        let rx = cx.prompt_for_new_path(&dir, Some(&c.file_name()));
        cx.spawn_in(window, async move |_, cx| {
            let Ok(Ok(Some(to))) = rx.await else { return };
            let name = to
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            let r = cx
                .background_spawn(async move { copy_capture(&from, &to) })
                .await;
            let _ = cx.update(|window, cx| {
                let n = match r {
                    Ok(()) => Notification::success(format!("Saved {name}")),
                    Err(e) => Notification::error(format!("{name} couldn't be saved: {e}")),
                };
                window.push_notification(n, cx);
            });
        })
        .detach();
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
        let id = self.next_gen();
        self.starting = Some(id);
        cx.notify();
        // Starting dumpcap takes seconds where a driver or a virus scanner is slow.
        let wake = self.waker();
        cx.spawn_in(window, async move |this, cx| {
            let r = cx
                .background_spawn(async move { Capture::open_live(&dc, &iface.name, &label, wake) })
                .await;
            let _ = this.update_in(cx, |this, window, cx| {
                // Another file or capture was opened meanwhile: this one ends with `r`.
                if this.starting != Some(id) {
                    return;
                }
                this.starting = None;
                match r {
                    Ok(c) => this.attach(c, true, window, cx),
                    Err(e) => window.push_notification(
                        Notification::error(format!("Capture didn't start: {e}")),
                        cx,
                    ),
                }
                cx.notify();
            });
        })
        .detach();
        cx.spawn_in(window, async move |this, cx| {
            cx.background_executor().timer(Duration::from_secs(1)).await;
            let _ = this.update_in(cx, |this, window, cx| {
                if this.starting == Some(id) {
                    window.push_notification(Notification::info("Starting the capture…"), cx);
                }
            });
        })
        .detach();
    }

    fn act_capture_options(
        &mut self,
        _: &CaptureOptions,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let this = cx.entity().downgrade();
        let sel = std::rc::Rc::new(std::cell::Cell::new(self.last_iface.unwrap_or(0)));
        // The list is one stop for Tab; the arrow keys choose in it.
        let focus = cx.focus_handle();
        let scroll = ScrollHandle::new();
        scroll.scroll_to_item(sel.get());
        window.focus(&focus, cx);
        window.open_dialog(cx, move |dialog, window, cx| {
            let p = palette();
            let Some(shell) = this.upgrade() else {
                return dialog;
            };
            let note =
                |t: SharedString| vec![div().text_color(p.secondary).child(t).into_any_element()];
            let (rows, count): (Vec<AnyElement>, usize) = match &shell.read(cx).ifaces {
                Ifaces::Loading => (note("Looking for interfaces…".into()), 0),
                Ifaces::Unavailable(m) => (note(m.clone().into()), 0),
                Ifaces::Ready(list) if list.is_empty() => (note(NO_INTERFACES.into()), 0),
                Ifaces::Ready(list) => (
                    list.iter()
                        .enumerate()
                        .map(|(i, f)| {
                            let active = sel.get() == i;
                            let (sel2, this2) = (sel.clone(), this.clone());
                            h_flex()
                                .id(("iface", i))
                                .relative()
                                .flex_none()
                                .cursor_pointer()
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
                    list.len(),
                ),
            };
            let can_start = count > 0;
            let (this3, sel4) = (this.clone(), sel.clone());
            let (this5, sel5) = (this.clone(), sel.clone());
            let (sel6, scroll6) = (sel.clone(), scroll.clone());
            let focused = focus.is_focused(window);
            tide_dialog(dialog, "Start a capture")
                .w(px(520.0))
                .on_ok(move |_, window, cx| {
                    if can_start {
                        let _ = this5.update(cx, |s, cx| s.start_capture(sel5.get(), window, cx));
                    }
                    false
                })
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
                                .track_focus(&focus.clone().tab_index(0).tab_stop(true))
                                .track_scroll(&scroll)
                                .max_h(px(360.0))
                                .overflow_y_scroll()
                                .border_1()
                                .border_color(if focused && can_start {
                                    p.focus
                                } else {
                                    transparent_black()
                                })
                                .on_key_down(move |ev, window, cx| {
                                    let Some(last) = count.checked_sub(1) else {
                                        return;
                                    };
                                    let at = sel6.get();
                                    let to = match ev.keystroke.key.as_str() {
                                        "down" => (at + 1).min(last),
                                        "up" => at.saturating_sub(1),
                                        "home" => 0,
                                        "end" => last,
                                        _ => return,
                                    };
                                    cx.stop_propagation();
                                    sel6.set(to);
                                    scroll6.scroll_to_item(to);
                                    window.refresh();
                                })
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
        let problem = std::rc::Rc::new(std::cell::RefCell::new(None::<SharedString>));
        let submit = {
            let (input, problem) = (input.clone(), problem.clone());
            let list = self.table.read(cx).focus.clone();
            std::rc::Rc::new(move |window: &mut Window, cx: &mut App| {
                let text = input.read(cx).value().trim().replace([',', ' '], "");
                let r = match text.parse::<u64>() {
                    Ok(n) => this
                        .update(cx, |s, cx| s.go_to_packet(n, cx))
                        .unwrap_or(Ok(())),
                    Err(_) => Err("Enter a packet number, such as 1200.".into()),
                };
                match r {
                    Ok(()) => {
                        window.close_dialog(cx);
                        window.focus(&list, cx);
                    }
                    Err(e) => {
                        *problem.borrow_mut() = Some(e.into());
                        window.refresh();
                    }
                }
            })
        };
        window.open_dialog(cx, move |dialog, _, _| {
            let (submit, enter) = (submit.clone(), submit.clone());
            let problem = problem.borrow().clone();
            tide_dialog(dialog, "Go to packet")
                .w(px(360.0))
                .on_ok(move |_, window, cx| {
                    enter(window, cx);
                    false
                })
                .child(
                    v_flex()
                        .gap_2()
                        .child(Input::new(&input))
                        .children(problem.map(|t| div().text_color(palette().danger).child(t))),
                )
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

    /// Selects packet `n`, or says why it can't.
    fn go_to_packet(&mut self, n: u64, cx: &mut Context<Self>) -> Result<(), String> {
        if n == 0 {
            return Err("Packets are numbered from 1.".into());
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
                    "Packet {} doesn't exist. This capture has {}{}.",
                    thousands(n),
                    recents::packets(total),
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
            return Err(msg);
        }
        Ok(())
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
        if let Some((msg, live)) = self.pending_error.take() {
            self.show_open_error(msg, live, window, cx);
        }
        if self.redissect_due && !self.capturing() {
            self.redissect_due = false;
            let this = cx.entity().downgrade();
            window.defer(cx, move |window, cx| {
                let _ = this.update(cx, |s, cx| s.redissect(window, cx));
            });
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
        if let Some(c) = self.pending_reload.take() {
            self.watch_for_completion(c, window, cx);
        }
        if !self.pending_notices.is_empty() {
            let all = std::mem::take(&mut self.pending_notices);
            let mut text = all.iter().take(2).cloned().collect::<Vec<_>>().join("\n");
            if all.len() > 2 {
                text.push_str("\nAll of them are listed in the status bar.");
            }
            window.push_notification(
                Notification::warning(text).title("Warning from Wireshark's libraries"),
                cx,
            );
        }
        if std::mem::take(&mut self.pending_ran_out) {
            window.push_notification(
                Notification::warning(
                    "The analysis started over and leaves out TCP sequence analysis, so that the capture fits.",
                )
                .id::<MemoryNote>()
                .title("Memory full: now in Bounded-RAM mode")
                .autohide(false),
                cx,
            );
        }
        if let Some(f) = self.pending_forecast.take() {
            let this = cx.entity().downgrade();
            window.push_notification(
                Notification::warning(format!(
                    "It needs about {}; {} is free. Bounded-RAM mode leaves out TCP sequence analysis.",
                    crate::recents::human_size(f.needed),
                    crate::recents::human_size(f.room)
                ))
                .id::<MemoryNote>()
                .title("This capture may not fit in memory")
                .autohide(false)
                .action(move |_, _, _| {
                    let this = this.clone();
                    Button::new("bound-memory")
                        .small()
                        .label("Switch")
                        .on_click(move |_, _, cx| {
                            let _ = this.update(cx, |s, _| {
                                if let Some(d) = s.dissection() {
                                    d.engine.set_memory(packetide_engine::MemoryMode::Bounded);
                                }
                            });
                        })
                }),
                cx,
            );
        }
        if let Some(path) = self.pending_toast.take() {
            window.push_notification(
                Notification::success(format!(
                    "Saved {}",
                    path.file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_default()
                ))
                .title("Capture stopped")
                .action(move |_, _, _| {
                    let path = path.clone();
                    Button::new("reveal")
                        .small()
                        .label("Show in folder")
                        .on_click(move |_, _, cx| cx.reveal_path(&path))
                })
                // A toast with a button stays unless told not to.
                .autohide(true),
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
            .on_action(cx.listener(Self::act_save_as))
            .on_action(cx.listener(Self::act_reload))
            .on_action(cx.listener(|_, _: &Quit, _, cx| cx.quit()))
            .on_action(cx.listener(Self::act_toggle_capture))
            .on_action(cx.listener(Self::act_restart))
            .on_action(cx.listener(Self::act_capture_options))
            .on_action(cx.listener(Self::act_go_to))
            .on_action(cx.listener(Self::act_about))
            .on_action(
                cx.listener(|this, _: &MenuBar, window, cx| this.toggle_menu_bar(window, cx)),
            )
            .on_modifiers_changed(cx.listener(Self::on_modifiers))
            .capture_key_down(cx.listener(Self::on_menu_letter))
            .capture_any_mouse_down(cx.listener(|this, _, _, _| this.alt_alone = false))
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
        macro_rules! on_window {
            ($d:expr, $($action:ident => $f:expr),* $(,)?) => {
                $d$(.on_action(cx.listener({
                    let f = $f;
                    move |this, _: &$action, window, cx| f(this, window, cx)
                })))*
            };
        }
        let root = on_window!(root,
            FindPacket => Self::act_find,
            ApplyColumn => Self::act_apply_column,
            DecodePacketAs => Self::act_decode_as,
            EditPreferences => Self::act_preferences,
            FindNext => |this: &mut Self, w: &mut Window, cx: &mut Context<Self>| this.find_go(false, w, cx),
            FindPrevious => |this: &mut Self, w: &mut Window, cx: &mut Context<Self>| this.find_go(true, w, cx),
            ToggleReference => Self::act_reference,
            FollowStream => |this: &mut Self, w: &mut Window, cx: &mut Context<Self>| this.act_follow(None, w, cx),
            FollowTcp => |this: &mut Self, w: &mut Window, cx: &mut Context<Self>| this.act_follow(Some("tcp"), w, cx),
            FollowUdp => |this: &mut Self, w: &mut Window, cx: &mut Context<Self>| this.act_follow(Some("udp"), w, cx),
            FollowTls => |this: &mut Self, w: &mut Window, cx: &mut Context<Self>| this.act_follow(Some("tls"), w, cx),
            FollowHttp => |this: &mut Self, w: &mut Window, cx: &mut Context<Self>| this.act_follow(Some("http"), w, cx),
            ShowProperties => |this: &mut Self, w: &mut Window, cx: &mut Context<Self>| this.act_statistics(Page::Properties, w, cx),
            ShowHierarchy => |this: &mut Self, w: &mut Window, cx: &mut Context<Self>| this.act_statistics(Page::Hierarchy, w, cx),
            ShowConversations => |this: &mut Self, w: &mut Window, cx: &mut Context<Self>| this.act_statistics(Page::Conversations, w, cx),
            ShowEndpoints => |this: &mut Self, w: &mut Window, cx: &mut Context<Self>| this.act_statistics(Page::Endpoints, w, cx),
            ShowGraph => |this: &mut Self, w: &mut Window, cx: &mut Context<Self>| this.act_statistics(Page::Graph, w, cx),
            ShowSessions => |this: &mut Self, w: &mut Window, cx: &mut Context<Self>| this.act_sessions(false, w, cx),
            ShowTimeline => |this: &mut Self, w: &mut Window, cx: &mut Context<Self>| this.act_sessions(true, w, cx),
            ShowExperts => |this: &mut Self, w: &mut Window, cx: &mut Context<Self>| this.act_statistics(Page::Expert, w, cx),
            ExportPackets => |this: &mut Self, w: &mut Window, cx: &mut Context<Self>| this.act_export(false, w, cx),
            ExportText => |this: &mut Self, w: &mut Window, cx: &mut Context<Self>| this.act_export(true, w, cx),
            ShowObjects => |this: &mut Self, w: &mut Window, cx: &mut Context<Self>| this.act_statistics(Page::Objects, w, cx),
            ExportKeys => Self::act_export_keys,
            ExportBytes => Self::act_export_bytes,
            MergeCaptures => Self::act_merge,
            NextInConversation => |this: &mut Self, w: &mut Window, cx: &mut Context<Self>| this.act_conversation(false, w, cx),
            PreviousInConversation => |this: &mut Self, w: &mut Window, cx: &mut Context<Self>| this.act_conversation(true, w, cx),
            CopyFocused => |this: &mut Self, w: &mut Window, cx: &mut Context<Self>| this.act_copy(What::Focused, w, cx),
            CopyText => |this: &mut Self, w: &mut Window, cx: &mut Context<Self>| this.act_copy(What::Text, w, cx),
            CopyCsv => |this: &mut Self, w: &mut Window, cx: &mut Context<Self>| this.act_copy(What::Csv, w, cx),
            CopyDescription => |this: &mut Self, w: &mut Window, cx: &mut Context<Self>| this.act_copy(What::Description, w, cx),
            CopyName => |this: &mut Self, w: &mut Window, cx: &mut Context<Self>| this.act_copy(What::Name, w, cx),
            CopyValue => |this: &mut Self, w: &mut Window, cx: &mut Context<Self>| this.act_copy(What::Value, w, cx),
            CopyFilter => |this: &mut Self, w: &mut Window, cx: &mut Context<Self>| this.act_copy(What::Filter, w, cx),
        );
        let root = on!(root,
            ToggleMark => Self::act_mark,
            MarkShown => |this: &mut Self, cx: &mut Context<Self>| this.act_mark_shown(true, cx),
            UnmarkShown => |this: &mut Self, cx: &mut Context<Self>| this.act_mark_shown(false, cx),
            NextMark => |this: &mut Self, cx: &mut Context<Self>| this.act_step_mark(false, cx),
            PreviousMark => |this: &mut Self, cx: &mut Context<Self>| this.act_step_mark(true, cx),
            ClearReferences => Self::act_clear_references,
            NextReference => |this: &mut Self, cx: &mut Context<Self>| this.act_step_reference(false, cx),
            PreviousReference => |this: &mut Self, cx: &mut Context<Self>| this.act_step_reference(true, cx),
            TimeDate => look(|s| s.time = TimeFormat::DateTime),
            TimeDay => look(|s| s.time = TimeFormat::TimeOfDay),
            TimeUtcDate => look(|s| s.time = TimeFormat::UtcDateTime),
            TimeUtcDay => look(|s| s.time = TimeFormat::UtcTimeOfDay),
            TimeEpoch => look(|s| s.time = TimeFormat::Epoch),
            TimeStart => look(|s| s.time = TimeFormat::SinceStart),
            TimeCaptured => look(|s| s.time = TimeFormat::SinceCaptured),
            TimeDisplayed => look(|s| s.time = TimeFormat::SinceDisplayed),
            GoBack => |this: &mut Self, cx: &mut Context<Self>| this.act_history(-1, cx),
            GoForward => |this: &mut Self, cx: &mut Context<Self>| this.act_history(1, cx),
            GoNext => |this: &mut Self, cx: &mut Context<Self>| this.table.update(cx, |t, cx| t.step(1, cx)),
            GoPrevious => |this: &mut Self, cx: &mut Context<Self>| this.table.update(cx, |t, cx| t.step(-1, cx)),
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
            MemoryAuto => look(|s| s.memory = Memory::Auto),
            MemoryFull => look(|s| s.memory = Memory::Full),
            MemoryBounded => look(|s| s.memory = Memory::Bounded),
        );
        root.on_drop(cx.listener(|this, paths: &ExternalPaths, window, cx| {
            if let Some(p) = paths.paths().first() {
                this.open_path(p.clone(), window, cx);
            }
        }))
        .child(title)
        .child(self.render_menu_bar(cx))
        .child(body)
        .children(self.render_context())
    }
}

/// Copies `from` to `to` by way of a file next to it, so that a copy that fails leaves
/// neither half a capture nor a hole where another file was.
fn copy_capture(from: &Path, to: &Path) -> std::io::Result<()> {
    if std::fs::canonicalize(to).is_ok_and(|t| std::fs::canonicalize(from).is_ok_and(|f| f == t)) {
        return Ok(());
    }
    let mut part = to.as_os_str().to_owned();
    part.push(".part");
    let r = std::fs::copy(from, &part).and_then(|_| packetide_core::cache::replace_file(&part, to));
    if r.is_err() {
        let _ = std::fs::remove_file(&part);
    }
    r
}

/// Why a file didn't open, in plain words.
fn open_failure(name: &str, e: &std::io::Error) -> String {
    use std::io::ErrorKind::*;
    match e.kind() {
        NotFound => format!("{name} was moved or deleted."),
        PermissionDenied => format!("{name} can't be read with your permissions."),
        IsADirectory => format!("{name} is a folder. Choose a capture file in it."),
        _ => format!("{name} can't be opened: {e}"),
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
                        "goto" => {
                            if let Err(e) = this.go_to_packet(arg.parse().unwrap_or(1), cx) {
                                eprintln!("packetide script: {e}");
                            }
                        }
                        // find:bytes hex=02 fd
                        "find" => {
                            let (how, text) = arg.split_once('=').unwrap_or(("", &arg));
                            this.set_find(how);
                            let text = text.to_string();
                            this.find
                                .input
                                .update(cx, |i, cx| i.set_value(text, window, cx));
                            this.act_find(window, cx);
                        }
                        // Any action by its name, such as act:FindNext.
                        "act" => match cx.build_action(&format!("packetide::{arg}"), None) {
                            Ok(a) => window.dispatch_action(a, cx),
                            Err(e) => eprintln!("packetide script: {e}"),
                        },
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
                        "sort" => this
                            .table
                            .update(cx, |t, cx| t.sort_by(arg.parse().unwrap_or(0), cx)),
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
