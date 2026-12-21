//! The window: Welcome and Analyzer screens, toolbar, display filter, dialogs, status bar, and
//! every transition from the M1 motion plan.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use gpui_kit::assets::IconName;
use gpui_kit::component::Disableable as _;
use gpui_kit::component::button::{Button, ButtonVariants as _};
use gpui_kit::component::input::{Input, InputEvent, InputState};
use gpui_kit::component::menu::{DropdownMenu as _, PopupMenu};
use gpui_kit::component::notification::Notification;
use gpui_kit::component::tag::Tag;
use gpui_kit::component::tooltip::Tooltip;
use gpui_kit::component::{
    Icon, Sizable as _, TitleBar, WindowExt as _, h_flex, resizable_panel, v_flex, v_resizable,
};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;
use packetide_capture::dumpcap::{DumpcapInterface, run_dumpcap_list_interfaces};

use crate::filter::{self, Check};
use crate::model::{Capture, OpenState};
use crate::motion::{self, Motion, lerp};
use crate::panes::detail_tree::{DetailTree, Selected};
use crate::panes::hex_view::HexView;
use crate::panes::packet_table::{PacketTable, TableEvent};
use crate::recents::{self, Recent, human_ago, human_size, thousands};
use crate::theme::{MONO_FONT, PALETTE, UI_FONT};

actions!(
    packetide,
    [
        OpenFile,
        CloseFile,
        Quit,
        ToggleCapture,
        CaptureOptions,
        GoToPacket,
        FocusFilter,
        ExpandAll,
        CollapseAll,
        GoFirst,
        GoLast,
        About,
        /// Placeholder for menu items whose feature lands in a later milestone (always disabled).
        NotYet,
    ]
);

pub fn bind_keys(cx: &mut App) {
    cx.bind_keys([
        KeyBinding::new("ctrl-o", OpenFile, None),
        KeyBinding::new("ctrl-w", CloseFile, None),
        KeyBinding::new("ctrl-q", Quit, None),
        KeyBinding::new("ctrl-e", ToggleCapture, None),
        KeyBinding::new("ctrl-k", CaptureOptions, None),
        KeyBinding::new("ctrl-g", GoToPacket, None),
        KeyBinding::new("ctrl-/", FocusFilter, None),
        KeyBinding::new("ctrl-right", ExpandAll, None),
        KeyBinding::new("ctrl-left", CollapseAll, None),
        KeyBinding::new("ctrl-home", GoFirst, None),
        KeyBinding::new("ctrl-end", GoLast, None),
    ]);
}

type MenuBuild = fn(PopupMenu) -> PopupMenu;

/// Wireshark's menu bar (goals.md §UI). Items whose feature isn't built yet stay visible
/// but disabled, and menus that need dissection say so at the top.
fn wireshark_menus() -> [(&'static str, &'static str, MenuBuild); 11] {
    fn later(m: PopupMenu, items: &[&'static str]) -> PopupMenu {
        items
            .iter()
            .fold(m, |m, l| m.menu_with_disabled(*l, Box::new(NotYet), true))
    }
    fn needs_m2(m: PopupMenu, items: &[&'static str]) -> PopupMenu {
        later(
            m.label("Needs the dissection engine (M2)").separator(),
            items,
        )
    }
    [
        ("m-file", "File", |m| {
            let m = m
                .menu("Open …", Box::new(OpenFile))
                .menu("Close", Box::new(CloseFile))
                .separator();
            later(m, &["Save As …", "Export Specified Packets …", "Merge …"])
                .separator()
                .menu("Quit", Box::new(Quit))
        }),
        ("m-edit", "Edit", |m| {
            later(
                m,
                &["Copy", "Find Packet …", "Mark Packet", "Time Reference"],
            )
            .separator()
            .menu_with_disabled("Preferences …", Box::new(NotYet), true)
        }),
        ("m-view", "View", |m| {
            let m = m
                .menu("Display filter", Box::new(FocusFilter))
                .menu("Expand all", Box::new(ExpandAll))
                .menu("Collapse all", Box::new(CollapseAll))
                .separator();
            later(
                m,
                &[
                    "Time Display Format",
                    "Coloring Rules …",
                    "Zoom In",
                    "Zoom Out",
                ],
            )
        }),
        ("m-go", "Go", |m| {
            let m = m
                .menu("Go to packet …", Box::new(GoToPacket))
                .menu("First packet", Box::new(GoFirst))
                .menu("Last packet", Box::new(GoLast))
                .separator();
            later(
                m,
                &[
                    "Next packet in conversation",
                    "Previous packet in conversation",
                ],
            )
        }),
        ("m-capture", "Capture", |m| {
            let m = m
                .menu("Options …", Box::new(CaptureOptions))
                .menu("Start / Stop", Box::new(ToggleCapture))
                .separator();
            later(m, &["Capture Filters …", "Refresh Interfaces"])
        }),
        ("m-analyze", "Analyze", |m| {
            needs_m2(
                m,
                &[
                    "Display Filters …",
                    "Apply as Column",
                    "Enabled Protocols …",
                    "Decode As …",
                    "Follow Stream",
                    "Expert Information",
                ],
            )
        }),
        ("m-stats", "Statistics", |m| {
            needs_m2(
                m,
                &[
                    "Capture File Properties",
                    "Protocol Hierarchy",
                    "Conversations",
                    "Endpoints",
                    "I/O Graphs",
                ],
            )
        }),
        ("m-tel", "Telephony", |m| {
            needs_m2(m, &["VoIP Calls", "RTP Streams", "SIP Flows"])
        }),
        ("m-wireless", "Wireless", |m| {
            needs_m2(m, &["Bluetooth ATT Server Attributes", "WLAN Traffic"])
        }),
        ("m-tools", "Tools", |m| {
            needs_m2(m, &["Firewall ACL Rules", "Lua Console"])
        }),
        ("m-help", "Help", |m| {
            m.menu("About Packetide", Box::new(About))
        }),
    ]
}

/// Wait this long before showing any loading UI (motion rule 3).
const LOADING_GRACE: Duration = Duration::from_millis(150);
const DIMMED: f32 = 0.55;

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

#[derive(Clone, PartialEq)]
enum Chip {
    Indexing,
    Capturing { iface: String },
    Saved(PathBuf),
}

#[derive(Clone, Copy, PartialEq)]
enum RowsFx {
    Idle,
    Dimming(u64),
    FadeIn { gen_: u64, from: f32 },
}

struct FilterJob {
    gen_: u64,
    cancel: Arc<AtomicBool>,
    scanned: Arc<AtomicU64>,
    _task: Task<()>,
}

struct Autocomplete {
    items: Vec<usize>,
    sel: usize,
    gen_: u64,
}

pub struct Shell {
    focus: FocusHandle,
    screen: Screen,
    leaving: bool,
    screen_gen: u64,
    gen_: u64,

    capture: Option<Arc<Capture>>,
    opened_at: Instant,
    table: Entity<PacketTable>,
    details: Entity<DetailTree>,
    hex: Entity<HexView>,
    selected_bytes: Option<usize>,
    _selected_task: Option<Task<()>>,

    filter: Entity<InputState>,
    check: Check,
    border: (Hsla, Hsla, u64),
    filter_msg: Option<(SharedString, Hsla, u64)>,
    job: Option<FilterJob>,
    rows_fx: RowsFx,
    displayed: (u64, u64, u64),
    ac: Option<Autocomplete>,

    detail_tab: (usize, usize, u64),

    recents: Vec<Recent>,
    recent_flash: Option<(PathBuf, u64)>,
    dumpcap: Option<PathBuf>,
    ifaces: Ifaces,
    last_iface: Option<usize>,
    options_seen: bool,
    open_error: Option<(SharedString, u64)>,

    chip: Option<(Chip, u64)>,
    chip_leaving: Option<(Chip, u64)>,
    capture_gen: u64,
    rate: (Instant, u64, f64),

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
        let details = cx.new(|_| DetailTree::new());
        let hex = cx.new(|_| HexView::new());
        let filter = cx.new(|cx| {
            InputState::new(window, cx).placeholder("Apply a display filter …  (frame.len > 1000)")
        });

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
                    cx.notify();
                });
            }));
        }

        let subs = vec![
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

        let p = PALETTE();
        Self {
            focus: cx.focus_handle(),
            screen: Screen::Welcome,
            leaving: false,
            screen_gen: 0,
            gen_: 1,
            capture: None,
            opened_at: Instant::now(),
            table,
            details,
            hex,
            selected_bytes: None,
            _selected_task: None,
            filter,
            check: Check::Empty,
            border: (p.border, p.border, 0),
            filter_msg: None,
            job: None,
            rows_fx: RowsFx::Idle,
            displayed: (0, 0, 0),
            ac: None,
            detail_tab: (0, 0, 0),
            recents: recents::load(),
            recent_flash: None,
            ifaces: if dumpcap.is_some() {
                Ifaces::Loading
            } else {
                Ifaces::Unavailable("dumpcap was not found. Install Wireshark (with Npcap on Windows) to capture live traffic.".into())
            },
            dumpcap,
            last_iface: None,
            options_seen: false,
            open_error: None,
            chip: None,
            chip_leaving: None,
            capture_gen: 0,
            rate: (Instant::now(), 0, 0.0),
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

    /// Old screen exits (120 ms), then the new one enters (180 ms, 6 px rise).
    fn go_to(&mut self, target: Screen, window: &mut Window, cx: &mut Context<Self>) {
        if self.screen == target && !self.leaving {
            return;
        }
        self.leaving = true;
        self.screen_gen = self.next_gen();
        cx.notify();
        let exit = motion::duration(Motion::Exit, cx);
        cx.spawn_in(window, async move |this, cx| {
            cx.background_executor().timer(exit).await;
            let _ = this.update_in(cx, |this, window, cx| {
                this.screen = target;
                this.leaving = false;
                this.screen_gen = this.next_gen();
                if target == Screen::Welcome {
                    this.reset_analyzer(cx);
                } else {
                    let f = this.table.read(cx).focus.clone();
                    window.focus(&f, cx);
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn reset_analyzer(&mut self, cx: &mut Context<Self>) {
        self.capture = None;
        self.job = None;
        self.rows_fx = RowsFx::Idle;
        self.filter_msg = None;
        self.chip = None;
        self.chip_leaving = None;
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
        self.details.update(cx, |d, cx| d.set_selected(None, cx));
        self.hex.update(cx, |h, cx| h.set_bytes(None, cx));
        self.selected_bytes = None;
    }

    fn open_path(&mut self, path: PathBuf, window: &mut Window, cx: &mut Context<Self>) {
        match Capture::open(&path, self.waker()) {
            Ok(c) => {
                self.open_error = None;
                self.attach(c, false, window, cx);
                self.set_chip(Some(Chip::Indexing), cx);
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
        let g = self.next_gen();
        self.open_error = Some((msg.into(), g));
        self.go_to(Screen::Welcome, window, cx);
        cx.notify();
    }

    fn attach(&mut self, c: Arc<Capture>, live: bool, window: &mut Window, cx: &mut Context<Self>) {
        self.reset_analyzer(cx);
        self.opened_at = Instant::now();
        self.rate = (Instant::now(), 0, 0.0);
        self.displayed = (0, 0, 0);
        self.filter.update(cx, |f, cx| f.set_value("", window, cx));
        self.check = Check::Empty;
        self.table.update(cx, |t, _| {
            let mut s = t.state.borrow_mut();
            s.capture = Some(c.clone());
            s.live = live;
            s.follow_tail = live;
        });
        self.capture = Some(c);
        self.capture_gen = self.next_gen();
        self.start_ticker(cx);
        self.go_to(Screen::Analyzer, window, cx);
        // Re-render at the grace deadline so a slow open shows its skeleton then, not earlier.
        cx.spawn(async move |this, cx| {
            cx.background_executor().timer(LOADING_GRACE).await;
            let _ = this.update(cx, |_, cx| cx.notify());
        })
        .detach();
    }

    /// Repaints progress and packets/s while a capture is indexing or live.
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
                let running = c.is_indexing();
                if this.update(cx, |this, cx| this.tick(&c, cx)).is_err() || !running {
                    break;
                }
            }
        }));
    }

    fn tick(&mut self, c: &Arc<Capture>, cx: &mut Context<Self>) {
        if self.capture.as_ref().is_some_and(|cur| Arc::ptr_eq(cur, c)) {
            let (t0, n0, _) = self.rate;
            let dt = t0.elapsed().as_secs_f64();
            if dt >= 1.0 {
                let n = c.frame_count();
                self.rate = (Instant::now(), n, (n.saturating_sub(n0)) as f64 / dt);
            }
            cx.notify();
        }
    }

    fn on_wake(&mut self, cx: &mut Context<Self>) {
        let Some(c) = self.capture.clone() else {
            return;
        };
        if !c.is_indexing() {
            let state = std::mem::replace(&mut *c.state.lock().unwrap(), OpenState::Cancelled);
            match state {
                OpenState::Ready { .. } => {
                    if c.live.is_some() {
                        self.set_chip(Some(Chip::Saved(c.path.clone())), cx);
                        self.toast_saved(&c.path, cx);
                    } else {
                        self.set_chip(None, cx);
                        recents::touch(&mut self.recents, &c.path, c.file_len, c.frame_count());
                        recents::save(&self.recents);
                    }
                    if !self.table.read(cx).state.borrow().live {
                        self.displayed = (c.frame_count(), c.frame_count(), 0);
                    }
                }
                OpenState::Failed(msg) => {
                    self.set_chip(None, cx);
                    if let Some(l) = &c.live
                        && l.admin_only.load(std::sync::atomic::Ordering::Relaxed)
                    {
                        self.pending_elevate = Some(l.iface_name.clone());
                        cx.notify();
                        return;
                    }
                    if c.frame_count() == 0 {
                        self.pending_error = Some(msg);
                    } else {
                        self.filter_msg = Some((
                            format!("Stopped early: {msg}. The packets read so far are shown.")
                                .into(),
                            PALETTE().red,
                            self.gen_,
                        ));
                    }
                }
                OpenState::Cancelled | OpenState::Indexing => {}
            }
        }
        cx.notify();
    }

    fn toast_saved(&mut self, path: &Path, cx: &mut Context<Self>) {
        self.pending_toast = Some(path.to_path_buf());
        cx.notify();
    }

    fn set_chip(&mut self, chip: Option<Chip>, cx: &mut Context<Self>) {
        let g = self.next_gen();
        if let Some(old) = self.chip.take()
            && chip.as_ref() != Some(&old.0)
        {
            self.chip_leaving = Some((old.0, g));
            let d = motion::duration(Motion::Enter, cx);
            cx.spawn(async move |this, cx| {
                cx.background_executor().timer(d).await;
                let _ = this.update(cx, |this, cx| {
                    if this.chip_leaving.as_ref().is_some_and(|(_, lg)| *lg == g) {
                        this.chip_leaving = None;
                        cx.notify();
                    }
                });
            })
            .detach();
        }
        if let Some(Chip::Saved(_)) = &chip {
            cx.spawn(async move |this, cx| {
                cx.background_executor()
                    .timer(Duration::from_millis(2500))
                    .await;
                let _ = this.update(cx, |this, cx| {
                    if this.chip.as_ref().is_some_and(|(_, cg)| *cg == g) {
                        this.set_chip(None, cx);
                    }
                });
            })
            .detach();
        }
        self.chip = chip.map(|c| (c, g));
        cx.notify();
    }

    // ---------------------------------------------------------------- selection

    fn on_select(&mut self, frame: Option<u64>, cx: &mut Context<Self>) {
        let Some(c) = self.capture.clone() else {
            return;
        };
        let Some(f) = frame else {
            self.details.update(cx, |d, cx| d.set_selected(None, cx));
            self.hex.update(cx, |h, cx| h.set_bytes(None, cx));
            return;
        };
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
        self.details
            .update(cx, |d, cx| d.set_selected(Some(sel), cx));
        self.selected_bytes = Some(e.cap_len as usize);
        self.hex.update(cx, |h, cx| h.set_loading(cx));
        self._selected_task = Some(cx.spawn(async move |this, cx| {
            let bytes = cx
                .background_spawn(async move { c.read_packet(&e).ok().map(Arc::new) })
                .await;
            let _ = this.update(cx, |this, cx| {
                this.hex.update(cx, |h, cx| h.set_bytes(bytes, cx))
            });
        }));
        cx.notify();
    }

    // ---------------------------------------------------------------- filter

    fn border_for(check: &Check) -> Hsla {
        let p = PALETTE();
        match check {
            Check::Empty => p.border,
            Check::Valid(_) => p.green,
            Check::NeedsDissector { .. } => p.yellow,
            Check::Invalid { .. } => p.red,
        }
    }

    fn on_filter_change(&mut self, text: &str, cx: &mut Context<Self>) {
        let check = filter::check(text);
        let to = Self::border_for(&check);
        if to != self.border.1 {
            let (from_prev, to_prev, g0) = self.border;
            let _ = (from_prev, g0);
            let g = self.next_gen();
            self.border = (to_prev, to, g);
        }
        self.check = check;
        // Messages describe the last Apply; editing clears them.
        self.filter_msg = None;
        let (_, word) = filter::word_at_end(text);
        let items: Vec<usize> = if word.is_empty() {
            vec![]
        } else {
            filter::FIELDS
                .iter()
                .enumerate()
                .filter(|(_, (n, _, _))| n.starts_with(word) && *n != word)
                .map(|(i, _)| i)
                .take(8)
                .collect()
        };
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

    fn accept_completion(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(ac) = self.ac.take() else { return };
        let text = self.filter.read(cx).value().to_string();
        let (start, _) = filter::word_at_end(&text);
        let field = filter::FIELDS[ac.items[ac.sel]].0;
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
            self.rows_fx = RowsFx::Idle;
            cx.notify();
        }
    }

    fn apply_filter(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(c) = self.capture.clone() else {
            return;
        };
        let text = self.filter.read(cx).value().to_string();
        let p = PALETTE();
        self.cancel_filter(cx);
        match filter::check(&text) {
            Check::Empty => self.clear_filter(window, cx),
            Check::Invalid { message, span } => {
                let g = self.next_gen();
                self.filter_msg = Some((
                    format!("{message}, column {}.", span.start + 1).into(),
                    p.red,
                    g,
                ));
            }
            Check::NeedsDissector { field, .. } => {
                let g = self.next_gen();
                self.filter_msg = Some((
                    format!("\"{field}\" needs the dissection engine (M2). This build can filter on frame.number, frame.len, frame.cap_len and frame.interface_id.").into(),
                    p.yellow,
                    g,
                ));
            }
            Check::Valid(expr) => {
                let gen_ = self.next_gen();
                let cancel = Arc::new(AtomicBool::new(false));
                let scanned = Arc::new(AtomicU64::new(0));
                let (cancel2, scanned2) = (cancel.clone(), scanned.clone());
                let task = cx.spawn(async move |this, cx| {
                    let started = Instant::now();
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
                        (!cancel2.load(Ordering::Relaxed)).then_some((r.map(|_| rows), ()))
                    });
                    // Only dim if the result isn't back within the grace period.
                    let dim_at = cx.background_executor().timer(LOADING_GRACE);
                    let mut job = std::pin::pin!(job);
                    let mut dim_at = std::pin::pin!(dim_at);
                    let out = futures_lite_select(&mut job, &mut dim_at).await;
                    let out = match out {
                        Some(o) => o,
                        None => {
                            let _ = this.update(cx, |this, cx| {
                                if this.job.as_ref().is_some_and(|j| j.gen_ == gen_) {
                                    this.rows_fx = RowsFx::Dimming(gen_);
                                    cx.notify();
                                }
                            });
                            job.await
                        }
                    };
                    let _ = started;
                    let _ = this.update(cx, |this, cx| {
                        this.finish_filter(gen_, text, out.map(|(r, _)| r), cx)
                    });
                });
                self.job = Some(FilterJob {
                    gen_,
                    cancel,
                    scanned,
                    _task: task,
                });
            }
        }
        cx.notify();
    }

    fn finish_filter(
        &mut self,
        gen_: u64,
        text: String,
        rows: Option<std::io::Result<Vec<u64>>>,
        cx: &mut Context<Self>,
    ) {
        if !self.job.as_ref().is_some_and(|j| j.gen_ == gen_) {
            return;
        }
        self.job = None;
        let Some(rows) = rows else {
            self.rows_fx = RowsFx::Idle;
            cx.notify();
            return;
        };
        match rows {
            Ok(rows) => {
                let n = rows.len() as u64;
                let was_dim = matches!(self.rows_fx, RowsFx::Dimming(_));
                self.table.update(cx, |t, _| {
                    t.state.borrow_mut().set_rows(Some(Arc::new(rows)))
                });
                let from = self.displayed_now(cx);
                let g = self.next_gen();
                self.displayed = (from, n, g);
                self.rows_fx = RowsFx::FadeIn {
                    gen_: g,
                    from: if was_dim { DIMMED } else { 0.75 },
                };
                let _ = text;
                if n == 0 {
                    self.filter_msg =
                        Some(("No packets match this filter.".into(), PALETTE().muted, g));
                }
                self.sync_selection(cx);
            }
            Err(e) => {
                self.rows_fx = RowsFx::Idle;
                let g = self.next_gen();
                self.filter_msg =
                    Some((format!("The filter stopped: {e}").into(), PALETTE().red, g));
            }
        }
        cx.notify();
    }

    fn clear_filter(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.cancel_filter(cx);
        let had = self.table.read(cx).state.borrow().rows.is_some();
        self.filter.update(cx, |f, cx| f.set_value("", window, cx));
        self.on_filter_change("", cx);
        if had {
            let from = self.displayed_now(cx);
            self.table
                .update(cx, |t, _| t.state.borrow_mut().set_rows(None));
            let total = self.capture.as_ref().map_or(0, |c| c.frame_count());
            let g = self.next_gen();
            self.displayed = (from, total, g);
            self.rows_fx = RowsFx::FadeIn {
                gen_: g,
                from: 0.75,
            };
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

    fn displayed_now(&self, cx: &App) -> u64 {
        let s = self.table.read(cx).state.borrow();
        s.row_count()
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
        if c.live.is_none() {
            let g = self.next_gen();
            if !c.is_indexing() {
                recents::touch(&mut self.recents, &c.path, c.file_len, c.frame_count());
                recents::save(&self.recents);
            }
            self.recent_flash = Some((c.path.clone(), g));
        }
        self.go_to(Screen::Welcome, window, cx);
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
                self.set_chip(Some(Chip::Capturing { iface: label }), cx);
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
        let first = !self.options_seen;
        self.options_seen = true;
        let this = cx.entity().downgrade();
        let sel = std::rc::Rc::new(std::cell::Cell::new(self.last_iface.unwrap_or(0)));
        window.open_dialog(cx, move |dialog, _window, cx| {
            let p = PALETTE();
            let Some(shell) = this.upgrade() else { return dialog };
            let (rows, can_start): (Vec<AnyElement>, bool) = match &shell.read(cx).ifaces {
                Ifaces::Loading => (vec![div().text_color(p.muted).child("Looking for interfaces …").into_any_element()], false),
                Ifaces::Unavailable(m) => (vec![div().text_color(p.yellow).child(m.clone()).into_any_element()], false),
                Ifaces::Ready(list) if list.is_empty() => (
                    vec![div().text_color(p.muted).child("No interfaces found. On Windows, install Npcap; on Linux, add yourself to the wireshark group.").into_any_element()],
                    false,
                ),
                Ifaces::Ready(list) => (
                    list.iter()
                        .enumerate()
                        .map(|(i, f)| {
                            let active = sel.get() == i;
                            let (sel2, sel3, this2) = (sel.clone(), sel.clone(), this.clone());
                            let row = h_flex()
                                .id(("iface", i))
                                .h(px(40.0))
                                .px_3()
                                .gap_3()
                                .rounded_md()
                                .cursor_pointer()
                                .when(active, |d| d.bg(p.selection))
                                .hover(|d| d.bg(p.surface))
                                .child(Icon::new(IconName::Network).size_4().text_color(if active { p.accent } else { p.muted }))
                                .child(
                                    v_flex()
                                        .min_w_0()
                                        .child(div().text_color(p.fg).child(iface_label(f)))
                                        .child(div().text_xs().text_color(p.subtle).font_family(MONO_FONT).child(f.name.clone())),
                                )
                                .on_click(move |ev, window, cx| {
                                    sel2.set(i);
                                    if ev.click_count() >= 2 {
                                        let _ = this2.update(cx, |s, cx| s.start_capture(sel3.get(), window, cx));
                                    }
                                    window.refresh();
                                });
                            if first && i < 8 {
                                // First open only: rows arrive 20 ms apart (180 ms each).
                                let (dur, ease) = motion::curve(Motion::Enter, cx);
                                if dur.is_zero() {
                                    row.into_any_element()
                                } else {
                                    let lag = Duration::from_millis(20 * i as u64);
                                    let total = dur + lag;
                                    let start = lag.as_secs_f32() / total.as_secs_f32();
                                    row.with_animation(
                                        ("iface-in", i),
                                        Animation::new(total),
                                        move |r, t| {
                                            let k = ease(((t - start) / (1.0 - start)).clamp(0.0, 1.0));
                                            r.opacity(k).relative().top(px(4.0 * (1.0 - k)))
                                        },
                                    )
                                    .into_any_element()
                                }
                            } else {
                                row.into_any_element()
                            }
                        })
                        .collect(),
                    true,
                ),
            };
            let (this3, sel4) = (this.clone(), sel.clone());
            dialog
                .title("Start a capture")
                .w(px(520.0))
                .child(
                    v_flex()
                        .gap_1()
                        .child(div().text_sm().text_color(p.muted).mb_2().child("Choose an interface. Double-click to start right away."))
                        .children(rows),
                )
                .footer(
                    h_flex()
                        .w_full()
                        .justify_end()
                        .gap_2()
                        .child(Button::new("cancel").label("Cancel").ghost().on_click(|_, window, cx| window.close_dialog(cx)))
                        .child(
                            Button::new("start")
                                .label("Start capture")
                                .primary()
                                .disabled(!can_start)
                                .on_click(move |_, window, cx| {
                                    let _ = this3.update(cx, |s, cx| s.start_capture(sel4.get(), window, cx));
                                }),
                        ),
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
            dialog
                .title("Go to packet")
                .w(px(360.0))
                .child(Input::new(&input))
                .footer(
                    h_flex()
                        .w_full()
                        .justify_end()
                        .gap_2()
                        .child(
                            Button::new("cancel")
                                .label("Cancel")
                                .ghost()
                                .on_click(|_, window, cx| window.close_dialog(cx)),
                        )
                        .child(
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
            let ok = t.state.borrow_mut().go_to_frame(n - 1, cx);
            cx.notify();
            ok
        });
        if ok {
            self.on_select(Some(n - 1), cx);
        } else {
            let total = self.capture.as_ref().map_or(0, |c| c.frame_count());
            let msg = if n > total {
                format!(
                    "Packet {} doesn't exist. This capture has {} packets.",
                    thousands(n),
                    thousands(total)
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
                t.state.borrow_mut().go_to_frame(f, cx);
            }
            cx.notify();
            f
        });
        if target.is_some() {
            self.on_select(target, cx);
        }
    }

    fn select_detail_tab(&mut self, i: usize, cx: &mut Context<Self>) {
        if self.detail_tab.1 != i {
            let g = self.next_gen();
            self.detail_tab = (self.detail_tab.1, i, g);
            cx.notify();
        }
    }

    // ---------------------------------------------------------------- render: welcome

    fn render_welcome(&mut self, cx: &mut Context<Self>) -> AnyElement {
        let p = PALETTE();
        let now = recents::now_unix();

        let error = self.open_error.clone().map(|(msg, g)| {
            h_flex()
                .gap_3()
                .p_3()
                .rounded_lg()
                .border_1()
                .border_color(p.red.opacity(0.5))
                .bg(p.red.opacity(0.08))
                .child(Icon::new(IconName::CircleAlert).size_4().text_color(p.red))
                .child(div().flex_1().text_color(p.fg).child(msg))
                .child(
                    Button::new("err-choose")
                        .label("Choose another file")
                        .small()
                        .on_click(
                            cx.listener(|this, _, window, cx| this.act_open(&OpenFile, window, cx)),
                        ),
                )
                .with_animation(("err", g), motion::animation(Motion::Enter, cx), |e, t| {
                    e.opacity(t).relative().top(px(-4.0 * (1.0 - t)))
                })
        });

        let recent_rows: Vec<AnyElement> = self
            .recents
            .iter()
            .enumerate()
            .map(|(i, r)| {
                let name = r
                    .path
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_default();
                let dir = r
                    .path
                    .parent()
                    .map(|d| d.to_string_lossy().into_owned())
                    .unwrap_or_default();
                let path = r.path.clone();
                let row = h_flex()
                    .id(("recent", i))
                    .h(px(48.0))
                    .px_3()
                    .gap_3()
                    .rounded_md()
                    .cursor_pointer()
                    .hover(|d| d.bg(p.surface))
                    .child(Icon::new(IconName::FileText).size_4().text_color(p.muted))
                    .child(
                        v_flex()
                            .flex_1()
                            .min_w_0()
                            .child(div().text_color(p.fg).truncate().child(name))
                            .child(div().text_xs().text_color(p.subtle).truncate().child(dir)),
                    )
                    .child(
                        v_flex()
                            .items_end()
                            .text_xs()
                            .text_color(p.muted)
                            .child(format!(
                                "{} · {} packets",
                                human_size(r.size),
                                thousands(r.frames)
                            ))
                            .child(
                                div()
                                    .text_color(p.subtle)
                                    .child(human_ago(r.opened_unix, now)),
                            ),
                    )
                    .on_click(cx.listener(move |this, _, window, cx| {
                        this.open_path(path.clone(), window, cx)
                    }));
                match &self.recent_flash {
                    Some((fp, g)) if *fp == r.path => row
                        .with_animation(
                            ("recent-flash", *g),
                            motion::animation(Motion::Emphasis, cx),
                            move |d, t| d.bg(p.accent.opacity(0.18 * (1.0 - t))),
                        )
                        .into_any_element(),
                    _ => row.into_any_element(),
                }
            })
            .collect();

        let open_col = v_flex()
            .flex_1()
            .min_w_0()
            .gap_4()
            .children(error)
            .child(
                v_flex()
                    .id("drop-zone")
                    .items_center()
                    .justify_center()
                    .gap_3()
                    .h(px(168.0))
                    .rounded_lg()
                    .border_1()
                    .border_dashed()
                    .border_color(p.border)
                    .drag_over::<ExternalPaths>(move |s, _, _, _| {
                        s.border_color(p.accent).bg(p.accent_soft)
                    })
                    .child(
                        Button::new("open")
                            .primary()
                            .icon(IconName::FolderOpen)
                            .label("Open capture file")
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.act_open(&OpenFile, window, cx)
                            })),
                    )
                    .child(
                        div()
                            .text_sm()
                            .text_color(p.muted)
                            .child("or drop a .pcapng or .pcap file here  ·  Ctrl+O"),
                    ),
            )
            .child(section_title("Recent files"))
            .child(if recent_rows.is_empty() {
                div()
                    .px_3()
                    .text_sm()
                    .text_color(p.subtle)
                    .child("Files you open appear here.")
                    .into_any_element()
            } else {
                v_flex().children(recent_rows).into_any_element()
            });

        let capture_col = v_flex()
            .w(px(340.0))
            .gap_4()
            .child(section_title("Capture"))
            .child(match &self.ifaces {
                Ifaces::Loading => div()
                    .px_3()
                    .text_sm()
                    .text_color(p.muted)
                    .child("Looking for interfaces …")
                    .into_any_element(),
                Ifaces::Unavailable(m) => div()
                    .px_3()
                    .text_sm()
                    .text_color(p.muted)
                    .child(m.clone())
                    .into_any_element(),
                Ifaces::Ready(list) => v_flex()
                    .children(list.iter().enumerate().take(8).map(|(i, f)| {
                        h_flex()
                            .id(("w-iface", i))
                            .h(px(36.0))
                            .px_3()
                            .gap_3()
                            .rounded_md()
                            .cursor_pointer()
                            .hover(|d| d.bg(p.surface))
                            .child(Icon::new(IconName::Network).size_4().text_color(p.muted))
                            .child(
                                div()
                                    .flex_1()
                                    .truncate()
                                    .text_color(p.fg)
                                    .child(iface_label(f)),
                            )
                            .tooltip(|window, cx| {
                                Tooltip::new("Double-click to start capturing").build(window, cx)
                            })
                            .on_click(cx.listener(move |this, ev: &ClickEvent, window, cx| {
                                this.last_iface = Some(i);
                                if ev.click_count() >= 2 {
                                    this.start_capture(i, window, cx);
                                }
                                cx.notify();
                            }))
                    }))
                    .into_any_element(),
            })
            .child(
                Button::new("opts")
                    .ghost()
                    .icon(IconName::SlidersHorizontal)
                    .label("Capture options …  Ctrl+K")
                    .on_click(cx.listener(|this, _, window, cx| {
                        this.act_capture_options(&CaptureOptions, window, cx)
                    })),
            );

        div()
            .id("welcome")
            .flex_1()
            .overflow_y_scroll()
            .child(
                v_flex()
                    .max_w(px(1040.0))
                    .mx_auto()
                    .px_8()
                    .pt(px(56.0))
                    .pb_8()
                    .gap_8()
                    .child(
                        v_flex()
                            .gap_1()
                            .child(
                                div()
                                    .text_2xl()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(p.fg)
                                    .child("Packetide"),
                            )
                            .child(div().text_color(p.muted).child(
                                "Open a capture or start capturing. Large files open in seconds.",
                            )),
                    )
                    .child(
                        h_flex()
                            .items_start()
                            .gap_10()
                            .child(open_col)
                            .child(capture_col),
                    ),
            )
            .into_any_element()
    }

    // ---------------------------------------------------------------- render: analyzer

    fn render_toolbar(&mut self, cx: &mut Context<Self>) -> AnyElement {
        let p = PALETTE();
        let live_running = self
            .capture
            .as_ref()
            .is_some_and(|c| c.live.is_some() && c.is_indexing());
        let tb = |id: &'static str, icon: IconName, tip: &'static str| {
            Button::new(id).ghost().icon(icon).small().tooltip(tip)
        };
        let start_stop = {
            let icon = if live_running {
                Icon::new(IconName::Square).text_color(p.red)
            } else {
                Icon::new(IconName::Play).text_color(p.green)
            };
            // Start ⇄ Stop: the icon crossfades in (120 ms).
            let g = self.capture_gen;
            Button::new("startstop")
                .ghost()
                .small()
                .tooltip(if live_running {
                    "Stop capture (Ctrl+E)"
                } else {
                    "Start capture (Ctrl+E)"
                })
                .child(icon.with_animation(
                    ("ss", g),
                    motion::animation(Motion::Swap, cx),
                    |i, t| i.opacity(t),
                ))
                .on_click(cx.listener(|this, _, window, cx| {
                    this.act_toggle_capture(&ToggleCapture, window, cx)
                }))
        };
        let sep = || div().w(px(1.0)).h(px(18.0)).mx_1p5().bg(p.border);

        let chip = self
            .chip
            .clone()
            .map(|(c, g)| self.render_chip(&c, g, false, cx));
        let leaving = self
            .chip_leaving
            .clone()
            .map(|(c, g)| self.render_chip(&c, g, true, cx));

        h_flex()
            .h(px(44.0))
            .px_2()
            .gap_0p5()
            .border_b_1()
            .border_color(p.border)
            .child(
                tb("tb-open", IconName::FolderOpen, "Open (Ctrl+O)")
                    .on_click(cx.listener(|this, _, w, cx| this.act_open(&OpenFile, w, cx))),
            )
            .child(
                tb("tb-close", IconName::X, "Close (Ctrl+W)")
                    .on_click(cx.listener(|this, _, w, cx| this.act_close(&CloseFile, w, cx))),
            )
            .child(sep())
            .child(start_stop)
            .child(
                tb(
                    "tb-opts",
                    IconName::SlidersHorizontal,
                    "Capture options (Ctrl+K)",
                )
                .on_click(
                    cx.listener(|this, _, w, cx| this.act_capture_options(&CaptureOptions, w, cx)),
                ),
            )
            .child(sep())
            .child(
                tb(
                    "tb-goto",
                    IconName::CornerDownRight,
                    "Go to packet (Ctrl+G)",
                )
                .on_click(cx.listener(|this, _, w, cx| this.act_go_to(&GoToPacket, w, cx))),
            )
            .child(
                tb(
                    "tb-first",
                    IconName::ArrowUpToLine,
                    "First packet (Ctrl+Home)",
                )
                .on_click(cx.listener(|this, _, _, cx| this.act_go_edge(false, cx))),
            )
            .child(
                tb(
                    "tb-last",
                    IconName::ArrowDownToLine,
                    "Last packet (Ctrl+End)",
                )
                .on_click(cx.listener(|this, _, _, cx| this.act_go_edge(true, cx))),
            )
            .child(sep())
            .child(
                tb(
                    "tb-expand",
                    IconName::ChevronsUpDown,
                    "Expand all (Ctrl+Right)",
                )
                .on_click(cx.listener(|this, _, _, cx| {
                    this.details.update(cx, |d, cx| d.set_all(true, cx))
                })),
            )
            .child(
                tb(
                    "tb-collapse",
                    IconName::ChevronsDownUp,
                    "Collapse all (Ctrl+Left)",
                )
                .on_click(cx.listener(|this, _, _, cx| {
                    this.details.update(cx, |d, cx| d.set_all(false, cx))
                })),
            )
            .child(div().flex_1())
            .children(leaving)
            .children(chip)
            .into_any_element()
    }

    fn render_chip(
        &self,
        chip: &Chip,
        g: u64,
        leaving: bool,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let p = PALETTE();
        let (color, content): (Hsla, AnyElement) = match chip {
            Chip::Indexing => {
                let frac = self.capture.as_ref().map_or(0.0, |c| c.indexed_fraction());
                // Hidden during the grace period: cached reopens never show it.
                if self.opened_at.elapsed() < LOADING_GRACE && !leaving {
                    return div().into_any_element();
                }
                (
                    p.accent,
                    h_flex()
                        .gap_2()
                        .child(format!("Indexing {:.0}%", frac * 100.0))
                        .child(
                            div()
                                .w(px(72.0))
                                .h(px(4.0))
                                .rounded_full()
                                .bg(p.border)
                                .child(
                                    div()
                                        .h_full()
                                        .rounded_full()
                                        .bg(p.accent)
                                        .w(px(72.0 * frac)),
                                ),
                        )
                        .into_any_element(),
                )
            }
            Chip::Capturing { iface } => (
                p.red,
                h_flex()
                    .gap_2()
                    .child(div().size(px(7.0)).rounded_full().bg(p.red))
                    .child(format!(
                        "Capturing on {iface}, {} packets/s",
                        thousands(self.rate.2.round() as u64)
                    ))
                    .into_any_element(),
            ),
            Chip::Saved(path) => (
                p.green,
                h_flex()
                    .gap_2()
                    .child(Icon::new(IconName::Check).size_3p5())
                    .child(format!(
                        "Saved to {}",
                        path.file_name()
                            .map(|n| n.to_string_lossy().into_owned())
                            .unwrap_or_default()
                    ))
                    .into_any_element(),
            ),
        };
        let el = h_flex()
            .h(px(26.0))
            .px_2p5()
            .rounded_md()
            .bg(color.opacity(0.15))
            .text_color(color)
            .text_xs()
            .font_weight(FontWeight::MEDIUM)
            .whitespace_nowrap()
            .child(content);
        if leaving {
            el.with_animation(
                ("chip-out", g),
                motion::animation(Motion::Exit, cx),
                |e, t| e.opacity(1.0 - t),
            )
            .into_any_element()
        } else {
            el.with_animation(
                ("chip-in", g),
                motion::animation(Motion::Enter, cx),
                |e, t| e.opacity(t).relative().left(px(8.0 * (1.0 - t))),
            )
            .into_any_element()
        }
    }

    fn render_filter(&mut self, cx: &mut Context<Self>) -> AnyElement {
        let p = PALETTE();
        let (from, to, g) = self.border;
        let tag = match &self.check {
            Check::Empty => None,
            Check::Valid(_) => Some(("Runs now", p.green)),
            Check::NeedsDissector { .. } => Some(("Needs M2", p.yellow)),
            Check::Invalid { .. } => Some(("Invalid", p.red)),
        };
        let field_box = h_flex()
            .flex_1()
            .h(px(34.0))
            .px_2p5()
            .gap_2()
            .rounded_md()
            .border_1()
            .bg(p.bg_dark)
            .child(Icon::new(IconName::Funnel).size_4().text_color(p.muted))
            .child(
                div()
                    .flex_1()
                    .font_family(MONO_FONT)
                    .child(Input::new(&self.filter).appearance(false)),
            )
            .children(tag.map(|(t, c)| {
                div()
                    .px_1p5()
                    .h(px(20.0))
                    .flex()
                    .items_center()
                    .rounded_sm()
                    .bg(c.opacity(0.14))
                    .text_color(c)
                    .text_xs()
                    .child(t)
            }))
            .child(
                div()
                    .px_1p5()
                    .h(px(20.0))
                    .flex()
                    .items_center()
                    .rounded_sm()
                    .border_1()
                    .border_color(p.border)
                    .text_xs()
                    .text_color(p.muted)
                    .child("Ctrl /"),
            )
            .with_animation(
                ("filter-border", g),
                motion::animation(Motion::Swap, cx),
                move |d, t| d.border_color(motion::mix(from, to, t)),
            );

        let popover = self.ac.as_ref().map(|ac| {
            let rows = ac.items.iter().enumerate().map(|(i, &fi)| {
                let (name, desc, runnable) = filter::FIELDS[fi];
                h_flex()
                    .id(("ac", i))
                    .justify_between()
                    .gap_4()
                    .px_2()
                    .py_1p5()
                    .rounded_sm()
                    .when(i == ac.sel, |d| d.bg(p.selection))
                    .child(div().font_family(MONO_FONT).text_color(p.fg).child(name))
                    .child(
                        h_flex()
                            .gap_2()
                            .text_color(p.muted)
                            .child(desc)
                            .when(!runnable, |d| {
                                d.child(div().text_color(p.yellow).child("M2"))
                            }),
                    )
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(move |this, _, window, cx| {
                            if let Some(a) = &mut this.ac {
                                a.sel = i;
                            }
                            this.accept_completion(window, cx);
                            cx.stop_propagation();
                        }),
                    )
            });
            deferred(
                div()
                    .absolute()
                    .top(px(44.0))
                    .left(px(34.0))
                    .w(px(520.0))
                    .p_1()
                    .rounded_md()
                    .border_1()
                    .border_color(p.border)
                    .bg(p.surface)
                    .shadow_lg()
                    .text_xs()
                    .children(rows)
                    .with_animation(
                        ("ac", ac.gen_),
                        motion::animation(Motion::Popover, cx),
                        |d, t| d.opacity(t).mt(px(-2.0 * (1.0 - t))),
                    ),
            )
            .with_priority(1)
        });

        let msg = self.filter_msg.clone().map(|(m, c, g)| {
            div()
                .px_3()
                .pb_2()
                .text_xs()
                .text_color(c)
                .child(m)
                .with_animation(("fmsg", g), motion::animation(Motion::Enter, cx), |d, t| {
                    d.opacity(t)
                })
        });

        v_flex()
            .border_b_1()
            .border_color(p.border)
            .child(
                h_flex()
                    .relative()
                    .p_2()
                    .gap_2()
                    .capture_key_down(cx.listener(|this, ev: &KeyDownEvent, window, cx| {
                        this.on_filter_key(ev, window, cx)
                    }))
                    .child(field_box)
                    .child(
                        Button::new("apply").primary().label("Apply").on_click(
                            cx.listener(|this, _, window, cx| this.apply_filter(window, cx)),
                        ),
                    )
                    .child(
                        Button::new("clear").ghost().label("Clear").on_click(
                            cx.listener(|this, _, window, cx| this.clear_filter(window, cx)),
                        ),
                    )
                    .children(popover),
            )
            .children(msg)
            .into_any_element()
    }

    fn render_table_area(&mut self, cx: &mut Context<Self>) -> AnyElement {
        let p = PALETTE();
        let c = self.capture.clone();
        let count = c.as_ref().map_or(0, |c| c.frame_count());
        let indexing = c.as_ref().is_some_and(|c| c.is_indexing());
        let live = c.as_ref().is_some_and(|c| c.live.is_some());

        let table = div().size_full().child(self.table.clone());
        let table: AnyElement = match self.rows_fx {
            RowsFx::Idle => table.into_any_element(),
            RowsFx::Dimming(g) => table
                .with_animation(("dim", g), motion::animation(Motion::Swap, cx), |d, t| {
                    d.opacity(lerp(1.0, DIMMED, t))
                })
                .into_any_element(),
            RowsFx::FadeIn { gen_, from } => table
                .with_animation(
                    ("fade", gen_),
                    motion::animation(Motion::Enter, cx),
                    move |d, t| d.opacity(lerp(from, 1.0, t)),
                )
                .into_any_element(),
        };

        // Progress line while a slow filter runs (only after the grace period, with the dim).
        let progress = match (&self.job, self.rows_fx) {
            (Some(job), RowsFx::Dimming(_)) => {
                let frac = (job.scanned.load(Ordering::Relaxed) as f32 / count.max(1) as f32)
                    .clamp(0.02, 1.0);
                Some(
                    div()
                        .absolute()
                        .top_0()
                        .left_0()
                        .h(px(2.0))
                        .w(relative(frac))
                        .bg(p.accent),
                )
            }
            _ => None,
        };

        // Nothing yet after the grace period: skeleton rows, which give way to real rows.
        let skeleton =
            (count == 0 && indexing && !live && self.opened_at.elapsed() >= LOADING_GRACE).then(
                || {
                    v_flex()
                        .absolute()
                        .top(px(crate::panes::packet_table::HEADER_H))
                        .left_0()
                        .right_0()
                        .px_3()
                        .children((0..14).map(|i| {
                            h_flex().h(px(24.0)).gap_6().children(
                                [40.0, 72.0, 110.0, 110.0, 56.0, 32.0, 220.0].map(|w| {
                                    div()
                                        .w(px(w))
                                        .h(px(8.0))
                                        .rounded_full()
                                        .bg(p.surface)
                                        .opacity(1.0 - i as f32 * 0.05)
                                }),
                            )
                        }))
                },
            );
        let empty_live = (count == 0 && live && indexing).then(|| {
            div()
                .absolute()
                .inset_0()
                .flex()
                .items_center()
                .justify_center()
                .text_color(p.muted)
                .child("Waiting for the first packet …")
        });

        let unseen = {
            let s = self.table.read(cx).state.borrow();
            s.unseen_from
                .map(|n| s.row_count().saturating_sub(n))
                .filter(|n| *n > 0)
        };
        let new_btn = unseen.map(|n| {
            div()
                .absolute()
                .bottom(px(16.0))
                .left_0()
                .right_0()
                .flex()
                .justify_center()
                .child(
                    Button::new("new-packets")
                        .primary()
                        .small()
                        .icon(IconName::ArrowDown)
                        .label(format!("{} new packets", thousands(n)))
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.table.update(cx, |t, cx| {
                                t.state.borrow_mut().jump_to_tail(cx);
                                cx.notify();
                            });
                        })),
                )
                .with_animation(
                    "new-packets-in",
                    motion::animation(Motion::Popover, cx),
                    |d, t| d.opacity(t),
                )
        });

        div()
            .relative()
            .size_full()
            .child(table)
            .children(progress)
            .children(skeleton)
            .children(empty_live)
            .children(new_btn)
            .into_any_element()
    }

    fn render_tabs(
        &self,
        names: &[&'static str],
        active: (usize, usize, u64),
        id: &'static str,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let p = PALETTE();
        const TAB_W: f32 = 120.0;
        let (from, to, g) = active;
        h_flex()
            .relative()
            .h(px(32.0))
            .px_2()
            .bg(p.bg_dark)
            .border_b_1()
            .border_color(p.border)
            .children(names.iter().enumerate().map(|(i, n)| {
                let is = i == to;
                div()
                    .id((id, i))
                    .w(px(TAB_W))
                    .h_full()
                    .flex()
                    .items_center()
                    .justify_center()
                    .text_size(px(12.5))
                    .cursor_pointer()
                    .text_color(if is { p.fg } else { p.muted })
                    .when(is, |d| d.font_weight(FontWeight::MEDIUM))
                    .hover(|d| d.text_color(p.fg))
                    .child(*n)
                    .on_click(cx.listener(move |this, _, _, cx| this.select_detail_tab(i, cx)))
            }))
            .child(
                div()
                    .absolute()
                    .bottom_0()
                    .h(px(2.0))
                    .w(px(TAB_W - 24.0))
                    .bg(p.accent)
                    .with_animation((id, g), motion::animation(Motion::Move, cx), move |d, t| {
                        d.left(px(8.0 + 12.0 + lerp(from as f32, to as f32, t) * TAB_W))
                    }),
            )
            .into_any_element()
    }

    fn render_analyzer(&mut self, cx: &mut Context<Self>) -> AnyElement {
        let p = PALETTE();
        let tab = self.detail_tab.1;
        let details_body: AnyElement = match tab {
            0 => self.details.clone().into_any_element(),
            1 => placeholder("Expert info is produced by the dissection engine (M2).")
                .into_any_element(),
            _ => placeholder("Packet comments are shown here from M2.").into_any_element(),
        };
        let bytes_title = match self.selected_bytes {
            Some(n) => format!("Frame ({} bytes)", thousands(n as u64)),
            None => "Frame".into(),
        };
        let bytes_tab = h_flex()
            .h(px(32.0))
            .px_2()
            .bg(p.bg_dark)
            .border_b_1()
            .border_color(p.border)
            .child(
                div()
                    .px_3()
                    .h_full()
                    .flex()
                    .items_center()
                    .text_size(px(12.5))
                    .font_weight(FontWeight::MEDIUM)
                    .border_b_2()
                    .border_color(p.accent)
                    .child(bytes_title),
            );

        v_flex()
            .size_full()
            .child(self.render_toolbar(cx))
            .child(self.render_filter(cx))
            .child(
                div().flex_1().min_h_0().child(
                    v_resizable("panes")
                        .child(
                            resizable_panel()
                                .size(px(380.0))
                                .size_range(px(120.0)..Pixels::MAX)
                                .child(self.render_table_area(cx)),
                        )
                        .child(
                            resizable_panel()
                                .size(px(220.0))
                                .size_range(px(64.0)..Pixels::MAX)
                                .child(
                                    v_flex()
                                        .size_full()
                                        .child(self.render_tabs(
                                            &["Packet details", "Expert info", "Comments"],
                                            self.detail_tab,
                                            "dtab",
                                            cx,
                                        ))
                                        .child(div().flex_1().min_h_0().child(details_body)),
                                ),
                        )
                        .child(
                            resizable_panel()
                                .size(px(180.0))
                                .size_range(px(64.0)..Pixels::MAX)
                                .child(
                                    v_flex()
                                        .size_full()
                                        .child(bytes_tab)
                                        .child(div().flex_1().min_h_0().child(self.hex.clone())),
                                ),
                        ),
                ),
            )
            .child(self.render_status(cx))
            .into_any_element()
    }

    fn render_status(&mut self, cx: &mut Context<Self>) -> AnyElement {
        let p = PALETTE();
        let Some(c) = self.capture.clone() else {
            return div().into_any_element();
        };
        let total = c.frame_count();
        let (sel, filtered) = {
            let s = self.table.read(cx).state.borrow();
            (s.selected, s.rows.as_ref().map(|r| r.len() as u64))
        };
        let left = match sel.and_then(|f| c.entry(f).map(|e| (f, e))) {
            Some((f, e)) => format!(
                "Frame {} · {} bytes on wire",
                thousands(f + 1),
                thousands(e.orig_len as u64)
            ),
            None if c.live.is_some() => c.path.to_string_lossy().into_owned(),
            None => format!("{} · {}", c.path.to_string_lossy(), human_size(c.file_len)),
        };
        let displayed_target = filtered.unwrap_or(total);
        let (dfrom, dto, dg) = self.displayed;
        let displayed: AnyElement = if dg != 0 && dto == displayed_target {
            div()
                .font_weight(FontWeight::MEDIUM)
                .text_color(p.fg)
                .with_animation(
                    ("displayed", dg),
                    motion::animation(Motion::Emphasis, cx),
                    move |d, t| {
                        d.child(thousands(lerp(dfrom as f32, dto as f32, t).round() as u64))
                    },
                )
                .into_any_element()
        } else {
            div()
                .font_weight(FontWeight::MEDIUM)
                .text_color(p.fg)
                .child(thousands(displayed_target))
                .into_any_element()
        };
        let drops = c
            .live
            .as_ref()
            .map(|l| l.drops.load(Ordering::Relaxed))
            .filter(|d| *d > 0);
        let load_error = c.load_error();
        h_flex()
            .h(px(30.0))
            .px_3()
            .gap_4()
            .bg(p.bg_dark)
            .border_t_1()
            .border_color(p.border)
            .text_xs()
            .text_color(p.muted)
            .whitespace_nowrap()
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .truncate()
                    .text_color(p.fg)
                    .child(left),
            )
            .child(
                Tag::info()
                    .small()
                    .child("Columns: frame metadata only (M2 adds protocols)"),
            )
            .children(drops.map(|d| {
                Tag::danger()
                    .small()
                    .child(format!("{} dropped", thousands(d)))
            }))
            .children(load_error.map(|e| {
                div()
                    .id("load-error")
                    .child(Tag::danger().small().child("Some rows can't be read"))
                    .tooltip(move |window, cx| Tooltip::new(e.clone()).build(window, cx))
            }))
            .child(
                h_flex().gap_1().child("Packets").child(
                    div()
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(p.fg)
                        .child(thousands(total)),
                ),
            )
            .child(h_flex().gap_1().child("Displayed").child(displayed))
            .child(
                Button::new("profile")
                    .ghost()
                    .xsmall()
                    .label("Default profile"),
            )
            .into_any_element()
    }

    fn render_title(&mut self, cx: &mut Context<Self>) -> AnyElement {
        let p = PALETTE();
        let file = match (self.screen, &self.capture) {
            (Screen::Analyzer, Some(c)) => match &c.live {
                Some(l) => format!("Live: {}", l.iface),
                None => c.file_name(),
            },
            _ => String::new(),
        };
        let menu =
            |id: &'static str, label: &'static str| Button::new(id).ghost().small().label(label);
        let this = cx.entity().downgrade();
        let _ = this;
        TitleBar::new()
            .child(
                h_flex()
                    .gap_1()
                    .child(
                        div()
                            .size(px(22.0))
                            .rounded_md()
                            .bg(p.accent)
                            .flex()
                            .items_center()
                            .justify_center()
                            .child(
                                Icon::new(IconName::Activity)
                                    .size_3p5()
                                    .text_color(p.on_accent),
                            ),
                    )
                    .children(wireshark_menus().into_iter().map(|(id, label, build)| {
                        menu(id, label).dropdown_menu(move |m: PopupMenu, _, _| build(m))
                    })),
            )
            .child(
                div()
                    .flex_1()
                    .flex()
                    .justify_center()
                    .text_size(px(12.5))
                    .text_color(p.muted)
                    .child(file),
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
        let p = PALETTE();
        let body = match self.screen {
            Screen::Welcome => self.render_welcome(cx),
            Screen::Analyzer => self.render_analyzer(cx),
        };
        let g = self.screen_gen;
        let body = div().flex_1().min_h_0().flex().flex_col().child(body);
        let body: AnyElement = if self.leaving {
            body.with_animation(
                ("screen-out", g),
                motion::animation(Motion::Exit, cx),
                |d, t| d.opacity(1.0 - t),
            )
            .into_any_element()
        } else {
            body.with_animation(
                ("screen-in", g),
                motion::animation(Motion::Enter, cx),
                |d, t| d.opacity(t).relative().top(px(6.0 * (1.0 - t))),
            )
            .into_any_element()
        };

        v_flex()
            .id("shell")
            .key_context("Packetide")
            .track_focus(&self.focus)
            .size_full()
            .bg(p.bg)
            .text_color(p.fg)
            .font_family(UI_FONT)
            .text_size(px(13.0))
            .on_action(cx.listener(Self::act_open))
            .on_action(cx.listener(Self::act_close))
            .on_action(cx.listener(|_, _: &Quit, _, cx| cx.quit()))
            .on_action(cx.listener(Self::act_toggle_capture))
            .on_action(cx.listener(Self::act_capture_options))
            .on_action(cx.listener(Self::act_go_to))
            .on_action(cx.listener(|this, _: &FocusFilter, window, cx| {
                if this.screen == Screen::Analyzer {
                    this.filter.update(cx, |f, cx| f.focus(window, cx));
                }
            }))
            .on_action(cx.listener(|this, _: &ExpandAll, _, cx| this.details.update(cx, |d, cx| d.set_all(true, cx))))
            .on_action(cx.listener(|this, _: &CollapseAll, _, cx| this.details.update(cx, |d, cx| d.set_all(false, cx))))
            .on_action(cx.listener(|this, _: &GoFirst, _, cx| this.act_go_edge(false, cx)))
            .on_action(cx.listener(|this, _: &GoLast, _, cx| this.act_go_edge(true, cx)))
            .on_action(cx.listener(|_, _: &About, window, cx| {
                window.push_notification(
                    Notification::info(format!(
                        "Version {}. A native packet analyzer for Windows. Capture uses Wireshark's dumpcap.",
                        env!("CARGO_PKG_VERSION")
                    ))
                    .title("Packetide"),
                    cx,
                )
            }))
            .on_drop(cx.listener(|this, paths: &ExternalPaths, window, cx| {
                if let Some(p) = paths.paths().first() {
                    this.open_path(p.clone(), window, cx);
                }
            }))
            .child(self.render_title(cx))
            .child(body)
    }
}

fn section_title(t: &'static str) -> impl IntoElement {
    div()
        .text_sm()
        .font_weight(FontWeight::MEDIUM)
        .text_color(PALETTE().muted)
        .px_3()
        .child(t)
}

fn placeholder(t: &'static str) -> impl IntoElement {
    div()
        .size_full()
        .flex()
        .items_center()
        .justify_center()
        .text_color(PALETTE().subtle)
        .child(t)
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
                        "tab" => this.select_detail_tab(arg.parse().unwrap_or(0), cx),
                        "expand" => this.details.update(cx, |d, cx| d.set_all(true, cx)),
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
