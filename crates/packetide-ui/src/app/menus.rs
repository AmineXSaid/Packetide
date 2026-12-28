//! Wireshark's menu bar and shortcuts. Items whose feature isn't built yet stay visible but
//! disabled, and menus that need later work say so at the top.

use gpui_base::actions::{SelectLeft, SelectRight};
use gpui_kit::component::button::{Button, ButtonVariants as _};
use gpui_kit::component::menu::PopupMenu;
use gpui_kit::component::{Sizable as _, h_flex};
use gpui_kit::*;

use super::stream::follow_menu;
use super::*;
use crate::settings::{Density, Layout, Memory, ThemeChoice, TimeFormat};
use crate::theme::BODY;
use packetide_engine::StreamOf;

actions!(
    packetide,
    [
        OpenFile,
        CloseFile,
        SaveAs,
        ExportPackets,
        ExportText,
        ShowObjects,
        ExportKeys,
        ExportBytes,
        MergeCaptures,
        Reload,
        Quit,
        ToggleCapture,
        RestartCapture,
        CaptureOptions,
        GoToPacket,
        GoBack,
        GoForward,
        GoNext,
        GoPrevious,
        GoFirst,
        GoLast,
        AutoScroll,
        FocusFilter,
        /// Makes a column of the field selected in the details.
        ApplyColumn,
        DecodePacketAs,
        EditPreferences,
        FindPacket,
        FindNext,
        FindPrevious,
        ToggleMark,
        MarkShown,
        UnmarkShown,
        NextMark,
        PreviousMark,
        ToggleReference,
        ClearReferences,
        NextReference,
        PreviousReference,
        NextInConversation,
        PreviousInConversation,
        /// Follows the selected packet's stream of its highest protocol.
        FollowStream,
        FollowTcp,
        FollowUdp,
        FollowTls,
        FollowHttp,
        ShowProperties,
        ShowHierarchy,
        ShowConversations,
        ShowEndpoints,
        ShowGraph,
        ShowExperts,
        /// DoIP and SOME/IP sessions, as a table or on a timeline.
        ShowSessions,
        ShowTimeline,
        /// Copies from the pane that has the focus.
        CopyFocused,
        CopyText,
        CopyCsv,
        CopyDescription,
        CopyName,
        CopyValue,
        CopyFilter,
        TimeDate,
        TimeDay,
        TimeUtcDate,
        TimeUtcDay,
        TimeEpoch,
        TimeStart,
        TimeCaptured,
        TimeDisplayed,
        /// Takes the marked suggestion of the filter bar.
        AcceptSuggestion,
        MenuBar,
        FocusNextPane,
        FocusPrevPane,
        ExpandAll,
        CollapseAll,
        ToggleColorize,
        ZoomIn,
        ZoomOut,
        ZoomReset,
        ResizeColumns,
        ThemeSystem,
        ThemeDark,
        ThemeLight,
        DensityCompact,
        DensityDefault,
        DensityComfortable,
        LayoutStacked,
        LayoutSide,
        MemoryAuto,
        MemoryFull,
        MemoryBounded,
        About,
        /// Placeholder for menu items whose feature lands in a later milestone (always disabled).
        NotYet,
    ]
);

pub fn bind_keys(cx: &mut App) {
    cx.bind_keys([
        KeyBinding::new("ctrl-o", OpenFile, None),
        KeyBinding::new("ctrl-w", CloseFile, None),
        KeyBinding::new("ctrl-shift-s", SaveAs, None),
        KeyBinding::new("ctrl-shift-x", ExportBytes, None),
        KeyBinding::new("ctrl-r", Reload, None),
        KeyBinding::new("ctrl-q", Quit, None),
        KeyBinding::new("ctrl-e", ToggleCapture, None),
        KeyBinding::new("ctrl-k", CaptureOptions, None),
        KeyBinding::new("ctrl-g", GoToPacket, None),
        // The last binding of an action is the one its menu item shows.
        KeyBinding::new("ctrl-up", GoPrevious, None),
        KeyBinding::new("alt-left", GoBack, None),
        KeyBinding::new("ctrl-down", GoNext, None),
        KeyBinding::new("alt-right", GoForward, None),
        KeyBinding::new("ctrl-/", FocusFilter, None),
        KeyBinding::new("ctrl-f", FindPacket, None),
        KeyBinding::new("ctrl-shift-i", ApplyColumn, None),
        KeyBinding::new("ctrl-shift-p", EditPreferences, None),
        KeyBinding::new("ctrl-shift-u", DecodePacketAs, None),
        KeyBinding::new("ctrl-alt-shift-c", ShowProperties, None),
        KeyBinding::new("f3", FindNext, None),
        KeyBinding::new("ctrl-n", FindNext, None),
        KeyBinding::new("shift-f3", FindPrevious, None),
        KeyBinding::new("ctrl-b", FindPrevious, None),
        KeyBinding::new("ctrl-m", ToggleMark, None),
        KeyBinding::new("ctrl-shift-m", MarkShown, None),
        KeyBinding::new("ctrl-alt-m", UnmarkShown, None),
        KeyBinding::new("ctrl-shift-n", NextMark, None),
        KeyBinding::new("ctrl-shift-b", PreviousMark, None),
        KeyBinding::new("ctrl-t", ToggleReference, None),
        KeyBinding::new("ctrl-alt-t", ClearReferences, None),
        KeyBinding::new("ctrl-alt-n", NextReference, None),
        KeyBinding::new("ctrl-alt-b", PreviousReference, None),
        KeyBinding::new("ctrl-.", NextInConversation, None),
        KeyBinding::new("ctrl-,", PreviousInConversation, None),
        KeyBinding::new("ctrl-alt-shift-t", FollowTcp, None),
        KeyBinding::new("ctrl-alt-shift-u", FollowUdp, None),
        KeyBinding::new("ctrl-alt-shift-s", FollowTls, None),
        KeyBinding::new("ctrl-alt-shift-h", FollowHttp, None),
        KeyBinding::new("ctrl-c", CopyFocused, Some("Packetide && !Input")),
        KeyBinding::new("ctrl-shift-d", CopyDescription, None),
        KeyBinding::new("ctrl-shift-f", CopyName, None),
        KeyBinding::new("ctrl-shift-v", CopyValue, Some("Packetide && !Input")),
        KeyBinding::new("ctrl-shift-c", CopyFilter, Some("Packetide && !Input")),
        // Bound rather than handled as keys: the kit's own Tab and Enter actions run first.
        KeyBinding::new("tab", AcceptSuggestion, Some("FilterMenu > Input")),
        KeyBinding::new("enter", AcceptSuggestion, Some("FilterPick > Input")),
        KeyBinding::new("f10", MenuBar, None),
        KeyBinding::new("f6", FocusNextPane, None),
        KeyBinding::new("shift-f6", FocusPrevPane, None),
        KeyBinding::new("ctrl-right", ExpandAll, Some("Packetide && !Input")),
        KeyBinding::new("ctrl-left", CollapseAll, Some("Packetide && !Input")),
        KeyBinding::new("ctrl-home", GoFirst, Some("Packetide && !Input")),
        KeyBinding::new("ctrl-end", GoLast, Some("Packetide && !Input")),
        KeyBinding::new("ctrl-+", ZoomIn, None),
        KeyBinding::new("ctrl-=", ZoomIn, None),
        KeyBinding::new("ctrl--", ZoomOut, None),
        KeyBinding::new("ctrl-0", ZoomReset, None),
        KeyBinding::new("ctrl-shift-r", ResizeColumns, None),
    ]);
}

/// A menu being built, with items at the density's height.
struct Menu {
    m: PopupMenu,
    h: f32,
}

impl Menu {
    fn row(h: f32, label: &'static str) -> impl Fn(&mut Window, &mut App) -> Div {
        move |_, _| {
            div()
                .h(px(h))
                .flex()
                .items_center()
                .text_size(BODY)
                .whitespace_nowrap()
                .pr_4()
                .child(label)
        }
    }

    fn item(mut self, label: &'static str, action: impl Action, enabled: bool) -> Self {
        self.m =
            self.m
                .menu_element_with_disabled(Box::new(action), !enabled, Self::row(self.h, label));
        self
    }

    fn check(mut self, label: &'static str, on: bool, action: impl Action) -> Self {
        self.m = self
            .m
            .menu_element_with_check(on, Box::new(action), Self::row(self.h, label));
        self
    }

    /// Auto scroll: something to turn on only while capturing.
    fn map_live(self, can: Can) -> Self {
        const LABEL: &str = "Auto scroll in live capture";
        if can.live {
            self.check(LABEL, can.follow, AutoScroll)
        } else {
            self.item(LABEL, AutoScroll, false)
        }
    }

    fn later(self, items: &[&'static str]) -> Self {
        items.iter().fold(self, |m, l| m.item(l, NotYet, false))
    }

    /// Follow stream, for the streams the selected packet is in.
    fn follow(
        mut self,
        (shell, streams): Streams,
        window: &mut Window,
        cx: &mut Context<PopupMenu>,
    ) -> Self {
        let (f, streams) = streams.unwrap_or_default();
        self.m = follow_menu(self.m, "Follow stream", &shell, f, streams, window, cx);
        self
    }

    fn needs_m4(self, items: &[&'static str]) -> Self {
        self.note("Arrives with the analysis tools")
            .sep()
            .later(items)
    }

    fn note(mut self, text: &'static str) -> Self {
        self.m = self.m.label(text);
        self
    }

    fn sep(mut self) -> Self {
        self.m = self.m.separator();
        self
    }

    fn sub(
        mut self,
        label: &'static str,
        window: &mut Window,
        cx: &mut Context<PopupMenu>,
        f: impl Fn(Menu) -> Menu + 'static,
    ) -> Self {
        let h = self.h;
        self.m = self
            .m
            .submenu(label, window, cx, move |m, _, _| f(Menu { m, h }).m);
        self
    }
}

/// The window, and the selected packet with its streams.
type Streams = (WeakEntity<Shell>, Option<(u64, Vec<StreamOf>)>);

/// The menu that is open.
pub(super) struct OpenMenu {
    at: usize,
    popup: Entity<PopupMenu>,
    focus: FocusHandle,
    _sub: Subscription,
}

/// What decides whether a menu item can be used now.
#[derive(Clone, Copy)]
pub(super) struct Can {
    pub file: bool,
    pub live: bool,
    pub back: bool,
    pub forward: bool,
    pub follow: bool,
    /// A packet is selected, and a field of it.
    pub packet: bool,
    pub field: bool,
    pub marks: bool,
    pub references: bool,
}

const TITLES: [(&str, &str); 11] = [
    ("m-file", "File"),
    ("m-edit", "Edit"),
    ("m-view", "View"),
    ("m-go", "Go"),
    ("m-capture", "Capture"),
    ("m-analyze", "Analyze"),
    ("m-stats", "Statistics"),
    ("m-tel", "Telephony"),
    ("m-wireless", "Wireless"),
    ("m-tools", "Tools"),
    ("m-help", "Help"),
];

fn build(
    title: &str,
    m: PopupMenu,
    can: Can,
    streams: Streams,
    window: &mut Window,
    cx: &mut Context<PopupMenu>,
) -> PopupMenu {
    let s = settings::get();
    let m = Menu {
        m: m.min_w(px(200.0)),
        h: s.menu_item_h(),
    };
    let m = match title {
        "File" => m
            .item("Open…", OpenFile, true)
            .item("Close", CloseFile, can.file)
            .sep()
            .item("Save as…", SaveAs, can.file && !can.live)
            .item("Merge…", MergeCaptures, !can.live)
            .sep()
            .item("Export packets…", ExportPackets, can.file && !can.live)
            .item("Export as text…", ExportText, can.file && !can.live)
            .item("Export selected bytes…", ExportBytes, can.packet)
            .item("Export transferred files…", ShowObjects, can.file)
            .item("Export TLS keys…", ExportKeys, can.file && !can.live)
            .sep()
            .item("Quit", Quit, true),
        "Edit" => m
            .sub("Copy", window, cx, move |m| {
                m.item("Summary as text", CopyText, can.packet)
                    .item("Summary as CSV", CopyCsv, can.packet)
                    .sep()
                    .item("Description", CopyDescription, can.field)
                    .item("Field name", CopyName, can.field)
                    .item("Value", CopyValue, can.field)
                    .item("As filter", CopyFilter, can.packet)
            })
            .sep()
            .item("Find packet…", FindPacket, can.file)
            .item("Find next", FindNext, can.file)
            .item("Find previous", FindPrevious, can.file)
            .sep()
            .item("Mark or unmark packet", ToggleMark, can.packet)
            .item("Mark all displayed", MarkShown, can.file)
            .item("Unmark all displayed", UnmarkShown, can.marks)
            .item("Next mark", NextMark, can.marks)
            .item("Previous mark", PreviousMark, can.marks)
            .sep()
            .item("Set or unset time reference", ToggleReference, can.packet)
            .item("Unset all time references", ClearReferences, can.references)
            .item("Next time reference", NextReference, can.references)
            .item("Previous time reference", PreviousReference, can.references)
            .sep()
            .item("Preferences…", EditPreferences, true),
        "View" => m
            .sub("Theme", window, cx, move |m| {
                let on = |t| settings::get().theme == t;
                m.check("Same as system", on(ThemeChoice::System), ThemeSystem)
                    .check("Dark", on(ThemeChoice::Dark), ThemeDark)
                    .check("Light", on(ThemeChoice::Light), ThemeLight)
            })
            .sub("Density", window, cx, move |m| {
                let on = |d| settings::get().density == d;
                m.check("Compact", on(Density::Compact), DensityCompact)
                    .check("Default", on(Density::Default), DensityDefault)
                    .check("Comfortable", on(Density::Comfortable), DensityComfortable)
            })
            .sub("Layout", window, cx, move |m| {
                let on = |l| settings::get().layout == l;
                m.check("Stacked", on(Layout::Stacked), LayoutStacked)
                    .check("Side by side", on(Layout::Side), LayoutSide)
            })
            .sub("Time display format", window, cx, move |m| {
                let on = |t| settings::get().time == t;
                m.check("Date and time of day", on(TimeFormat::DateTime), TimeDate)
                    .check("Time of day", on(TimeFormat::TimeOfDay), TimeDay)
                    .check(
                        "UTC date and time of day",
                        on(TimeFormat::UtcDateTime),
                        TimeUtcDate,
                    )
                    .check("UTC time of day", on(TimeFormat::UtcTimeOfDay), TimeUtcDay)
                    .check("Seconds since 1970-01-01", on(TimeFormat::Epoch), TimeEpoch)
                    .sep()
                    .check(
                        "Seconds since beginning of capture",
                        on(TimeFormat::SinceStart),
                        TimeStart,
                    )
                    .check(
                        "Seconds since previous captured packet",
                        on(TimeFormat::SinceCaptured),
                        TimeCaptured,
                    )
                    .check(
                        "Seconds since previous displayed packet",
                        on(TimeFormat::SinceDisplayed),
                        TimeDisplayed,
                    )
            })
            .sep()
            .check("Colorize packet list", s.colorize, ToggleColorize)
            .map_live(can)
            .sep()
            .item("Zoom in", ZoomIn, true)
            .item("Zoom out", ZoomOut, true)
            .item("Normal size", ZoomReset, true)
            .item("Resize columns to fit", ResizeColumns, can.file)
            .sep()
            .item("Expand all", ExpandAll, can.file)
            .item("Collapse all", CollapseAll, can.file)
            .item("Next pane", FocusNextPane, can.file)
            .sep()
            .later(&["Coloring rules…"])
            .item("Reload", Reload, can.file && !can.live),
        "Go" => m
            .item("Back", GoBack, can.back)
            .item("Forward", GoForward, can.forward)
            .item("Go to packet…", GoToPacket, can.file)
            .item("Next packet", GoNext, can.file)
            .item("Previous packet", GoPrevious, can.file)
            .item("First packet", GoFirst, can.file)
            .item("Last packet", GoLast, can.file)
            .sep()
            .item(
                "Next packet in conversation",
                NextInConversation,
                can.packet,
            )
            .item(
                "Previous packet in conversation",
                PreviousInConversation,
                can.packet,
            ),
        "Capture" => m
            .item("Options…", CaptureOptions, true)
            .item(if can.live { "Stop" } else { "Start" }, ToggleCapture, true)
            .item("Restart", RestartCapture, can.live)
            .sep()
            .later(&["Capture filters…", "Refresh interfaces"]),
        "Analyze" => m
            .item("Display filter", FocusFilter, can.file)
            .item("Apply as column", ApplyColumn, can.field)
            .item("Decode as…", DecodePacketAs, can.packet)
            .follow(streams, window, cx)
            .sub("Memory use", window, cx, move |m| {
                let on = |v| settings::get().memory == v;
                m.check("Automatic", on(Memory::Auto), MemoryAuto)
                    .check("Full analysis", on(Memory::Full), MemoryFull)
                    .check("Bounded-RAM mode", on(Memory::Bounded), MemoryBounded)
            })
            .sep()
            .item("Expert information", ShowExperts, can.file)
            .sep()
            .needs_m4(&["Enabled protocols…"]),
        "Statistics" => m
            .item("Capture file properties", ShowProperties, can.file)
            .item("Protocol hierarchy", ShowHierarchy, can.file)
            .item("Conversations", ShowConversations, can.file)
            .item("Endpoints", ShowEndpoints, can.file)
            .item("I/O graph", ShowGraph, can.file)
            .item("Expert information", ShowExperts, can.file)
            .sep()
            .item("DoIP and SOME/IP sessions", ShowSessions, can.file)
            .item("Timeline of sessions", ShowTimeline, can.file),
        "Telephony" => m.needs_m4(&["VoIP calls", "RTP streams", "SIP flows"]),
        "Wireless" => m.needs_m4(&["Bluetooth ATT server attributes", "WLAN traffic"]),
        "Tools" => m.needs_m4(&["Firewall ACL rules", "Lua console"]),
        _ => m.item("About Packetide", About, true),
    };
    m.m
}

impl Shell {
    pub(super) fn can(&self, cx: &App) -> Can {
        let c = self
            .capture
            .as_ref()
            .filter(|_| self.screen == Screen::Analyzer);
        let s = self.table.read(cx).state.borrow();
        Can {
            file: c.is_some(),
            live: c.is_some_and(|c| c.live.is_some() && c.is_indexing()),
            back: c.is_some() && self.history.can_go(-1),
            forward: c.is_some() && self.history.can_go(1),
            follow: s.follow_tail,
            packet: c.is_some() && s.selected.is_some(),
            field: c.is_some() && self.details.read(cx).picked_field().is_some(),
            marks: !s.marked.is_empty(),
            references: s.marked.refs().next().is_some(),
        }
    }

    /// Opens menu `i`, or closes the open one.
    fn set_menu(&mut self, i: Option<usize>, window: &mut Window, cx: &mut Context<Self>) {
        let old = self.menu.take();
        // What had the focus before the first menu opened gets it back, and the action.
        let focus = match &old {
            Some(m) => m.focus.clone(),
            None => window.focused(cx).unwrap_or_else(|| self.focus.clone()),
        };
        cx.notify();
        let Some(i) = i else {
            if old.is_some() {
                window.focus(&focus, cx);
            }
            return;
        };
        let (can, back) = (self.can(cx), focus.clone());
        let streams = (cx.weak_entity(), self.streams(cx));
        let popup = PopupMenu::build(window, cx, move |m, window, cx| {
            build(
                TITLES[i].1,
                m.action_context(back),
                can,
                streams,
                window,
                cx,
            )
        });
        let sub = cx.subscribe_in(&popup, window, |this, m, _: &DismissEvent, _, cx| {
            // The menu has given the focus back by itself.
            this.menu.take_if(|o| o.popup == *m);
            cx.notify();
        });
        window.focus(&popup.focus_handle(cx), cx);
        self.menu = Some(OpenMenu {
            at: i,
            popup,
            focus,
            _sub: sub,
        });
    }

    fn move_menu(&mut self, by: usize, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(m) = &self.menu {
            let next = (m.at + by) % TITLES.len();
            self.set_menu(Some(next), window, cx);
        }
    }

    /// F10, or Alt on its own.
    pub(super) fn toggle_menu_bar(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let open = self.menu.is_none().then_some(0);
        self.set_menu(open, window, cx);
    }

    /// Alt and a menu's letter opens it: Wireshark's letters, in the order of the titles.
    pub(super) fn on_menu_letter(
        &mut self,
        ev: &KeyDownEvent,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        const LETTERS: &str = "fevgcasywth";
        self.alt_alone = false;
        let key = &ev.keystroke;
        if key.modifiers == Modifiers::alt()
            && key.key.len() == 1
            && let Some(i) = LETTERS.find(key.key.as_str())
        {
            cx.stop_propagation();
            window.prevent_default();
            self.set_menu(Some(i), window, cx);
        }
    }

    /// Notices Alt pressed and let go with nothing in between.
    pub(super) fn on_modifiers(
        &mut self,
        ev: &ModifiersChangedEvent,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let m = ev.modifiers;
        // Not where Alt is what is left of AltGr or of Alt+Shift.
        let before = std::mem::replace(&mut self.modifiers, m);
        if m == Modifiers::alt() {
            // (One press can be told of twice.)
            self.alt_alone |= !before.modified();
        } else if std::mem::take(&mut self.alt_alone) && !m.modified() {
            self.toggle_menu_bar(window, cx);
        }
    }

    pub(super) fn render_menu_bar(&self, cx: &mut Context<Self>) -> impl IntoElement + use<> {
        let open = self.menu.as_ref().map(|m| (m.at, m.popup.clone()));
        h_flex()
            .h(px(26.0))
            .flex_none()
            .px(px(6.0))
            .gap(px(2.0))
            .key_context("MenuBar")
            .on_action(cx.listener(|this, _: &SelectLeft, window, cx| {
                this.move_menu(TITLES.len() - 1, window, cx)
            }))
            .on_action(
                cx.listener(|this, _: &SelectRight, window, cx| this.move_menu(1, window, cx)),
            )
            .children(TITLES.iter().enumerate().map(|(i, (id, label))| {
                let popup = open
                    .as_ref()
                    .filter(|(at, _)| *at == i)
                    .map(|(_, m)| m.clone());
                let on = popup.is_some();
                div()
                    .id(*id)
                    .relative()
                    .child(
                        Button::new("title")
                            .tab_stop(false)
                            .ghost()
                            .small()
                            .label(*label)
                            .text_size(BODY)
                            .when(on, |b| b.bg(palette().hover))
                            // Before the open menu sees a press outside it, and closes.
                            .capture_any_mouse_down(cx.listener(
                                move |this, ev: &MouseDownEvent, window, cx| {
                                    if ev.button == MouseButton::Left {
                                        window.prevent_default();
                                        cx.stop_propagation();
                                        this.set_menu((!on).then_some(i), window, cx);
                                    }
                                },
                            )),
                    )
                    .on_hover(cx.listener(move |this, over: &bool, window, cx| {
                        if *over && this.menu.as_ref().is_some_and(|m| m.at != i) {
                            this.set_menu(Some(i), window, cx);
                        }
                    }))
                    .when_some(popup, |d, m| {
                        d.child(
                            deferred(
                                anchored()
                                    .anchor(Anchor::TopLeft)
                                    .snap_to_window_with_margin(px(8.0))
                                    .child(div().occlude().mt(px(2.0)).child(m)),
                            )
                            .with_priority(1),
                        )
                    })
            }))
    }
}
