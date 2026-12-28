//! The analyzer screen: toolbar, filter bar, the three panes and the status bar.

use std::f32::consts::TAU;

use gpui_kit::component::tooltip::Tooltip;
use gpui_kit::component::{h_resizable, resizable_panel, v_resizable};

use super::*;
use crate::assets::icon;
use crate::filter::Ink;
use crate::recents::human_size;

/// The filter bar's text column starts here: margin, edge, padding, icon and gap.
const CARET_FALLBACK_X: f32 = 45.0;

fn duration_text(d: Duration) -> String {
    let ms = d.as_millis();
    format!("{}:{:02}.{:03}", ms / 60_000, ms / 1000 % 60, ms % 1000)
}

/// One decimal, and never "100.0%" or "0.0%" unless it is.
fn percent(part: u64, all: u64) -> String {
    if all == 0 {
        return "0.0%".into();
    }
    if part > 0 && part * 1000 < all {
        return "<0.1%".into();
    }
    let tenths = (part as f64 / all as f64 * 1000.0).round() as u64;
    let tenths = match part {
        0 => 0,
        n if n == all => 1000,
        _ => tenths.clamp(1, 999),
    };
    format!("{}.{}%", tenths / 10, tenths % 10)
}

/// Text with `code` parts in the data font.
fn with_code(text: &str, color: Hsla, code: Hsla) -> StyledText {
    let mut out = String::with_capacity(text.len());
    let mut runs = Vec::new();
    for (i, part) in text.split('`').enumerate() {
        if part.is_empty() {
            continue;
        }
        out.push_str(part);
        let is_code = i % 2 == 1;
        runs.push(TextRun {
            len: part.len(),
            font: if is_code {
                theme::data_font()
            } else {
                theme::ui_font()
            },
            color: if is_code { code } else { color },
            background_color: None,
            underline: None,
            strikethrough: None,
        });
    }
    StyledText::new(out).with_runs(runs)
}

impl Shell {
    fn render_toolbar(&self, cx: &mut Context<Self>) -> impl IntoElement + use<> {
        let p = palette();
        let set = settings::get();
        let can = self.can(cx);
        let recording = can.live;
        let was_live = self.capture.as_ref().is_some_and(|c| c.live.is_some());
        let side = (set.toolbar_h() - 8.0).min(28.0);

        let tool = |name: &'static str, tip: &'static str, on: bool, action: Box<dyn Action>| {
            Button::new(name)
                .ghost()
                .w(px(side))
                .h(px(side))
                .p_0()
                .tooltip(tip)
                .disabled(!on)
                .child(icon(name).size(px(16.0)).text_color(match (on, name) {
                    (false, _) => p.disabled,
                    (true, "rec") => p.danger,
                    _ => p.secondary,
                }))
                .on_click(move |_, window, cx| {
                    window.dispatch_action(action.boxed_clone(), cx);
                })
        };
        let toggle = |b: Button, on: bool| b.when(on, |b| b.bg(p.hover));
        let sep = || {
            div()
                .w(px(1.0))
                .h(px(18.0))
                .mx(px(6.0))
                .flex_none()
                .bg(p.border)
        };

        h_flex()
            .flex_none()
            .h(px(set.toolbar_h()))
            .px_2()
            .gap(px(2.0))
            .border_b_1()
            .border_color(p.border)
            .child(tool(
                "rec",
                "Start capture (Ctrl+E)",
                !recording,
                Box::new(ToggleCapture),
            ))
            .child(tool(
                "stop",
                "Stop capture (Ctrl+E)",
                recording,
                Box::new(ToggleCapture),
            ))
            .child(tool(
                "restart",
                "Restart capture",
                was_live,
                Box::new(RestartCapture),
            ))
            .child(sep())
            .child(tool("open", "Open (Ctrl+O)", true, Box::new(OpenFile)))
            .child(tool(
                "save",
                "Save as (Ctrl+Shift+S)",
                !recording,
                Box::new(SaveAs),
            ))
            .child(tool("close", "Close (Ctrl+W)", true, Box::new(CloseFile)))
            .child(tool(
                "reload",
                "Reload (Ctrl+R)",
                !recording,
                Box::new(Reload),
            ))
            .child(sep())
            .child(tool(
                "find",
                "Find packet (Ctrl+F)",
                true,
                Box::new(FindPacket),
            ))
            .child(tool("back", "Back (Alt+Left)", can.back, Box::new(GoBack)))
            .child(tool(
                "fwd",
                "Forward (Alt+Right)",
                can.forward,
                Box::new(GoForward),
            ))
            .child(tool(
                "goto",
                "Go to packet (Ctrl+G)",
                true,
                Box::new(GoToPacket),
            ))
            .child(tool(
                "first",
                "First packet (Ctrl+Home)",
                true,
                Box::new(GoFirst),
            ))
            .child(tool(
                "last",
                "Last packet (Ctrl+End)",
                true,
                Box::new(GoLast),
            ))
            .child(toggle(
                tool(
                    "auto",
                    "Auto scroll in live capture",
                    recording,
                    Box::new(AutoScroll),
                ),
                recording && can.follow,
            ))
            .child(sep())
            .child(toggle(
                tool(
                    "color",
                    "Colorize packet list",
                    true,
                    Box::new(ToggleColorize),
                ),
                set.colorize,
            ))
            .child(tool("zin", "Zoom in (Ctrl+=)", true, Box::new(ZoomIn)))
            .child(tool("zout", "Zoom out (Ctrl+-)", true, Box::new(ZoomOut)))
            .child(tool(
                "cols",
                "Resize columns to fit (Ctrl+Shift+R)",
                true,
                Box::new(ResizeColumns),
            ))
    }

    /// The filter text in its colours, drawn over the input, whose own text is transparent.
    fn filter_ink(&self, text: &str) -> impl IntoElement + use<> {
        let p = palette();
        let input = self.filter.clone();
        let runs: Vec<TextRun> = filter::highlight(text)
            .into_iter()
            .map(|(r, ink)| TextRun {
                len: r.len(),
                font: theme::data_font(),
                color: match ink {
                    Ink::Field => p.text,
                    Ink::Operator => p.secondary,
                    Ink::Literal => p.info,
                    Ink::Function => p.accent_text,
                },
                background_color: None,
                underline: None,
                strikethrough: None,
            })
            .collect();
        let text = SharedString::from(text.to_string());
        canvas(
            |_, _, _| (),
            move |clip, _, window, cx| {
                let (at, line_h) = {
                    let s = input.read(cx);
                    let Some(b) = s.text_bounds() else { return };
                    (b.origin + s.scroll_offset(), b.size.height)
                };
                let line = window.text_system().shape_line(
                    text,
                    px(theme::tide::font::DATA_DEFAULT),
                    &runs,
                    None,
                );
                window.with_content_mask(Some(ContentMask { bounds: clip }), |window| {
                    let _ = line.paint(at, line_h, TextAlign::Left, None, window, cx);
                });
            },
        )
        .absolute()
        .inset_0()
    }

    fn render_filter(
        &mut self,
        window: &Window,
        cx: &mut Context<Self>,
    ) -> impl IntoElement + use<> {
        let p = palette();
        let set = settings::get();
        let text = self.filter.read(cx).value().to_string();
        let look = self.filter_look(&text).unwrap_or(match self.look {
            // Still being checked: keep the last look rather than flicker.
            Look::Empty | Look::Applied => Look::Checking,
            l => l,
        });
        self.look = look;
        let empty = text.is_empty();
        let (bg, edge) = match look {
            Look::Empty | Look::Checking => (p.input, p.border_strong),
            Look::Valid => (p.filter_valid, p.success),
            Look::Warn => (p.filter_warn, p.accent),
            Look::Invalid => (p.filter_invalid, p.danger),
            Look::Applied => (p.input, p.accent),
        };
        // The packet list is filtered, whatever is being typed now.
        let filtered = self.applied.is_some();
        let bar = h_flex()
            .relative()
            .flex_1()
            .h(px(set.filter_h()))
            .pl(px(13.0))
            .pr_1()
            .gap_2()
            .rounded(px(theme::tide::radius::MD))
            .border_1()
            .map(|d| {
                if self.filter.read(cx).focus_handle(cx).is_focused(window) {
                    // With the border, a 2 px ring.
                    d.border_color(p.focus).shadow(vec![BoxShadow {
                        color: p.focus,
                        offset: point(px(0.0), px(0.0)),
                        blur_radius: px(0.0),
                        spread_radius: px(1.0),
                        inset: false,
                    }])
                } else {
                    d.border_color(p.border_strong)
                }
            })
            .bg(bg)
            .when(look != Look::Empty, |d| {
                d.child(
                    div()
                        .absolute()
                        .left_0()
                        .top_0()
                        .bottom_0()
                        .w(px(3.0))
                        .bg(edge),
                )
            })
            .child(
                div()
                    .id("filter-mark")
                    .flex_none()
                    .child(icon("mark").size(px(16.0)).text_color(if filtered {
                        p.accent_text
                    } else {
                        p.secondary
                    }))
                    .when(filtered, |d| {
                        d.tooltip(|window, cx| {
                            Tooltip::new("The packet list is filtered").build(window, cx)
                        })
                    }),
            )
            .child(
                div()
                    .relative()
                    .flex_1()
                    .min_w_0()
                    .child(
                        Input::new(&self.filter)
                            .appearance(false)
                            .px_0()
                            .text_size(if empty {
                                BODY
                            } else {
                                px(theme::tide::font::DATA_DEFAULT)
                            })
                            .font(if empty {
                                theme::ui_font()
                            } else {
                                theme::data_font()
                            })
                            .when(!empty, |i| i.text_color(transparent_black())),
                    )
                    .when(!empty, |d| d.child(self.filter_ink(&text))),
            )
            .when(empty, |d| {
                d.child(
                    div()
                        .text_size(CAPTION)
                        .text_color(p.secondary)
                        .child("Ctrl+/"),
                )
            })
            .when(!empty || filtered, |d| {
                d.child(
                    Button::new("clear")
                        .ghost()
                        .small()
                        .label("Clear")
                        .on_click(cx.listener(|this, _, window, cx| this.clear_filter(window, cx))),
                )
            })
            .child(
                Button::new("apply")
                    .ghost()
                    .small()
                    .label("Apply")
                    .on_click(cx.listener(|this, _, window, cx| this.apply_filter(window, cx))),
            );

        let popover = self
            .ac
            .as_ref()
            .filter(|ac| !ac.items.is_empty())
            .map(|ac| {
                let has_worker = self.wfields.is_some();
                let rows = ac
                    .items
                    .iter()
                    .enumerate()
                    .map(|(i, (name, desc, runnable))| {
                        h_flex()
                            .id(("ac", i))
                            .h(px(set.menu_item_h()))
                            .px_2()
                            .gap_4()
                            .rounded(px(theme::tide::radius::SM))
                            .hover(|d| d.bg(p.hover))
                            .when(Some(i) == ac.sel, |d| d.bg(p.hover))
                            .child(
                                div()
                                    .flex_none()
                                    .font(theme::data_font())
                                    .text_size(px(theme::tide::font::DATA_DEFAULT))
                                    .child(name.clone()),
                            )
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .truncate()
                                    .text_size(LABEL)
                                    .text_color(p.secondary)
                                    .child(desc.clone()),
                            )
                            .when(!*runnable && !has_worker, |d| {
                                d.child(
                                    div()
                                        .flex_none()
                                        .text_size(LABEL)
                                        .text_color(p.accent_text)
                                        .child("Needs worker"),
                                )
                            })
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(move |this, _, window, cx| {
                                    if let Some(a) = &mut this.ac {
                                        a.sel = Some(i);
                                    }
                                    this.accept_completion(window, cx);
                                    cx.stop_propagation();
                                }),
                            )
                    });
                deferred(
                    div()
                        .absolute()
                        .occlude()
                        .top(px(6.0 + set.filter_h() + 2.0))
                        .left(px(CARET_FALLBACK_X - 12.0))
                        .w(px(560.0))
                        .p_1()
                        .rounded(px(theme::tide::radius::MD))
                        .border_1()
                        .border_color(p.border)
                        .bg(p.raised)
                        .children(rows)
                        .with_animation(
                            ("ac", ac.gen_),
                            motion::animation(Motion::Quick, cx),
                            |d, t| d.opacity(t),
                        ),
                )
                .with_priority(1)
            });

        let note = self.filter_note(&text).map(|n| {
            let color = match n.kind {
                NoteKind::Error => p.danger,
                NoteKind::Warn => p.accent_text,
                NoteKind::Info => p.secondary,
            };
            // Carets under the part that is wrong.
            let caret = n
                .span
                .filter(|_| n.kind == NoteKind::Error)
                .and_then(|(start, len)| {
                    let col = text.get(..start)?.chars().count();
                    let w = text
                        .get(start..start + len)
                        .map_or(1, |t| t.chars().count());
                    let s = self.filter.read(cx);
                    let x = s.text_bounds().map_or(CARET_FALLBACK_X, |b| {
                        f32::from(b.origin.x + s.scroll_offset().x)
                    });
                    Some((x + col as f32 * 7.5, "^".repeat(w.max(1))))
                });
            v_flex()
                .pb(px(6.0))
                .mt(px(-4.0))
                .text_size(LABEL)
                .text_color(color)
                .children(caret.map(|(x, marks)| {
                    div()
                        .pl(px(x))
                        .h(px(10.0))
                        .line_height(px(14.0))
                        .font(theme::data_font())
                        .text_size(px(theme::tide::font::DATA_DEFAULT))
                        .whitespace_nowrap()
                        .child(marks)
                }))
                .child(
                    div()
                        .pl(px(CARET_FALLBACK_X))
                        .pr_3()
                        .child(with_code(&n.text, color, p.text)),
                )
        });

        v_flex()
            .flex_none()
            .child(
                h_flex()
                    .relative()
                    .px_2()
                    .py(px(6.0))
                    .when_some(
                        self.ac.as_ref().filter(|ac| !ac.items.is_empty()),
                        |d, ac| {
                            d.key_context(if ac.sel.is_some() {
                                "FilterMenu FilterPick"
                            } else {
                                "FilterMenu"
                            })
                        },
                    )
                    .on_action(cx.listener(|this, _: &AcceptSuggestion, window, cx| {
                        this.accept_completion(window, cx)
                    }))
                    .capture_key_down(
                        cx.listener(|this, ev: &KeyDownEvent, _, cx| this.on_filter_key(ev, cx)),
                    )
                    .child(bar)
                    .children(popover),
            )
            .children(note)
            .children(self.render_find(window, cx))
            .child(self.render_progress(cx))
    }

    /// What is being worked on: its name and how far it is.
    fn progress(&self, cx: &App) -> Option<(&'static str, f32)> {
        let c = self.capture.as_ref()?;
        let part = |n: u64, all: u64| (n as f64 / all.max(1) as f64).clamp(0.0, 1.0) as f32;
        let d = c.dissection();
        let live = c.live.is_some() && c.is_indexing();
        // A filter waits for the whole file, so until then the file's progress is shown.
        let waiting = !live && (c.is_indexing() || d.as_ref().is_some_and(|d| d.is_busy()));
        if let Some(job) = self.job.as_ref().filter(|j| j.slow)
            && !(waiting && job.engine.is_some())
        {
            let done = job.scanned.load(Ordering::Relaxed);
            return Some(("Filtering", part(done, c.frame_count())));
        }
        if let Some(done) = self.table.read(cx).state.borrow().sorting() {
            return Some(("Sorting", done));
        }
        // Instant reopens are done before this shows.
        if live || self.opened_at.elapsed() < LOADING_GRACE {
            return None;
        }
        if c.is_indexing() {
            return Some(("Reading file", c.indexed_fraction().clamp(0.0, 1.0)));
        }
        let d = d?;
        if let Some((done, all)) = d.warming() {
            return Some(("Preparing details", part(done, all)));
        }
        d.is_running()
            .then(|| ("Analyzing", part(d.rows(), c.frame_count())))
    }

    fn render_progress(&self, cx: &App) -> impl IntoElement + use<> {
        let p = palette();
        div().h(px(2.0)).w_full().children(
            self.progress(cx)
                .map(|(_, f)| div().h_full().w(relative(f.max(0.01))).bg(p.accent)),
        )
    }

    fn render_table_area(&self, cx: &mut Context<Self>) -> impl IntoElement + use<> {
        let p = palette();
        let c = self.capture.clone();
        let count = c.as_ref().map_or(0, |c| c.frame_count());
        let live = c
            .as_ref()
            .is_some_and(|c| c.live.is_some() && c.is_indexing());
        let (rows, unseen) = {
            let s = self.table.read(cx).state.borrow();
            (
                s.row_count(),
                s.unseen_from
                    .map(|n| s.row_count().saturating_sub(n))
                    .filter(|n| *n > 0),
            )
        };
        let waiting = c
            .as_ref()
            .and_then(|c| c.live.as_ref())
            .filter(|_| count == 0 && live)
            .map(|l| format!("Waiting for packets on {}.", l.iface));
        let none = self
            .applied
            .as_ref()
            .filter(|_| rows == 0 && count > 0 && self.job.is_none());
        let empty = none
            .map(|f| {
                v_flex()
                    .gap_3()
                    .items_center()
                    .child(with_code(
                        &format!(
                            "No packets match `{}`.",
                            f.filter.text.trim().replace('`', "'")
                        ),
                        p.secondary,
                        p.text,
                    ))
                    .child(
                        Button::new("none-clear")
                            .outline()
                            .small()
                            .label("Clear filter")
                            .on_click(
                                cx.listener(|this, _, window, cx| this.clear_filter(window, cx)),
                            ),
                    )
                    .into_any_element()
            })
            .or(waiting.map(|t| div().text_color(p.secondary).child(t).into_any_element()));

        div()
            .relative()
            .size_full()
            .child(self.table.clone())
            .children(empty.map(|e| {
                div()
                    .absolute()
                    .left_0()
                    .right_0()
                    .bottom_0()
                    .top(px(crate::panes::packet_table::HEADER_H))
                    .flex()
                    .items_center()
                    .justify_center()
                    .child(e)
            }))
            .children(unseen.map(|n| {
                div()
                    .absolute()
                    .bottom(px(12.0))
                    .left_0()
                    .right_0()
                    .flex()
                    .justify_center()
                    .child(
                        Button::new("new-packets")
                            .outline()
                            .small()
                            .bg(p.raised)
                            .label(format!(
                                "{} new packet{}",
                                thousands(n),
                                if n == 1 { "" } else { "s" }
                            ))
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.table.update(cx, |t, cx| {
                                    t.state.borrow_mut().jump_to_tail();
                                    cx.notify();
                                });
                            })),
                    )
                    .with_animation(
                        "new-packets-in",
                        motion::animation(Motion::Calm, cx),
                        |d, t| d.opacity(t),
                    )
            }))
    }

    fn render_bytes(&self, cx: &mut Context<Self>) -> impl IntoElement + use<> {
        let p = palette();
        let (tabs, active) = {
            let h = self.hex.read(cx);
            (h.tabs(), h.active())
        };
        v_flex()
            .size_full()
            .bg(p.surface)
            .child(div().flex_1().min_h_0().child(self.hex.clone()))
            .when(!tabs.is_empty(), |d| {
                d.child(
                    h_flex()
                        .id("byte-tabs")
                        .flex_none()
                        .h(px(26.0))
                        .px_3()
                        .gap_4()
                        .items_stretch()
                        .border_t_1()
                        .border_color(p.border)
                        .overflow_x_scroll()
                        .font(theme::ui_medium())
                        .text_size(LABEL)
                        .children(tabs.into_iter().enumerate().map(|(i, (name, len))| {
                            let on = i == active;
                            pressable(("byte-tab", i), cx)
                                .relative()
                                .flex_none()
                                .whitespace_nowrap()
                                .text_color(if on { p.text } else { p.secondary })
                                .hover(|d| d.text_color(p.text))
                                .child(format!("{name} ({} bytes)", thousands(len as u64)))
                                .when(on, |d| {
                                    d.child(
                                        div()
                                            .absolute()
                                            .left_0()
                                            .right_0()
                                            .bottom_0()
                                            .h(px(2.0))
                                            .bg(p.accent),
                                    )
                                })
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    this.hex.update(cx, |h, cx| h.set_active(i, cx));
                                    cx.notify();
                                }))
                        })),
                )
            })
    }

    pub(super) fn render_analyzer(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let p = palette();
        let set = settings::get();
        let toolbar = self.render_toolbar(cx).into_any_element();
        let filter = self.render_filter(window, cx).into_any_element();
        let status = self.render_status(cx).into_any_element();
        let list = self.render_table_area(cx).into_any_element();
        self.sync_statistics(cx);
        self.sync_sessions(cx);
        let stats = self.statistics.as_ref().map(|s| s.view.clone());
        let sessions = self.sessions.as_ref().map(|s| s.view.clone());
        let on_top = sessions.as_ref().is_some_and(|s| s.read(cx).timeline);
        let big = stats.as_ref().is_some_and(|s| s.read(cx).big)
            || sessions.as_ref().is_some_and(|s| s.read(cx).big);
        let stats = stats.map(|s| s.into_any_element());
        let stream = self.streaming.as_ref().map(|s| s.view.clone());
        // What is there in place of the details and the bytes.
        let other = stats
            .or(stream.map(|s| s.into_any_element()))
            .or(sessions.map(|s| s.into_any_element()));
        let tree = self.details.clone().into_any_element();
        let bytes = self.render_bytes(cx).into_any_element();

        // First sizes, for this window; dragging a splitter changes them from there.
        let view = window.viewport_size();
        let h = view.height - px(56.0 + set.toolbar_h() + set.filter_h() + 14.0 + set.status_h());
        let panel = |size: Pixels, min: f32, child: AnyElement| {
            resizable_panel()
                .size(size.max(px(min)))
                .size_range(px(min)..Pixels::MAX)
                .child(child)
        };
        let panes = match (other, set.layout) {
            (Some(s), _) if big => s,
            // The packets of what is selected on the timeline are below it.
            (Some(s), Layout::Stacked) if on_top => v_resizable("panes-timeline")
                .child(panel(h * 0.66, 160.0, s))
                .child(panel(h * 0.34, 96.0, list))
                .into_any_element(),
            (Some(s), Layout::Stacked) => v_resizable("panes-stream")
                .child(panel(h * 0.38, 96.0, list))
                .child(panel(h * 0.62, 128.0, s))
                .into_any_element(),
            (Some(s), Layout::Side) => h_resizable("panes-stream-side")
                .child(panel(view.width * 0.5, 240.0, list))
                .child(panel(view.width * 0.5, 240.0, s))
                .into_any_element(),
            (_, Layout::Stacked) => v_resizable("panes-stacked")
                .child(panel(h * 0.38, 96.0, list))
                .child(panel(h * 0.36, 64.0, tree))
                .child(panel(h * 0.26, 64.0, bytes))
                .into_any_element(),
            (_, Layout::Side) => h_resizable("panes-side")
                .child(panel(view.width * 0.58, 240.0, list))
                .child(panel(
                    view.width * 0.42,
                    240.0,
                    v_resizable("panes-side-right")
                        .child(panel(h * 0.52, 64.0, tree))
                        .child(panel(h * 0.48, 64.0, bytes))
                        .into_any_element(),
                ))
                .into_any_element(),
        };

        v_flex()
            .size_full()
            .child(toolbar)
            .child(filter)
            .child(
                div()
                    .flex_1()
                    .min_h_0()
                    .border_t_1()
                    .border_color(p.border)
                    .child(panes),
            )
            .child(status)
            .into_any_element()
    }

    /// Badges on the left of the status bar: (label, colour, text colour, tooltip).
    fn status_badges(&self, c: &Capture, cx: &App) -> Vec<(String, Hsla, Hsla, SharedString)> {
        let p = palette();
        let mut out = Vec::new();
        if self.details.read(cx).is_provisional() {
            out.push((
                "Provisional".into(),
                p.accent,
                p.accent_text,
                "Shown before full analysis. Will update.".into(),
            ));
        }
        match c.dissection() {
            None => {
                if let Some(e) = c.dissect_error.lock().unwrap().clone() {
                    out.push((
                        "Frame columns only".into(),
                        p.accent,
                        p.accent_text,
                        e.into(),
                    ));
                }
            }
            Some(d) => {
                if let Pass1State::Failed(why) = d.state() {
                    out.push((
                        format!("Stopped after packet {}", thousands(d.rows())),
                        p.danger,
                        p.danger,
                        format!("{why}. The packets before that are shown.").into(),
                    ));
                }
                if d.engine.bounded() {
                    out.push((
                        "Bounded-RAM Mode".into(),
                        p.accent,
                        p.accent_text,
                        "To save memory, TCP sequence analysis (retransmissions, lost segments, relative sequence numbers), times within TCP streams and reassembled HTTP bodies are left out. For all of it: Analyze, Memory use, Full analysis."
                            .into(),
                    ));
                }
                let q = d.engine.quarantined();
                if let Some(first) = q.first() {
                    let list = q
                        .iter()
                        .take(8)
                        .map(|f| thousands(f + 1))
                        .collect::<Vec<_>>()
                        .join(", ");
                    let more = if q.len() > 8 { ", …" } else { "" };
                    out.push((
                        if q.len() == 1 {
                            format!("Quarantined frame #{}", first + 1)
                        } else {
                            format!("Quarantined {} frames", thousands(q.len() as u64))
                        },
                        p.danger,
                        p.danger,
                        format!(
                            "The dissector crashed on frame {list}{more}. Skipped so that the rest of the file could be analyzed."
                        )
                        .into(),
                    ));
                }
            }
        }
        if !self.notices.is_empty() {
            let n = self.notices.len();
            out.push((
                format!("{n} warning{}", if n == 1 { "" } else { "s" }),
                p.accent,
                p.accent_text,
                self.notices.join("\n").into(),
            ));
        }
        if let Some(e) = c.load_error() {
            out.push((
                "Some rows can't be read".into(),
                p.danger,
                p.danger,
                e.into(),
            ));
        }
        out
    }

    fn render_status(&self, cx: &mut Context<Self>) -> impl IntoElement + use<> {
        let p = palette();
        let Some(c) = self.capture.clone() else {
            return div();
        };
        // The dissection can be ahead of the index, and a filter's matches with it.
        let total = match (&self.applied, c.dissection()) {
            (Some(_), Some(d)) => c.frame_count().max(d.rows()),
            _ => c.frame_count(),
        };
        let (sel, shown) = {
            let s = self.table.read(cx).state.borrow();
            (s.selected, s.row_count())
        };
        let field = self
            .details
            .read(cx)
            .picked_field()
            .map(|(label, abbrev, n)| {
                let mut t = crate::panes::detail_tree::label_name(label).to_string();
                if !abbrev.is_empty() {
                    t.push_str(&format!(" ({abbrev})"));
                }
                if n > 0 {
                    t.push_str(&format!(
                        ", {} byte{}",
                        thousands(n as u64),
                        if n == 1 { "" } else { "s" }
                    ));
                }
                t
            });
        let left = field.unwrap_or_else(|| match sel.and_then(|f| c.entry(f).map(|e| (f, e))) {
            Some((f, e)) => format!(
                "Frame {}, {} bytes on wire",
                thousands(f + 1),
                thousands(u64::from(e.orig_len))
            ),
            None if c.live.is_some() => c.path.to_string_lossy().into_owned(),
            None => format!("{}, {}", c.path.to_string_lossy(), human_size(c.file_len)),
        });
        let live = c.live.as_ref().filter(|_| c.is_indexing());
        let capturing = live.map(|l| {
            // The one looping animation; it follows the capture's own repaints.
            let t = self.opened_at.elapsed().as_secs_f32() / 1.6;
            let o = if cx.reduce_motion() {
                1.0
            } else {
                0.65 + 0.35 * (t * TAU).cos()
            };
            badge(
                h_flex()
                    .gap(px(5.0))
                    .child(div().size(px(6.0)).rounded_full().bg(p.success).opacity(o))
                    .child(format!("Capturing on {}", l.iface)),
                p.success,
                p.success,
            )
        });
        // Once it is known of every packet: "no problems" would be a guess before.
        let overview = c.dissection().and_then(|d| d.overview());
        let worst = overview.filter(|o| o.whole).map(|o| {
            let (color, text) = match o.worst {
                8.. => (p.danger, "Worst problem found: error"),
                6..=7 => (p.accent, "Worst problem found: warning"),
                4..=5 => (p.info, "Worst problem found: note"),
                1..=3 => (p.info, "Worst problem found: chat"),
                0 => (p.success, "No problems found"),
            };
            div()
                .id("severity")
                .flex_none()
                .size(px(8.0))
                .rounded_full()
                .bg(color)
                .tooltip(move |window, cx| Tooltip::new(text).build(window, cx))
        });
        let mut counts = format!(
            "Packets: {} · Displayed: {} ({})",
            thousands(total),
            thousands(shown),
            percent(shown, total)
        );
        let marked = self.table.read(cx).state.borrow().marked.len();
        if marked > 0 {
            counts.push_str(&format!(" · Marked: {}", thousands(marked)));
        }
        if let Some(n) = c
            .live
            .as_ref()
            .map(|l| l.drops.load(Ordering::Relaxed))
            .filter(|n| *n > 0)
        {
            let all = total.saturating_add(n);
            counts.push_str(&format!(
                " · Dropped: {} ({})",
                thousands(n),
                percent(n, all)
            ));
        }
        if let Some((what, f)) = self.progress(cx) {
            counts.push_str(&format!(" · {what}: {:.0}%", (f * 100.0).floor()));
        } else if let Some((done, all)) = c.dissection().and_then(|d| d.engine.indexing()) {
            // Nothing waits for it: no progress bar.
            let part = (done * 100).checked_div(all).unwrap_or(0);
            counts.push_str(&format!(" · Indexing for faster filters: {part}%"));
        } else if let Some(t) = self.load_time.filter(|_| c.live.is_none()) {
            counts.push_str(&format!(" · Load time: {}", duration_text(t)));
        }

        h_flex()
            .flex_none()
            .h(px(settings::get().status_h()))
            .px(px(10.0))
            .gap_4()
            .border_t_1()
            .border_color(p.border)
            .font(theme::ui_medium())
            .text_size(LABEL)
            .text_color(p.secondary)
            .whitespace_nowrap()
            .child(
                h_flex()
                    .flex_1()
                    .min_w_0()
                    .gap_2()
                    .children(worst)
                    .children(capturing)
                    .children(self.status_badges(&c, cx).into_iter().enumerate().map(
                        |(i, (text, color, fg, tip))| {
                            badge(text, color, fg)
                                .id(("badge", i))
                                .tooltip(move |window, cx| {
                                    Tooltip::new(tip.clone()).build(window, cx)
                                })
                        },
                    ))
                    .child(div().flex_1().min_w_0().truncate().child(left)),
            )
            .child(div().flex_none().child(counts))
            .child(
                div()
                    .flex_none()
                    .pl_3()
                    .border_l_1()
                    .border_color(p.border)
                    .text_color(p.text)
                    .child("Profile: Default"),
            )
    }
}

#[cfg(test)]
mod tests {
    use super::{Duration, duration_text, percent};

    #[test]
    fn numbers_in_the_status_bar() {
        assert_eq!(duration_text(Duration::from_millis(3_412)), "0:03.412");
        assert_eq!(duration_text(Duration::from_millis(754_005)), "12:34.005");
        assert_eq!(percent(18_240, 12_004_331), "0.2%");
        assert_eq!(percent(1, 12_004_331), "<0.1%");
        assert_eq!(percent(12_004_330, 12_004_331), "99.9%");
        assert_eq!(percent(5, 5), "100.0%");
        assert_eq!(percent(0, 0), "0.0%");
    }
}
