//! Context menus of the packet list, the details and the bytes, with Wireshark's items in
//! Wireshark's order. What the worker has to say about the packet or field is fetched before
//! the menu opens, so that no item changes under the pointer.

use gpui_kit::component::menu::{PopupMenu, PopupMenuItem};
use packetide_engine::About;

use super::packets::about_cell;
use super::stream::follow_menu;
use super::*;
use crate::panes::hex_view::{self, CopyAs};

/// The menu opens without the worker's answer after this long.
const ANSWER: Duration = Duration::from_millis(400);

/// An open context menu.
pub(super) struct ContextMenu {
    popup: Entity<PopupMenu>,
    at: Point<Pixels>,
    _sub: Subscription,
}

/// How a filter from a menu is put together with the one in the bar.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Join {
    Plain,
    Not,
    And,
    Or,
    AndNot,
    OrNot,
}

const JOINS: [(&str, Join); 6] = [
    ("Selected", Join::Plain),
    ("Not Selected", Join::Not),
    ("…and Selected", Join::And),
    ("…or Selected", Join::Or),
    ("…and not Selected", Join::AndNot),
    ("…or not Selected", Join::OrNot),
];

impl Join {
    fn needs_current(self) -> bool {
        !matches!(self, Join::Plain | Join::Not)
    }

    fn filter(self, current: &str, new: &str) -> String {
        let current = current.trim();
        match self {
            Join::Plain => new.into(),
            Join::Not => format!("!({new})"),
            Join::And if !current.is_empty() => format!("({current}) && ({new})"),
            Join::Or if !current.is_empty() => format!("({current}) || ({new})"),
            Join::AndNot if !current.is_empty() => format!("({current}) && !({new})"),
            Join::OrNot if !current.is_empty() => format!("({current}) || !({new})"),
            Join::And | Join::Or => new.into(),
            Join::AndNot | Join::OrNot => format!("!({new})"),
        }
    }
}

/// `text` for a menu, cut if it is long.
fn short(text: &str) -> String {
    const MAX: usize = 60;
    match text.char_indices().nth(MAX) {
        Some((i, _)) => format!("{}…", &text[..i]),
        None => text.into(),
    }
}

pub(super) fn item(
    label: impl Into<SharedString>,
    enabled: bool,
    f: impl Fn(&mut Window, &mut App) + 'static,
) -> PopupMenuItem {
    PopupMenuItem::new(label)
        .disabled(!enabled)
        .on_click(move |_, window, cx| f(window, cx))
}

/// "2 bytes".
fn bytes(n: usize) -> String {
    format!(
        "{} byte{}",
        thousands(n as u64),
        if n == 1 { "" } else { "s" }
    )
}

/// One item per way of copying `data`.
fn copy_bytes(mut m: PopupMenu, data: &Arc<Vec<u8>>, range: std::ops::Range<usize>) -> PopupMenu {
    for (label, how) in CopyAs::ALL {
        let (data, range) = (data.clone(), range.clone());
        m = m.item(item(label, true, move |_, cx| {
            let text = hex_view::copy_text(&data[range.clone()], how);
            cx.write_to_clipboard(ClipboardItem::new_string(text));
        }));
    }
    m
}

/// Conversation Filter: one item per conversation the packet belongs to.
fn conversation_menu(
    m: PopupMenu,
    shell: &WeakEntity<Shell>,
    conversations: Vec<(String, String)>,
    window: &mut Window,
    cx: &mut Context<PopupMenu>,
) -> PopupMenu {
    if conversations.is_empty() {
        return m.item(item("Conversation Filter", false, |_, _| {}));
    }
    let shell = shell.clone();
    m.submenu("Conversation Filter", window, cx, move |mut m, _, _| {
        for (name, filter) in &conversations {
            let (shell, filter) = (shell.clone(), filter.clone());
            m = m.item(item(name.clone(), true, move |window, cx| {
                let _ = shell.update(cx, |s, cx| s.use_filter(&filter, true, window, cx));
            }));
        }
        m
    })
}

pub(super) fn copy(label: &'static str, text: Option<String>) -> PopupMenuItem {
    let enabled = text.as_ref().is_some_and(|t| !t.is_empty());
    item(label, enabled, move |_, cx| {
        let text = text.clone().unwrap_or_default();
        cx.write_to_clipboard(ClipboardItem::new_string(text));
    })
}

/// Apply as Filter and Prepare as Filter for `filter`.
pub(super) fn filter_menus(
    mut m: PopupMenu,
    shell: &WeakEntity<Shell>,
    filter: &str,
    current: &str,
    window: &mut Window,
    cx: &mut Context<PopupMenu>,
) -> PopupMenu {
    for (title, apply) in [("Apply as Filter", true), ("Prepare as Filter", false)] {
        if filter.is_empty() {
            m = m.item(item(title, false, |_, _| {}));
            continue;
        }
        let (shell, filter) = (shell.clone(), filter.to_string());
        let current = current.trim().to_string();
        m = m.submenu(title, window, cx, move |mut m, _, _| {
            m = m.label(short(&filter)).separator();
            for (label, join) in JOINS {
                let (shell, text) = (shell.clone(), join.filter(&current, &filter));
                let enabled = !(join.needs_current() && current.is_empty());
                m = m.item(item(label, enabled, move |window, cx| {
                    let _ = shell.update(cx, |s, cx| s.use_filter(&text, apply, window, cx));
                }));
            }
            m
        });
    }
    m
}

impl Shell {
    /// Puts `text` in the filter bar, and applies it if asked to.
    pub(super) fn use_filter(
        &mut self,
        text: &str,
        apply: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.filter
            .update(cx, |f, cx| f.set_value(text.to_string(), window, cx));
        self.on_filter_change(text, cx);
        self.ac = None;
        if apply {
            self.apply_filter(window, cx);
        } else {
            self.filter.update(cx, |f, cx| f.focus(window, cx));
        }
        cx.notify();
    }

    pub(super) fn open_context(
        &mut self,
        at: Point<Pixels>,
        window: &mut Window,
        cx: &mut Context<Self>,
        build: impl FnOnce(PopupMenu, &mut Window, &mut Context<PopupMenu>) -> PopupMenu + 'static,
    ) {
        let back = window.focused(cx).unwrap_or_else(|| self.focus.clone());
        let popup = PopupMenu::build(window, cx, move |m, window, cx| {
            build(m.action_context(back).min_w(px(200.0)), window, cx)
        });
        let sub = cx.subscribe_in(&popup, window, |this, m, _: &DismissEvent, _, cx| {
            this.context.take_if(|o| o.popup == *m);
            cx.notify();
        });
        window.focus(&popup.focus_handle(cx), cx);
        self.context = Some(ContextMenu {
            popup,
            at,
            _sub: sub,
        });
        cx.notify();
    }

    pub(super) fn render_context(&self) -> Option<impl IntoElement + use<>> {
        let m = self.context.as_ref()?;
        Some(
            deferred(
                anchored()
                    .position(m.at)
                    .anchor(Anchor::TopLeft)
                    .snap_to_window_with_margin(px(8.0))
                    .child(div().occlude().child(m.popup.clone())),
            )
            .with_priority(1),
        )
    }

    /// The packet list's menu for column `col` of the selected packet.
    pub(super) fn open_cell_menu(
        &mut self,
        col: usize,
        at: Point<Pixels>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let (Some(c), Some(f)) = (
            self.capture.clone(),
            self.table.read(cx).state.borrow().selected,
        ) else {
            return;
        };
        let Some(e) = c.entry(f) else { return };
        let (d, peek) = (c.dissection(), c.peek_offset(&e));
        cx.spawn_in(window, async move |this, cx| {
            let about = cx
                .background_spawn(async move { Some(about_cell(&*d?, f, peek, col, ANSWER)) })
                .await;
            let _ = this.update_in(cx, |this, window, cx| {
                // The list may show another file by now, or another packet be selected.
                let here = this.capture.as_ref().is_some_and(|n| Arc::ptr_eq(n, &c))
                    && this.table.read(cx).state.borrow().selected == Some(f);
                if here {
                    this.cell_menu(f, col, about.unwrap_or_default(), at, window, cx);
                }
            });
        })
        .detach();
    }

    fn cell_menu(
        &mut self,
        f: u64,
        col: usize,
        (about, own): (About, String),
        at: Point<Pixels>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let (texts, value) = {
            let s = self.table.read(cx).state.borrow();
            (s.row_texts(f), s.texts(f)[col].clone())
        };
        let filter = self.cell_filter(f, col, &about, own, cx);
        let (marked, reference) = {
            let s = self.table.read(cx).state.borrow();
            (s.marked.has(f), s.marked.is_ref(f))
        };
        let current = self.filter.read(cx).value().to_string();
        let shell = cx.weak_entity();
        self.open_context(at, window, cx, move |m, window, cx| {
            let action = |label, a: Box<dyn Action>| {
                item(label, true, move |window, cx| {
                    window.dispatch_action(a.boxed_clone(), cx)
                })
            };
            let m = m
                .item(action(
                    if marked {
                        "Unmark Packet"
                    } else {
                        "Mark Packet"
                    },
                    Box::new(ToggleMark),
                ))
                .item(action(
                    if reference {
                        "Unset Time Reference"
                    } else {
                        "Set Time Reference"
                    },
                    Box::new(ToggleReference),
                ))
                .separator();
            let m = filter_menus(m, &shell, &filter, &current, window, cx);
            let m = conversation_menu(m, &shell, about.conversations, window, cx);
            // These arrive with the analysis tools.
            let m = m.item(item("Colorize Conversation", false, |_, _| {}));
            let m = follow_menu(m, "Follow", &shell, f, about.streams, window, cx).separator();
            m.submenu("Copy", window, cx, move |m, _, _| {
                m.item(copy("Value", Some(value.clone())))
                    .item(copy("Summary as Text", Some(texts.join("\t"))))
                    .item(copy("Summary as CSV", Some(super::packets::csv(&texts))))
                    .item(copy("As Filter", Some(filter.clone())))
            })
            .separator()
            .item(item("Decode As…", true, |window, cx| {
                window.dispatch_action(Box::new(DecodePacketAs), cx)
            }))
        });
    }

    /// The menu of a field in the details.
    pub(super) fn open_field_menu(
        &mut self,
        field: FieldMenu,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let FieldMenu {
            node,
            label,
            value,
            abbrev,
            has_children,
            at,
        } = field;
        let ask = self.details.read(cx).ask_value(node, ANSWER);
        let shown = self.details.read(cx).frame();
        let packet = self.capture.as_ref().zip(shown).and_then(|(c, f)| {
            let peek = c.peek_offset(&c.entry(f)?);
            Some((c.dissection()?, f, peek))
        });
        cx.spawn_in(window, async move |this, cx| {
            let (v, conversations) = cx
                .background_spawn(async move {
                    let v = ask.and_then(|ask| ask().ok());
                    let (d, f, peek) = match packet {
                        // A worker too busy for the first question is for the second too.
                        Some(p) if v.is_some() => p,
                        _ => return (v, Vec::new()),
                    };
                    let about = d.engine.about(f, peek, ANSWER);
                    (v, about.map(|a| a.conversations).unwrap_or_default())
                })
                .await;
            let _ = this.update_in(cx, |this, window, cx| {
                if this.details.read(cx).frame() != shown {
                    return;
                }
                let current = this.filter.read(cx).value().to_string();
                let filter = v.as_ref().map(|v| v.filter.clone()).unwrap_or_default();
                let shell = cx.weak_entity();
                let details = this.details.downgrade();
                this.open_context(at, window, cx, move |m, window, cx| {
                    let under = |label, open| {
                        let details = details.clone();
                        item(label, has_children, move |_, cx| {
                            let _ = details.update(cx, |t, cx| t.set_under(node, open, cx));
                        })
                    };
                    let all = |label, open| {
                        let details = details.clone();
                        item(label, true, move |_, cx| {
                            let _ = details.update(cx, |t, cx| t.set_all(open, cx));
                        })
                    };
                    let m = m
                        .item(under("Expand Subtrees", true))
                        .item(under("Collapse Subtrees", false))
                        .item(all("Expand All", true))
                        .item(all("Collapse All", false))
                        .separator();
                    let (to, name, field) = (shell.clone(), label.clone(), abbrev.clone());
                    let m = m.item(item(
                        "Apply as Column",
                        // A line of text alone is no field.
                        !matches!(field.as_str(), "" | "text"),
                        move |window, cx| {
                            let _ = to.update(cx, |s, cx| s.add_column(&name, &field, window, cx));
                        },
                    ));
                    let m = filter_menus(m, &shell, &filter, &current, window, cx);
                    let m = conversation_menu(m, &shell, conversations, window, cx).separator();
                    // Without the whole value it is asked for again, with more patience.
                    let m = match v {
                        Some(v) => m.item(copy("Copy full value", Some(v.value))),
                        None => m.item(item("Copy full value", true, move |_, cx| {
                            let value = value.clone();
                            let _ = details.update(cx, |t, cx| t.copy_value(node, value, cx));
                        })),
                    };
                    m.item(copy("Copy description", Some(label)))
                        .item(copy("Copy field name", Some(abbrev)))
                        .item(copy("Copy as filter", Some(filter)))
                });
            });
        })
        .detach();
    }

    /// The bytes pane's menu: copies the selected field's bytes, or all of them.
    pub(super) fn open_bytes_menu(
        &mut self,
        at: Point<Pixels>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some((data, field)) = self.hex.read(cx).to_copy() else {
            return;
        };
        self.open_context(at, window, cx, move |m, window, cx| {
            let all = format!("All bytes, {}", bytes(data.len()));
            let Some(field) = field else {
                return copy_bytes(m.label(all), &data, 0..data.len());
            };
            let m = m.label(format!("Selected field, {}", bytes(field.len())));
            copy_bytes(m, &data, field)
                .separator()
                .submenu(all, window, cx, move |m, _, _| {
                    copy_bytes(m, &data, 0..data.len())
                })
        });
    }
}

#[cfg(test)]
mod tests {
    use super::{Join, short};

    #[test]
    fn filters_join_as_in_wireshark() {
        let j = |j: Join, cur| j.filter(cur, "b == 2");
        assert_eq!(j(Join::Plain, "a"), "b == 2");
        assert_eq!(j(Join::Not, "a"), "!(b == 2)");
        assert_eq!(j(Join::And, " a "), "(a) && (b == 2)");
        assert_eq!(j(Join::Or, "a"), "(a) || (b == 2)");
        assert_eq!(j(Join::AndNot, "a"), "(a) && !(b == 2)");
        assert_eq!(j(Join::OrNot, "a"), "(a) || !(b == 2)");
        assert_eq!(j(Join::And, ""), "b == 2");
        assert_eq!(j(Join::OrNot, ""), "!(b == 2)");
    }

    #[test]
    fn long_text_is_cut_at_a_character() {
        assert_eq!(short("ip"), "ip");
        assert_eq!(short(&"é".repeat(70)), format!("{}…", "é".repeat(60)));
    }
}
