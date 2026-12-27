//! Decode as: which protocol packets like the selected one are taken for.

use gpui_kit::component::scroll::ScrollableElement as _;
use packetide_engine::{Choice, DecodeTable, DecodeValue};

use super::*;
use crate::options::{self, Rule};

/// The most protocols listed at once: more are found by typing.
const LISTED: usize = 500;

/// What the dialog shows and changes. Nothing is used until "Decode".
pub(super) struct DecodeAs {
    shell: WeakEntity<Shell>,
    tables: Result<Vec<DecodeTable>, SharedString>,
    loading: bool,
    /// The table chosen, by its place.
    table: usize,
    value: Entity<InputState>,
    search: Entity<InputState>,
    /// The protocol's filter name.
    protocol: Option<String>,
    rules: Vec<Rule>,
    problem: Option<SharedString>,
    scroll: ScrollHandle,
    values_scroll: ScrollHandle,
    _subs: Vec<Subscription>,
}

/// `8888` or `8000-8080`, as Wireshark takes them for a table of numbers.
fn is_value(text: &str) -> bool {
    let number = |t: &str| {
        let t = t.trim();
        match t.strip_prefix("0x") {
            Some(hex) => u32::from_str_radix(hex, 16).ok(),
            None => t.parse::<u32>().ok(),
        }
    };
    match text.split_once('-') {
        Some((a, b)) => matches!((number(a), number(b)), (Some(a), Some(b)) if a <= b),
        None => number(text).is_some(),
    }
}

/// "UDP port 68, source", of Wireshark's "source (68→)"; "Ethertype 0x0800" of
/// "Ethertype 0x0800 as".
fn says_value(t: &DecodeTable, v: &DecodeValue) -> String {
    let label = v.label.trim();
    match label.split_whitespace().next() {
        Some(side @ ("source" | "destination")) => format!("{} {}, {side}", t.title, v.value),
        _ => label.strip_suffix(" as").unwrap_or(label).into(),
    }
}

/// Not one decoded as one protocol whatever it says.
fn has_values(t: &DecodeTable) -> bool {
    t.values.iter().any(|v| !v.value.is_empty())
}

/// The protocols whose name has `text`, those that start with it first.
fn matching<'a>(all: &'a [Choice], text: &str) -> Vec<&'a Choice> {
    let text = text.trim().to_lowercase();
    let rank = |c: &Choice| {
        let (label, value) = (c.label.to_lowercase(), c.value.to_lowercase());
        if label == text || value == text {
            Some(0)
        } else if label.starts_with(&text) || value.starts_with(&text) {
            Some(1)
        } else {
            (label.contains(&text) || value.contains(&text)).then_some(2)
        }
    };
    let mut out: Vec<_> = all.iter().filter_map(|c| Some((rank(c)?, c))).collect();
    out.sort_by_key(|(r, _)| *r);
    out.into_iter().map(|(_, c)| c).collect()
}

impl DecodeAs {
    fn new(shell: WeakEntity<Shell>, window: &mut Window, cx: &mut Context<Self>) -> Self {
        let value = cx.new(|cx| InputState::new(window, cx).placeholder("8888 or 8000-8080"));
        let search = cx.new(|cx| InputState::new(window, cx).placeholder("Find a protocol"));
        let subs = vec![
            cx.subscribe(&search, |this, _, ev: &InputEvent, cx| {
                if let InputEvent::Change = ev {
                    this.scroll.set_offset(Point::default());
                    cx.notify();
                }
            }),
            cx.subscribe(&value, |this, _, ev: &InputEvent, cx| {
                if let InputEvent::Change = ev {
                    this.problem = None;
                    cx.notify();
                }
            }),
        ];
        Self {
            shell,
            tables: Ok(Vec::new()),
            loading: true,
            table: 0,
            value,
            search,
            protocol: None,
            rules: options::get().decode_as.clone(),
            problem: None,
            scroll: ScrollHandle::new(),
            values_scroll: ScrollHandle::new(),
            _subs: subs,
        }
    }

    fn loaded(
        &mut self,
        tables: std::io::Result<Vec<DecodeTable>>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.loading = false;
        self.tables = tables.map_err(|e| format!("Couldn't read the packet: {e}").into());
        // The innermost protocol's: a port rather than an Ethernet type.
        const FIRST: [&str; 2] = ["tcp.port", "udp.port"];
        if let Ok(all) = &self.tables {
            let at = all.iter().position(|t| FIRST.contains(&t.table.as_str()));
            let at = at.unwrap_or(all.len().saturating_sub(1));
            self.choose(at, 0, window, cx);
        }
        self.search.update(cx, |i, cx| i.focus(window, cx));
        cx.notify();
    }

    fn chosen(&self) -> Option<&DecodeTable> {
        self.tables.as_ref().ok()?.get(self.table)
    }

    fn choose(&mut self, table: usize, value: usize, window: &mut Window, cx: &mut Context<Self>) {
        if table != self.table {
            self.protocol = None;
        }
        self.table = table;
        self.problem = None;
        let text = self
            .chosen()
            .and_then(|t| t.values.get(value))
            .map(|v| v.value.clone())
            .unwrap_or_default();
        self.value.update(cx, |i, cx| i.set_value(text, window, cx));
        cx.notify();
    }

    /// The rule being made. None if there is nothing to add, an error if it can't be.
    fn rule(&self, cx: &App) -> Result<Option<Rule>, SharedString> {
        let (Some(t), Some(protocol)) = (self.chosen(), self.protocol.clone()) else {
            return Ok(None);
        };
        let value = self.value.read(cx).value().trim().to_string();
        let numbers = t.values.iter().all(|v| is_value(&v.value));
        if has_values(t) && value.is_empty() {
            return Err("Enter a value, such as a port.".into());
        }
        if has_values(t) && numbers && !is_value(&value) {
            return Err(format!("{value} is no number, nor a range such as 8000-8080.").into());
        }
        if value.contains(',') {
            return Err("One value or range at a time.".into());
        }
        Ok(Some(Rule {
            table: t.table.clone(),
            title: t.title.clone(),
            value,
            protocol,
        }))
    }

    fn submit(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let mut o = (*options::get()).clone();
        o.decode_as = self.rules.clone();
        match self.rule(cx) {
            Ok(Some(r)) => o.decode(r),
            Ok(None) if o.decode_as == options::get().decode_as => {
                self.problem = Some("Choose a protocol first.".into());
                return cx.notify();
            }
            Ok(None) => {}
            Err(e) => {
                self.problem = Some(e);
                return cx.notify();
            }
        }
        let shell = self.shell.clone();
        window.defer(cx, move |window, cx| {
            window.close_dialog(cx);
            let _ = shell.update(cx, |s, cx| {
                s.change_options(o, window, cx);
                window.focus(&s.table.read(cx).focus.clone(), cx);
            });
        });
    }

    fn values(&self, cx: &mut Context<Self>) -> Vec<AnyElement> {
        let p = palette();
        let typed = self.value.read(cx).value().trim().to_string();
        let Ok(tables) = &self.tables else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for (ti, t) in tables.iter().enumerate() {
            let none = [DecodeValue {
                label: t.title.clone(),
                ..Default::default()
            }];
            let values = if t.values.is_empty() {
                &none[..]
            } else {
                &t.values
            };
            for (vi, v) in values.iter().enumerate() {
                let on = ti == self.table && v.value == typed;
                let now = match v.now.as_str() {
                    "" => "not decoded".to_string(),
                    n => format!("now {}", self.name(t, n)),
                };
                out.push(
                    picked_row(("decode-value", ti * 1000 + vi), on, &p)
                        .child(div().flex_1().min_w_0().truncate().child(says_value(t, v)))
                        .child(div().text_color(p.secondary).child(now))
                        .on_click(
                            cx.listener(move |this, _, window, cx| this.choose(ti, vi, window, cx)),
                        )
                        .into_any_element(),
                );
            }
        }
        out
    }

    fn name(&self, t: &DecodeTable, value: &str) -> String {
        let c = t.choices.iter().find(|c| c.value == value);
        c.map_or_else(|| value.to_string(), |c| c.label.clone())
    }

    fn protocols(&self, cx: &mut Context<Self>) -> Vec<AnyElement> {
        let p = palette();
        let Some(t) = self.chosen() else {
            return Vec::new();
        };
        let text = self.search.read(cx).value();
        let found = matching(&t.choices, &text);
        if found.is_empty() {
            let none = div().px_3().py_2().text_color(p.secondary);
            return vec![none.child("No such protocol").into_any_element()];
        }
        let row = |(i, c): (usize, &&Choice)| {
            let value = c.value.clone();
            picked_row(
                ("decode-protocol", i),
                self.protocol.as_ref() == Some(&c.value),
                &p,
            )
            .child(div().flex_1().min_w_0().truncate().child(c.label.clone()))
            .child(
                div()
                    .text_size(LABEL)
                    .text_color(p.secondary)
                    .font(theme::data_font())
                    .child(c.value.clone()),
            )
            .on_click(cx.listener(move |this, ev: &ClickEvent, window, cx| {
                this.protocol = Some(value.clone());
                this.problem = None;
                cx.notify();
                if ev.click_count() >= 2 {
                    this.submit(window, cx);
                }
            }))
            .into_any_element()
        };
        found.iter().take(LISTED).enumerate().map(row).collect()
    }

    fn rule_rows(&self, cx: &mut Context<Self>) -> Vec<AnyElement> {
        let p = palette();
        let row = |(i, r): (usize, &Rule)| {
            let what = match r.value.as_str() {
                "" => r.title.clone(),
                v => format!("{} {v}", r.title),
            };
            h_flex()
                .h(px(30.0))
                .gap_3()
                .child(div().flex_1().min_w_0().truncate().child(what))
                .child(
                    div()
                        .text_color(p.secondary)
                        .child(format!("as {}", r.protocol)),
                )
                .child(
                    Button::new(("remove-rule", i))
                        .ghost()
                        .small()
                        .label("Remove")
                        .on_click(cx.listener(move |this, _, _, cx| {
                            if i < this.rules.len() {
                                this.rules.remove(i);
                            }
                            this.problem = None;
                            cx.notify();
                        })),
                )
                .into_any_element()
        };
        self.rules.iter().enumerate().map(row).collect()
    }
}

/// A row of a list with one chosen.
pub(super) fn picked_row(id: impl Into<ElementId>, on: bool, p: &theme::Palette) -> Stateful<Div> {
    h_flex()
        .id(id)
        .relative()
        .w_full()
        .flex_none()
        .cursor_pointer()
        .h(px(28.0))
        .px_3()
        .gap_3()
        .map(|d| match on {
            true => d.bg(p.selected).child(
                div()
                    .absolute()
                    .left_0()
                    .top_0()
                    .bottom_0()
                    .w(px(2.0))
                    .bg(p.accent),
            ),
            false => d.hover(|d| d.bg(p.hover)),
        })
}

/// A list of a dialog, `h` high at most.
fn boxed(id: &'static str, h: f32, scroll: &ScrollHandle, rows: Vec<AnyElement>) -> Div {
    let p = palette();
    div()
        .relative()
        .border_1()
        .border_color(p.border)
        .bg(p.surface)
        .child(
            v_flex()
                .id(id)
                .max_h(px(h))
                .overflow_y_scroll()
                .track_scroll(scroll)
                .children(rows),
        )
        .vertical_scrollbar(scroll)
}

impl Render for DecodeAs {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let p = palette();
        let says = |t: SharedString| div().text_color(p.secondary).child(t);
        let body = v_flex().gap_2();
        let nothing = match &self.tables {
            _ if self.loading => Some("Reading the packet…".into()),
            Err(e) => Some(e.clone()),
            Ok(t) if t.is_empty() => {
                Some("Nothing in this packet can be decoded as something else.".into())
            }
            Ok(_) => None,
        };
        let body = if let Some(n) = nothing {
            body.child(says(n))
        } else {
            let takes_value = self.chosen().is_some_and(has_values);
            let title = self.chosen().map(|t| t.title.clone()).unwrap_or_default();
            let (values, protocols) = (self.values(cx), self.protocols(cx));
            body.child("Packets with")
                .child(boxed("decode-values", 142.0, &self.values_scroll, values))
                .when(takes_value, |d| {
                    d.child(
                        h_flex()
                            .gap_3()
                            .child(div().flex_none().child(title))
                            .child(
                                Input::new(&self.value)
                                    .small()
                                    .w(px(180.0))
                                    .font(theme::data_font()),
                            ),
                    )
                })
                .child(div().mt_2().child("are decoded as"))
                .child(Input::new(&self.search))
                .child(boxed("decode-protocols", 198.0, &self.scroll, protocols))
        };
        let rules = self.rule_rows(cx);
        body.when(!rules.is_empty(), |d| {
            d.child(div().mt_2().child("Rules in use")).child(
                v_flex()
                    .id("decode-rules")
                    .max_h(px(120.0))
                    .overflow_y_scroll()
                    .children(rules),
            )
        })
        .children(
            self.problem
                .clone()
                .map(|t| div().text_color(p.danger).child(t)),
        )
    }
}

impl Shell {
    pub(super) fn act_decode_as(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let (Some(c), Some(f)) = (
            self.capture.clone(),
            self.table.read(cx).state.borrow().selected,
        ) else {
            return;
        };
        let peek = c.entry(f).and_then(|e| c.peek_offset(&e));
        let shell = cx.weak_entity();
        let view = cx.new(|cx| DecodeAs::new(shell, window, cx));
        let d = c.dissection();
        let to = view.downgrade();
        cx.spawn_in(window, async move |_, cx| {
            let r = cx
                .background_spawn(async move {
                    let none = || std::io::Error::other("the dissection engine isn't there");
                    d.ok_or_else(none)?
                        .engine
                        .decode_as(f, peek, Duration::from_secs(30))
                })
                .await;
            let _ = to.update_in(cx, |v, window, cx| v.loaded(r, window, cx));
        })
        .detach();
        window.open_dialog(cx, move |dialog, _, _| {
            let (enter, go) = (view.clone(), view.clone());
            tide_dialog(dialog, "Decode as")
                .w(px(520.0))
                .on_ok(move |_, window, cx| {
                    enter.update(cx, |v, cx| v.submit(window, cx));
                    false
                })
                .child(view.clone())
                .footer(
                    dialog_buttons().child(cancel_button()).child(
                        Button::new("decode").label("Decode").primary().on_click(
                            move |_, window, cx| go.update(cx, |v, cx| v.submit(window, cx)),
                        ),
                    ),
                )
        });
    }
}

#[cfg(test)]
mod tests {
    use super::{Choice, DecodeTable, DecodeValue, is_value, matching, says_value};

    #[test]
    fn values_are_numbers_or_ranges() {
        for ok in ["80", " 80 ", "0x1f", "8000-8080", "8000 - 8080"] {
            assert!(is_value(ok), "{ok}");
        }
        for bad in ["", "http", "80-", "90-80", "-1", "1-2-3"] {
            assert!(!is_value(bad), "{bad}");
        }
    }

    #[test]
    fn values_are_named_with_their_table() {
        let t = DecodeTable {
            title: "UDP port".into(),
            ..Default::default()
        };
        let says = |label: &str| {
            let v = DecodeValue {
                value: "68".into(),
                label: label.into(),
                ..Default::default()
            };
            says_value(&t, &v)
        };
        assert_eq!(says("source (68→)"), "UDP port 68, source");
        assert_eq!(says("Ethertype 0x0800 as"), "Ethertype 0x0800");
    }

    #[test]
    fn the_protocol_typed_comes_first() {
        let c = |label: &str, value: &str| Choice {
            label: label.into(),
            value: value.into(),
        };
        let all = [c("DoHTTP", "a"), c("HTTP2", "http2"), c("HTTP", "http")];
        let names = |t| {
            let found = matching(&all, t);
            found.iter().map(|c| c.label.clone()).collect::<Vec<_>>()
        };
        assert_eq!(names("http"), ["HTTP", "HTTP2", "DoHTTP"]);
        assert_eq!(names(""), ["DoHTTP", "HTTP2", "HTTP"]);
        assert!(names("x").is_empty());
    }
}
