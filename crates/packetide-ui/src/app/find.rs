//! Find packet: the bar under the display filter, and the search behind it. The worker
//! searches the packets shown; the next one found is selected as soon as it is known, and
//! the search goes on for the number of all of them while the bar is open.

use gpui_kit::component::tooltip::Tooltip;
use packetide_engine::{FindHow, FindIn, Search};

use super::*;
use crate::assets::icon;
use crate::search::{Found, Step};

/// Where to look.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Place {
    List,
    Details,
    Bytes,
    Filter,
}

/// What the text is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Kind {
    Text,
    Regex,
    Hex,
}

const PLACES: [(&str, &str, Place); 4] = [
    (
        "Packet list",
        "Source, Destination, Protocol and Info",
        Place::List,
    ),
    ("Details", "The text of every field", Place::Details),
    ("Bytes", "The packet as captured", Place::Bytes),
    (
        "Filter",
        "Packets that a display filter matches",
        Place::Filter,
    ),
];

const KINDS: [(&str, &str, Kind); 3] = [
    ("Text", "Text as it is written", Kind::Text),
    ("Regex", "A regular expression", Kind::Regex),
    (
        "Hex",
        "Bytes in hexadecimal, such as 02 fd 80 01",
        Kind::Hex,
    ),
];

/// A backward search starts with this many packets, and takes four times as many each time.
const FIRST_CHUNK: u64 = 4096;

/// What was searched for, and among which packets.
#[derive(Clone, Debug, PartialEq)]
struct Query {
    text: String,
    place: Place,
    kind: Kind,
    case: bool,
    /// For `${field}` in a filter.
    selected: Option<u64>,
    view: u64,
}

struct Run {
    gen_: u64,
    engine: (Arc<Dissection>, u32),
    /// Hits not in [`Found`] yet.
    hits: Vec<u64>,
    /// Searched up to here, and the last packet it is for.
    at: u64,
    to: u64,
    _task: Task<()>,
}

/// The packet to go to, once it is found.
#[derive(Clone, Copy)]
struct Goal {
    from: Option<u64>,
    back: bool,
}

pub(super) struct Find {
    pub(super) input: Entity<InputState>,
    open: bool,
    gen_: u64,
    place: Place,
    kind: Kind,
    case: bool,
    query: Option<Query>,
    found: Found,
    goal: Option<Goal>,
    chunk: u64,
    run: Option<Run>,
    /// Nothing was found, or this went wrong.
    problem: Option<SharedString>,
}

impl Find {
    pub(super) fn new(window: &mut Window, cx: &mut Context<Shell>) -> Self {
        Self {
            input: cx.new(|cx| InputState::new(window, cx).placeholder("Find in packets…")),
            open: false,
            gen_: 0,
            place: Place::List,
            kind: Kind::Text,
            case: false,
            query: None,
            found: Found::default(),
            goal: None,
            chunk: FIRST_CHUNK,
            run: None,
            problem: None,
        }
    }

    fn stop(&mut self) {
        if let Some(r) = self.run.take() {
            r.engine.0.engine.cancel_filter(r.engine.1);
        }
    }

    /// Forgets what was found.
    pub(super) fn reset(&mut self) {
        self.stop();
        self.query = None;
        self.found = Found::default();
        self.goal = None;
        self.problem = None;
    }
}

/// Bytes written as `02fd8001`, `02 fd 80 01` or `02:fd:80:01`.
fn parse_hex(text: &str) -> Option<Vec<u8>> {
    let digits: Vec<u8> = text
        .trim()
        .trim_start_matches("0x")
        .bytes()
        .filter(|b| !matches!(b, b' ' | b':' | b'-' | b',' | b'.'))
        .collect();
    if digits.is_empty() || digits.len() % 2 == 1 {
        return None;
    }
    let digit = |b: u8| (b as char).to_digit(16);
    digits
        .chunks(2)
        .map(|d| Some((digit(d[0])? * 16 + digit(d[1])?) as u8))
        .collect()
}

fn hex_escaped(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("\\x{b:02x}")).collect()
}

/// `text` between a display filter's quotes.
fn quoted(text: &str) -> String {
    format!("\"{}\"", text.replace('\\', "\\\\").replace('"', "\\\""))
}

impl Query {
    /// What the worker is to look for, and where.
    fn search(&self) -> Result<(String, FindIn), &'static str> {
        let t = &self.text;
        let filter = match (self.place, self.kind) {
            (Place::Filter, _) => t.clone(),
            (Place::List, _) => return Ok((t.clone(), FindIn::List)),
            (Place::Details, _) => return Ok((t.clone(), FindIn::Details)),
            (_, Kind::Hex) => {
                let bytes =
                    parse_hex(t).ok_or("Enter pairs of hex digits, such as 02 fd 80 01.")?;
                format!("frame contains \"{}\"", hex_escaped(&bytes))
            }
            (_, Kind::Text) if self.case => format!("frame contains {}", quoted(t)),
            (_, Kind::Text) => format!("frame matches {}", quoted(&regex::escape(t))),
            // A filter's own way is any case.
            (_, Kind::Regex) if self.case => {
                format!("frame matches {}", quoted(&format!("(?-i){t}")))
            }
            (_, Kind::Regex) => format!("frame matches {}", quoted(t)),
        };
        Ok((filter, FindIn::Filter))
    }

    fn how(&self) -> FindHow {
        FindHow {
            case: self.case,
            regex: self.kind == Kind::Regex,
            displayed: false,
        }
    }

    /// Finds the bytes again in a packet, to show where they are.
    fn bytes(&self) -> Option<regex::bytes::Regex> {
        let re = match self.kind {
            _ if self.place != Place::Bytes => return None,
            Kind::Hex => hex_escaped(&parse_hex(&self.text)?),
            Kind::Text => regex::escape(&self.text),
            Kind::Regex => self.text.clone(),
        };
        regex::bytes::RegexBuilder::new(&re)
            .case_insensitive(!self.case && self.kind != Kind::Hex)
            .unicode(self.kind == Kind::Text)
            .build()
            .ok()
    }
}

impl Shell {
    pub(super) fn act_find(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.screen != Screen::Analyzer {
            return;
        }
        if !self.find.open {
            self.find.open = true;
            self.find.gen_ = self.next_gen();
        }
        self.find.input.update(cx, |i, cx| {
            i.focus(window, cx);
            i.select_all(window, cx);
        });
        cx.notify();
    }

    /// Closes the bar. The search stops, but can be taken up again.
    fn close_find(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.find.open = false;
        self.find.goal = None;
        self.find.stop();
        let list = self.table.read(cx).focus.clone();
        window.focus(&list, cx);
        cx.notify();
    }

    /// Goes to the next packet with what is in the bar, or the one before.
    pub(super) fn find_go(&mut self, back: bool, window: &mut Window, cx: &mut Context<Self>) {
        let text = self.find.input.read(cx).value().to_string();
        if self.screen != Screen::Analyzer {
            return;
        }
        if text.is_empty() {
            return self.act_find(window, cx);
        }
        let (selected, view) = {
            let s = self.table.read(cx).state.borrow();
            (s.selected, s.view)
        };
        let (place, kind) = (self.find.place, self.find.kind);
        let reads_selected = place == Place::Filter && text.contains("${");
        let query = Query {
            text,
            place,
            // Only bytes are written in hexadecimal.
            kind: match kind {
                Kind::Hex if place != Place::Bytes => Kind::Text,
                k => k,
            },
            case: self.find.case,
            selected: selected.filter(|_| reads_selected),
            view,
        };
        // A filter's reference stays what it was when the search began.
        let same = self.find.query.as_ref().is_some_and(|q| {
            let selected = q.selected;
            *q == Query {
                selected,
                ..query.clone()
            }
        });
        if !same || self.find.problem.is_some() {
            self.find.reset();
            self.find.query = Some(query);
        }
        self.find.chunk = FIRST_CHUNK;
        self.find.goal = Some(Goal {
            from: selected,
            back,
        });
        self.keep_finding(cx);
        cx.notify();
    }

    /// Goes to the packet asked for if it is known, and has the worker look on.
    fn keep_finding(&mut self, cx: &mut Context<Self>) {
        let Some(total) = self.capture.as_ref().map(|c| c.frame_count()) else {
            return;
        };
        let f = &mut self.find;
        if let Some(goal) = f.goal {
            match f.found.step(goal.from, goal.back, total, f.chunk) {
                Step::Hit(frame) => {
                    f.goal = None;
                    self.show_hit(frame, cx);
                }
                Step::Nothing => {
                    f.goal = None;
                    f.problem = Some("No packet found".into());
                }
                Step::Look(from, to) => {
                    // The search under way is about to get there.
                    if f.run.as_ref().is_some_and(|r| r.at == from) {
                        return;
                    }
                    f.chunk = f.chunk.saturating_mul(4);
                    return self.look(from, to, cx);
                }
            }
        }
        if self.find.open && self.find.run.is_none() && self.find.problem.is_none() {
            let at = self.table.read(cx).state.borrow().selected.unwrap_or(0);
            if let Some((from, to)) = self.find.found.rest(at, total) {
                self.look(from, to, cx);
            }
        }
        cx.notify();
    }

    /// Searches packets `from` to `to`.
    fn look(&mut self, from: u64, to: u64, cx: &mut Context<Self>) {
        self.find.stop();
        let Some(q) = self.find.query.clone() else {
            return;
        };
        let ready = if self.engine_pending() {
            Err("Wait for the first packets.")
        } else {
            self.filter_engine()
                .ok_or("Searching needs the dissection worker, which isn't running.")
        };
        let (d, (what, place)) = match ready.and_then(|d| Ok((d, q.search()?))) {
            Ok(r) => r,
            Err(why) => {
                self.find.goal = None;
                self.find.problem = Some(why.into());
                return cx.notify();
            }
        };
        // The worker knows which packets are shown once it has run the filter to its end.
        let displayed = self.job.is_none()
            && self
                .applied
                .as_ref()
                .is_some_and(|a| a.settled && a.by == Some(d.engine.incarnation()));
        let search = Search {
            what,
            place,
            how: FindHow {
                displayed,
                ..q.how()
            },
            from,
            to: Some(to),
            selected: q.selected,
        };
        let (tx, rx) = async_channel::unbounded::<FilterEvent>();
        let req = d.engine.find(&search, move |ev| {
            let _ = tx.try_send(ev);
        });
        let gen_ = self.next_gen();
        let task = cx.spawn(async move |this, cx| {
            while let Ok(ev) = rx.recv().await {
                let over = matches!(ev, FilterEvent::Done { .. });
                let r = this.update(cx, |this, cx| this.found(gen_, ev, cx));
                if over || r.is_err() {
                    break;
                }
            }
        });
        self.find.run = Some(Run {
            gen_,
            engine: (d, req),
            hits: Vec::new(),
            at: from,
            to,
            _task: task,
        });
        // Says that it is searching, if it still is then.
        cx.spawn(async move |this, cx| {
            cx.background_executor().timer(LOADING_GRACE).await;
            let _ = this.update(cx, |_, cx| cx.notify());
        })
        .detach();
    }

    fn found(&mut self, gen_: u64, ev: FilterEvent, cx: &mut Context<Self>) {
        let shows = self.table.read(cx).state.clone();
        let f = &mut self.find;
        let Some(run) = f.run.as_mut().filter(|r| r.gen_ == gen_) else {
            return;
        };
        let searched = match ev {
            FilterEvent::Matches(m) => {
                let s = shows.borrow();
                run.hits.extend(m.into_iter().filter(|h| s.shows(*h)));
                return;
            }
            FilterEvent::Progress { scanned_to, .. } => scanned_to.min(run.to + 1),
            FilterEvent::Done {
                cancelled, error, ..
            } => {
                if let Some(e) = error {
                    f.problem = Some(e.into());
                    f.goal = None;
                    f.run = None;
                    return cx.notify();
                }
                if cancelled {
                    // Another search took its place in the worker.
                    f.run = None;
                    return;
                }
                run.to + 1
            }
        };
        if searched > run.at {
            let hits = std::mem::take(&mut run.hits);
            f.found.add(&hits, run.at, searched);
            run.at = searched;
        }
        let over = run.at > run.to;
        if over {
            f.run = None;
        }
        // The last hit of a stretch is known at its end.
        if over || f.goal.is_some_and(|g| !g.back) {
            self.keep_finding(cx);
        }
        cx.notify();
    }

    fn show_hit(&mut self, frame: u64, cx: &mut Context<Self>) {
        if let Err(e) = self.go_to_packet(frame + 1, cx) {
            self.find.problem = Some(e.into());
            return;
        }
        let (Some(q), Some(c)) = (self.find.query.clone(), self.capture.clone()) else {
            return;
        };
        let bytes = q.bytes();
        if bytes.is_none() && q.place != Place::Details {
            return;
        }
        // Its field is shown once the details are this packet's.
        cx.spawn(async move |this, cx| {
            let at = cx
                .background_spawn(async move {
                    let e = c.entry_blocking(frame)?;
                    bytes.and_then(|re| re.find(&c.read_packet(&e).ok()?).map(|m| m.start()))
                })
                .await;
            for _ in 0..100 {
                let done = this.update(cx, |this, cx| {
                    if this.table.read(cx).state.borrow().selected != Some(frame) {
                        return true;
                    }
                    if this.details.read(cx).frame() != Some(frame) {
                        return false;
                    }
                    this.details.update(cx, |d, cx| match at {
                        Some(at) => d.pick_byte(0, at, cx),
                        None if q.place == Place::Details => {
                            d.seek_text(q.text.clone(), q.how(), cx)
                        }
                        None => {}
                    });
                    true
                });
                if done.unwrap_or(true) {
                    break;
                }
                let wait = cx.background_executor().timer(Duration::from_millis(20));
                wait.await;
            }
        })
        .detach();
    }

    /// "3 of 120", or what else there is to say.
    fn find_status(&self, cx: &App) -> Option<(SharedString, bool)> {
        let f = &self.find;
        if let Some(p) = &f.problem {
            return Some((p.clone(), true));
        }
        f.query.as_ref()?;
        let n = f.found.len();
        if let Some(run) = &f.run {
            let waits = run.engine.0.is_busy() && !run.engine.0.engine.is_live();
            return Some((
                if waits {
                    "Searching once every packet is analyzed…".into()
                } else if n == 0 {
                    "Searching…".into()
                } else {
                    format!("{} so far", thousands(n)).into()
                },
                false,
            ));
        }
        let total = self.capture.as_ref().map_or(0, |c| c.frame_count());
        if f.found.rest(0, total).is_some() {
            return Some((format!("{} so far", thousands(n)).into(), false));
        }
        let at = self.table.read(cx).state.borrow().selected;
        let text = match at.and_then(|at| f.found.place(at)) {
            Some(i) => format!("{} of {}", thousands(i), thousands(n)),
            None => recents::packets(n),
        };
        Some((text.into(), false))
    }

    pub(super) fn render_find(
        &self,
        window: &Window,
        cx: &mut Context<Self>,
    ) -> Option<impl IntoElement + use<>> {
        if !self.find.open {
            return None;
        }
        let p = palette();
        let set = settings::get();
        let f = &self.find;
        let choice =
            |id: &'static str, label: &'static str, tip: &'static str, on: bool, enabled: bool| {
                Button::new(id)
                    .ghost()
                    .small()
                    .label(label)
                    .tooltip(tip)
                    .disabled(!enabled)
                    .when(on, |b| b.bg(p.hover).text_color(p.text))
            };
        let group = || {
            h_flex()
                .flex_none()
                .gap(px(2.0))
                .p(px(1.0))
                .rounded(px(theme::tide::radius::MD))
                .border_1()
                .border_color(p.border)
        };
        let places = group().children(PLACES.map(|(label, tip, place)| {
            choice(label, label, tip, f.place == place, true).on_click(cx.listener(
                move |this, _, window, cx| {
                    this.find.place = place;
                    this.find.input.update(cx, |i, cx| i.focus(window, cx));
                    cx.notify();
                },
            ))
        }));
        // A filter is what it is.
        let kinds = (f.place != Place::Filter).then(|| {
            let shown = match f.kind {
                Kind::Hex if f.place != Place::Bytes => Kind::Text,
                k => k,
            };
            let kinds = KINDS.map(|(label, tip, kind)| {
                let can = kind != Kind::Hex || f.place == Place::Bytes;
                choice(label, label, tip, shown == kind, can).on_click(cx.listener(
                    move |this, _, window, cx| {
                        this.find.kind = kind;
                        this.find.input.update(cx, |i, cx| i.focus(window, cx));
                        cx.notify();
                    },
                ))
            });
            let case = choice(
                "case",
                "Aa",
                "Match upper and lower case",
                f.case,
                shown != Kind::Hex,
            )
            .on_click(cx.listener(|this, _, window, cx| {
                this.find.case = !this.find.case;
                this.find.input.update(cx, |i, cx| i.focus(window, cx));
                cx.notify();
            }));
            (group().children(kinds), group().child(case))
        });
        let (kinds, case) = kinds.unzip();
        let focused = f.input.read(cx).focus_handle(cx).is_focused(window);
        let status = self.find_status(cx).map(|(text, bad)| {
            let tip = text.clone();
            div()
                .id("find-status")
                .flex_none()
                .max_w(px(420.0))
                .truncate()
                .text_size(LABEL)
                .text_color(if bad { p.danger } else { p.secondary })
                .child(text)
                .when(bad, |d| {
                    d.tooltip(move |window, cx| Tooltip::new(tip.clone()).build(window, cx))
                })
        });
        let button = |id: &'static str, label: &'static str, tip: &'static str| {
            Button::new(id).ghost().small().label(label).tooltip(tip)
        };
        let bar = h_flex()
            .flex_none()
            .px_2()
            .pb(px(6.0))
            .gap_2()
            .capture_key_down(cx.listener(|this, ev: &KeyDownEvent, window, cx| {
                if ev.keystroke.key == "escape" {
                    cx.stop_propagation();
                    this.close_find(window, cx);
                }
            }))
            .child(
                h_flex()
                    .flex_1()
                    .min_w(px(160.0))
                    .h(px(set.filter_h()))
                    .px_2()
                    .gap_2()
                    .rounded(px(theme::tide::radius::MD))
                    .border_1()
                    .border_color(if focused { p.focus } else { p.border_strong })
                    .bg(p.input)
                    .child(icon("find").size(px(16.0)).text_color(p.secondary))
                    .child(
                        div().flex_1().min_w_0().child(
                            Input::new(&f.input)
                                .appearance(false)
                                .px_0()
                                .text_size(BODY),
                        ),
                    )
                    .children(status),
            )
            .child(places)
            .children(kinds)
            .children(case)
            .child(
                h_flex()
                    .flex_none()
                    .child(
                        button("find-prev", "Previous", "Previous (Ctrl+B)")
                            .on_click(cx.listener(|s, _, w, cx| s.find_go(true, w, cx))),
                    )
                    .child(
                        button("find-next", "Next", "Next (Ctrl+N)")
                            .on_click(cx.listener(|s, _, w, cx| s.find_go(false, w, cx))),
                    )
                    .child(
                        Button::new("find-close")
                            .ghost()
                            .small()
                            .tooltip("Close (Esc)")
                            .child(icon("close").size(px(14.0)).text_color(p.secondary))
                            .on_click(cx.listener(|s, _, w, cx| s.close_find(w, cx))),
                    ),
            );
        Some(bar.with_animation(
            ("find-in", f.gen_),
            motion::animation(Motion::Quick, cx),
            |d, t| d.opacity(t),
        ))
    }

    /// Test hook: `list`, `details`, `bytes` or `filter`, then `text`, `regex` or `hex`.
    pub(super) fn set_find(&mut self, how: &str) {
        for word in how.split(' ') {
            match word {
                "list" => self.find.place = Place::List,
                "details" => self.find.place = Place::Details,
                "bytes" => self.find.place = Place::Bytes,
                "filter" => self.find.place = Place::Filter,
                "text" => self.find.kind = Kind::Text,
                "regex" => self.find.kind = Kind::Regex,
                "hex" => self.find.kind = Kind::Hex,
                "case" => self.find.case = true,
                _ => {}
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Kind, Place, Query};

    fn query(text: &str, kind: Kind, case: bool) -> Query {
        Query {
            text: text.into(),
            place: Place::Bytes,
            kind,
            case,
            selected: None,
            view: 0,
        }
    }

    #[test]
    fn bytes_are_searched_with_a_filter() {
        let f = |t, k, c| query(t, k, c).search().map(|s| s.0);
        assert_eq!(
            f("02 fd:80", Kind::Hex, false).unwrap(),
            r#"frame contains "\x02\xfd\x80""#
        );
        assert!(f("02 f", Kind::Hex, false).is_err());
        assert!(f("zz", Kind::Hex, false).is_err());
        assert_eq!(
            f(r#"a"\"#, Kind::Text, true).unwrap(),
            r#"frame contains "a\"\\""#
        );
        assert_eq!(
            f("a.b", Kind::Text, false).unwrap(),
            r#"frame matches "a\\.b""#
        );
        assert_eq!(
            f(r"a\d", Kind::Regex, true).unwrap(),
            r#"frame matches "(?-i)a\\d""#
        );
    }

    #[test]
    fn bytes_are_found_again() {
        let at = |t, k, c| Some(query(t, k, c).bytes()?.find(b"\xffGET /a\x02\xfd")?.start());
        assert_eq!(at("get /", Kind::Text, false), Some(1));
        assert_eq!(at("get /", Kind::Text, true), None);
        assert_eq!(at("02fd", Kind::Hex, true), Some(7));
        assert_eq!(at(r"/\w", Kind::Regex, false), Some(5));
    }
}
