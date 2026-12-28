//! DoIP and SOME/IP sessions: who asked what and how it was answered, which services were
//! offered and what was lost. As a table here, or on a timeline
//! ([`sessions_timeline`](super::sessions_timeline)): both show the same thing selected.

use std::sync::Arc;

use gpui_kit::component::button::{Button, ButtonVariants as _};
use gpui_kit::component::scroll::ScrollableElement as _;
use gpui_kit::component::switch::Switch;
use gpui_kit::component::tooltip::Tooltip;
use gpui_kit::component::{Disableable as _, Sizable as _, h_flex, v_flex};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;
use packetide_engine::SessionsEvent;
use packetide_engine::sessions::{
    self, Connection, Dot, Ending, Line, LineKind, Mark, Outcome, Request, Service, Sessions,
    Tester, Trouble,
};
use packetide_engine::uds;

use crate::app::{CopyFocused, EditPreferences};
use crate::assets::icon;
use crate::dissect::Dissection;
use crate::panes::focus_line;
use crate::panes::io_graph::{self as graph, Scale};
use crate::panes::sessions_timeline::Lane;
use crate::panes::stats_view::StatsPaneEvent;
use crate::recents::thousands;
use crate::settings;
use crate::theme::{self, BODY, LABEL, Palette, palette};

const SIDEBAR_W: f32 = 264.0;
const HEAD_H: f32 = 24.0;
/// The table is no narrower than this.
const TABLE_W: f32 = 840.0;
const CHART_H: f32 = 196.0;
/// Around the chart, for what its axes say.
const CHART_EDGES: (f32, f32, f32, f32) = (12.0, 24.0, 24.0, 64.0);
/// The pointer finds something this far away.
pub(super) const REACH: f32 = 8.0;

impl EventEmitter<StatsPaneEvent> for SessionsView {}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Item {
    Tester(usize),
    Service(usize),
}

/// Something that happened: by its place in [`Sessions`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Pick {
    Request(usize, usize),
    Connection(usize, usize),
    Line(usize, usize),
    Dot(usize, usize, usize),
    Mark(usize, usize, usize),
    Offer(usize, usize),
    Search(usize, usize),
    Restart(usize),
}

/// What is said of a [`Pick`].
pub(super) struct About {
    pub title: String,
    pub text: String,
    pub bad: bool,
    /// The packet to go to.
    pub frame: u32,
    pub filter: String,
    pub from: i64,
}

enum State {
    Running,
    Done,
    Failed(SharedString),
}

pub struct SessionsView {
    pub focus: FocusHandle,
    source: Option<Arc<Dissection>>,
    incarnation: u64,
    state: State,
    scanned: u64,
    partial: bool,
    run: Option<(Arc<Dissection>, u32)>,
    next: u64,
    _task: Option<Task<()>>,
    pub(super) data: Option<Arc<Sessions>>,
    pub(super) item: Option<Item>,
    pub(super) problems: bool,
    pub big: bool,
    pub timeline: bool,
    /// The table's rows, by their place in the tester's requests or the service's lines.
    rows: Arc<Vec<usize>>,
    pub(super) lanes: Arc<Vec<Lane>>,
    pub(super) selected: Option<Pick>,
    /// The lane the keyboard is in.
    pub(super) lane: usize,
    list: UniformListScrollHandle,
    pub(super) lane_list: UniformListScrollHandle,
    side: ScrollHandle,
    across: ScrollHandle,
    /// Where the chart's or the timeline's times are.
    pub(super) plot: Bounds<Pixels>,
    /// The part in view, in seconds; None is all of it.
    pub(super) zoom: Option<(f64, f64)>,
    /// Where the button went down, and where the pointer is: both along the plot, 0 to 1.
    pub(super) drag: Option<(f32, f32)>,
    /// What the pointer is over, and where the pointer is.
    pub(super) over: Option<(Pick, Point<Pixels>)>,
}

impl Drop for SessionsView {
    fn drop(&mut self) {
        self.stop();
    }
}

// -------------------------------------------------------------------- words

/// "3.2 ms", "5.41 s".
pub(super) fn span(ns: i64) -> String {
    let short = |v: f64, digits: usize| {
        let s = format!("{v:.digits$}");
        match s.contains('.') {
            true => s.trim_end_matches('0').trim_end_matches('.').to_string(),
            false => s,
        }
    };
    let v = ns as f64;
    match ns {
        ..1_000_000 => format!("{:.0} µs", v / 1e3),
        1_000_000..99_950_000 => format!("{:.1} ms", v / 1e6),
        99_950_000..999_500_000 => format!("{:.0} ms", v / 1e6),
        999_500_000..99_950_000_000 => format!("{} s", short(v / 1e9, 2)),
        _ => format!("{} s", short(v / 1e9, 0)),
    }
}

pub(super) fn count(n: u64, one: &str, many: &str) -> String {
    match n {
        1 => format!("1 {one}"),
        _ => format!("{} {many}", thousands(n)),
    }
}

pub(super) fn named(name: &Option<String>, id: u16) -> String {
    match name {
        Some(n) => format!("{n} 0x{id:04X}"),
        None => format!("0x{id:04X}"),
    }
}

pub(super) fn ecu_name(t: &Tester, address: u16) -> String {
    let e = t.ecus.iter().find(|e| e.address == address);
    match e.and_then(|e| e.name.as_ref()) {
        None if sessions::is_functional(address) => format!("All ECUs 0x{address:04X}"),
        None => format!("ECU 0x{address:04X}"),
        Some(n) => format!("{n} 0x{address:04X}"),
    }
}

pub(super) fn tester_name(t: &Tester) -> String {
    match &t.name {
        Some(n) => format!("{n} 0x{:04X}", t.address),
        None => format!("Tester 0x{:04X}", t.address),
    }
}

/// The name of a tester among all: several may use the same address, and then one goes by
/// where it is, or by its gateway if they are in the same place.
pub(super) fn tester_among(all: &[Tester], i: usize) -> String {
    let t = &all[i];
    let same: Vec<&Tester> = all.iter().filter(|x| x.address == t.address).collect();
    let short = match &t.name {
        Some(n) => n.clone(),
        None => format!("0x{:04X}", t.address),
    };
    let here = same.iter().filter(|x| x.host == t.host).count();
    match (same.len(), here) {
        (1, _) => tester_name(t),
        (_, 1) => format!("{short} at {}", t.host),
        _ => format!("{short} to {}", t.gateway_host),
    }
}

/// (icon, what is said, its data, a remark)
type Said = (Option<&'static str>, String, String, String);

pub(super) fn outcome(r: &Request) -> Said {
    let waits = |s: &str| match r.waits {
        0 => String::new(),
        n => format!("{s}after {n} × “still working”"),
    };
    match r.outcome {
        Outcome::Accepted if r.blocks > 1 => {
            let secs = (r.end - r.at).max(1) as f64 / 1e9;
            let rate = r.bytes as f64 / secs;
            let rate = match rate {
                0.0..1e6 => format!("{:.0} kB/s", rate / 1e3),
                _ => format!("{:.1} MB/s", rate / 1e6),
            };
            let text = "All accepted,".into();
            (Some("check"), text, String::new(), rate)
        }
        Outcome::Accepted => {
            let a = &r.answer;
            let text = match (a.text.as_str(), a.data.as_str()) {
                ("", "") => "Accepted".to_string(),
                (t, _) => t.to_string(),
            };
            let others = match r.others {
                0 => waits(""),
                n => format!("and {}", count(n.into(), "more answer", "more answers")),
            };
            (Some("check"), text, a.data.clone(), others)
        }
        Outcome::Refused(c) => {
            let text = format!("Refused: {}", uds::refusal(c));
            (Some("close"), text, format!("{c:02X}"), waits(""))
        }
        Outcome::Undelivered(c) => {
            let text = format!("Not delivered: {}", uds::undelivered(c));
            (Some("close"), text, format!("{c:02X}"), String::new())
        }
        Outcome::Unanswered => {
            let text = "No answer".into();
            (Some("warn"), text, String::new(), waits(""))
        }
        Outcome::Open => {
            let text = "The capture ends first".into();
            (None, text, String::new(), waits(""))
        }
        Outcome::Silent => {
            let text = "None asked for".into();
            (None, text, String::new(), String::new())
        }
    }
}

fn outcome_text(r: &Request) -> String {
    let (_, text, data, note) = outcome(r);
    let all = [text, data, note];
    let all: Vec<_> = all.into_iter().filter(|s| !s.is_empty()).collect();
    all.join(" ")
}

fn took(r: &Request) -> String {
    match r.outcome {
        Outcome::Unanswered => format!("waited {}", span(r.end - r.at)),
        Outcome::Open | Outcome::Silent => String::new(),
        _ if r.blocks > 1 => format!("{} on average", span(r.took / i64::from(r.blocks))),
        _ => span(r.took),
    }
}

/// How the connection was let in, and whether it was.
pub(super) fn activation(c: &Connection) -> (String, String, bool) {
    match &c.activation {
        None => ("Not in this capture".into(), String::new(), true),
        Some(a) => match a.answer {
            None => ("No answer".into(), String::new(), false),
            Some((at, 0x10)) => ("Accepted".into(), format!("in {}", span(at - a.at)), true),
            Some((_, 0x11)) => ("Accepted".into(), "once confirmed".into(), true),
            Some((_, c)) => (
                "Refused:".into(),
                format!("{} ({c:02X})", uds::activation(c)),
                false,
            ),
        },
    }
}

fn kind_name(k: LineKind) -> &'static str {
    match k {
        LineKind::Event => "Event",
        LineKind::Method => "Method",
        LineKind::Send => "Method, no answer",
    }
}

fn is_bad(l: &Line) -> bool {
    l.lost.unwrap_or(0) + l.unanswered + l.errors > 0
}

fn trouble(m: &Mark) -> String {
    match m.what {
        Trouble::Lost(1) => "1 message lost".into(),
        Trouble::Lost(n) => format!("{} messages lost", thousands(n.into())),
        Trouble::Unanswered => "No answer".into(),
        Trouble::Error(c) => format!("Failed: {}", sessions::return_code(c)),
    }
}

/// What went wrong with a service, in few words, and whether it did.
pub(super) fn service_state(s: &Service) -> (String, bool) {
    let all = [
        (s.lost, "lost"),
        (s.unanswered, "unanswered"),
        (s.errors, "failed"),
        (s.refused, "refused"),
    ];
    let bad: Vec<String> = all
        .iter()
        .filter(|x| x.0 > 0)
        .map(|(n, what)| format!("{} {what}", thousands(*n)))
        .collect();
    match bad.len() {
        0 if s.never_offered() => ("never offered".into(), false),
        0 => ("no problems".into(), false),
        _ => (bad.join(", "), true),
    }
}

/// The points of a line in the part from `from` to `to` (seconds), as (how far along,
/// value): each, or with more than `columns` the greatest of each column.
fn trace(all: &[Dot], first: i64, (from, to): (f64, f64), columns: usize) -> Vec<(f32, f64)> {
    let along = |at: i64| (((at - first) as f64 / 1e9 - from) / (to - from).max(1e-9)) as f32;
    let begin = all.partition_point(|d| along(d.at) < 0.0).saturating_sub(1);
    let end = (all.partition_point(|d| along(d.at) <= 1.0) + 1).min(all.len());
    let part = &all[begin.min(end)..end];
    let points = part
        .iter()
        .filter_map(|d| Some((along(d.at), d.wait? as f64)));
    if part.len() <= columns {
        return points.collect();
    }
    let mut out: Vec<(f32, f64)> = Vec::new();
    let mut last = i64::MIN;
    for (x, v) in points {
        let column = (x * columns as f32) as i64;
        match out.last_mut() {
            Some(o) if column == last => {
                if v > o.1 {
                    *o = (x, v);
                }
            }
            _ => out.push((x, v)),
        }
        last = column;
    }
    out
}

impl SessionsView {
    pub fn new(cx: &mut Context<Self>) -> Self {
        Self {
            focus: cx.focus_handle(),
            source: None,
            incarnation: 0,
            state: State::Running,
            scanned: 0,
            partial: false,
            run: None,
            next: 0,
            _task: None,
            data: None,
            item: None,
            problems: false,
            big: false,
            timeline: false,
            rows: Arc::default(),
            lanes: Arc::default(),
            selected: None,
            lane: 0,
            list: UniformListScrollHandle::new(),
            lane_list: UniformListScrollHandle::new(),
            side: ScrollHandle::new(),
            across: ScrollHandle::new(),
            plot: Bounds::default(),
            zoom: None,
            drag: None,
            over: None,
        }
    }

    /// The testers and services found, and what the bar says of the one selected.
    #[cfg(test)]
    #[allow(clippy::type_complexity)]
    pub fn shown(&self) -> Option<(usize, usize, Option<(String, String, u32)>)> {
        let d = self.data.as_ref()?;
        let about = self.selected.and_then(|p| self.about(p));
        let about = about.map(|a| (a.title, a.text, a.frame));
        Some((d.testers.len(), d.services.len(), about))
    }

    // ---------------------------------------------------------------- asking

    pub fn sync(&mut self, source: Option<Arc<Dissection>>, cx: &mut Context<Self>) {
        let incarnation = source.as_ref().map_or(0, |d| d.engine.incarnation());
        let same = match (&self.source, &source) {
            (Some(a), Some(b)) => Arc::ptr_eq(a, b) && self.incarnation == incarnation,
            (None, None) => true,
            _ => false,
        };
        if !same {
            (self.source, self.incarnation) = (source, incarnation);
            self.data = None;
            self.rearrange();
            self.ask(cx);
        }
    }

    fn stop(&mut self) {
        if let Some((d, req)) = self.run.take() {
            d.engine.cancel_filter(req);
        }
    }

    fn ask(&mut self, cx: &mut Context<Self>) {
        self.stop();
        cx.notify();
        self.state = State::Running;
        (self.scanned, self.partial) = (0, false);
        self.next += 1;
        let gen_ = self.next;
        let Some(d) = self.source.clone() else { return };
        let (tx, rx) = async_channel::unbounded::<SessionsEvent>();
        let req = d.engine.sessions(move |ev| {
            let _ = tx.try_send(ev);
        });
        self.run = Some((d, req));
        self._task = Some(cx.spawn(async move |this, cx| {
            while let Ok(ev) = rx.recv().await {
                let more = this.update(cx, |this, cx| this.on_event(gen_, ev, cx));
                if !more.unwrap_or(false) {
                    break;
                }
            }
        }));
    }

    fn on_event(&mut self, gen_: u64, ev: SessionsEvent, cx: &mut Context<Self>) -> bool {
        if self.next != gen_ {
            return false;
        }
        cx.notify();
        match ev {
            SessionsEvent::Progress { scanned_to } => {
                self.scanned = scanned_to;
                true
            }
            SessionsEvent::Done {
                sessions,
                one_pass,
                error,
            } => {
                self.run = None;
                self.partial = one_pass;
                self.state = match (&sessions, error) {
                    (_, Some(e)) => State::Failed(e.into()),
                    (None, None) => State::Failed("It was stopped. Read again to go on.".into()),
                    _ => State::Done,
                };
                if let Some(s) = sessions {
                    self.show(*s);
                }
                false
            }
        }
    }

    fn show(&mut self, s: Sessions) {
        // The same service as before, wherever it is now.
        let id = match (&self.data, self.item) {
            (Some(d), Some(Item::Service(i))) => d.services.get(i).map(|s| s.id),
            _ => None,
        };
        let item = match self.item {
            Some(Item::Tester(i)) if i < s.testers.len() => Some(Item::Tester(i)),
            _ => s
                .services
                .iter()
                .position(|x| Some(x.id) == id)
                .map(Item::Service),
        };
        let first = match (s.testers.is_empty(), s.services.is_empty()) {
            (false, _) => Some(Item::Tester(0)),
            (_, false) => Some(Item::Service(0)),
            _ => None,
        };
        self.item = item.or(first);
        self.data = Some(Arc::new(s));
        self.rearrange();
    }

    /// Something else is looked at.
    pub(super) fn open(&mut self, item: Item, cx: &mut Context<Self>) {
        if self.item != Some(item) {
            self.item = Some(item);
            self.rearrange();
            self.list.scroll_to_item(0, ScrollStrategy::Top);
            self.lane_list.scroll_to_item(0, ScrollStrategy::Top);
        }
        cx.notify();
    }

    fn rearrange(&mut self) {
        (self.selected, self.zoom, self.over, self.lane) = (None, None, None, 0);
        self.arrange();
    }

    fn arrange(&mut self) {
        let data = self.data.clone();
        let rows = match (&data, self.item) {
            (Some(d), Some(Item::Tester(i))) => {
                let all = d.testers[i].requests.iter().enumerate();
                let all = all.filter(|r| !self.problems || r.1.outcome.is_problem());
                all.map(|r| r.0).collect()
            }
            (Some(d), Some(Item::Service(i))) => {
                let all = d.services[i].lines.iter().enumerate();
                let all = all.filter(|l| !self.problems || is_bad(l.1));
                all.map(|l| l.0).collect()
            }
            _ => Vec::new(),
        };
        self.rows = Arc::new(rows);
        // A service's chart is of something at once.
        if let (None, Some(Item::Service(s)), Some(l), false) =
            (self.selected, self.item, self.rows.first(), self.timeline)
        {
            self.selected = Some(Pick::Line(s, *l));
        }
        self.lanes = Arc::new(match &data {
            Some(d) => {
                let someip = matches!(self.item, Some(Item::Service(_)));
                super::sessions_timeline::lanes(d, someip, self.problems)
            }
            None => Vec::new(),
        });
        self.lane = self.lane.min(self.lanes.len().saturating_sub(1));
    }

    pub fn set_timeline(&mut self, on: bool, cx: &mut Context<Self>) {
        if self.timeline != on {
            self.timeline = on;
            (self.zoom, self.over) = (None, None);
            if !on {
                self.keep_in_table();
            }
            self.arrange();
            cx.emit(StatsPaneEvent::Resize);
        }
        cx.notify();
    }

    /// What was selected on the timeline is a row of a table.
    fn keep_in_table(&mut self) {
        let item = match self.selected {
            Some(Pick::Request(t, _) | Pick::Connection(t, _)) => Item::Tester(t),
            Some(Pick::Dot(s, l, _) | Pick::Mark(s, l, _)) => {
                self.selected = Some(Pick::Line(s, l));
                Item::Service(s)
            }
            Some(Pick::Line(s, _) | Pick::Offer(s, _) | Pick::Search(s, _)) => Item::Service(s),
            _ => return,
        };
        self.item = Some(item);
        self.arrange();
        if let Some(place) = self.place() {
            self.list.scroll_to_item(place, ScrollStrategy::Center);
        }
    }

    // ---------------------------------------------------------------- selecting

    pub(super) fn about(&self, pick: Pick) -> Option<About> {
        let d = self.data.as_ref()?;
        let time = |at: i64| format!("{:.3}", (at - d.first) as f64 / 1e9);
        Some(match pick {
            Pick::Request(t, r) => {
                let t = d.testers.get(t)?;
                let r = t.requests.get(r)?;
                let bad = r.outcome.is_problem();
                let refused = matches!(r.outcome, Outcome::Refused(_) | Outcome::Undelivered(_));
                let took = took(r);
                About {
                    title: format!("{} to {}", r.ask.text, ecu_name(t, r.ecu)),
                    text: match took.is_empty() {
                        true => outcome_text(r),
                        false => format!("{}, {took}", outcome_text(r)),
                    },
                    bad,
                    frame: if refused { r.last_frame } else { r.frame },
                    filter: t.request_filter(r),
                    from: r.at,
                }
            }
            Pick::Connection(t, c) => {
                let t = d.testers.get(t)?;
                let c = t.connections.get(c)?;
                let (text, more, good) = activation(c);
                About {
                    title: format!("Connection of {} to {}", tester_name(t), t.gateway_host),
                    text: format!("Routing activation: {text} {more}").trim().into(),
                    bad: !good,
                    frame: c.activation.as_ref().map_or(c.frame, |a| a.frame),
                    filter: t.connection_filter(c),
                    from: c.from,
                }
            }
            Pick::Line(s, l) | Pick::Dot(s, l, _) | Pick::Mark(s, l, _) => {
                let s = d.services.get(s)?;
                let l = s.lines.get(l)?;
                let (text, bad, frame, from) = match pick {
                    Pick::Dot(_, _, i) => {
                        let p = l.points.get(i)?;
                        let what = match l.kind {
                            LineKind::Event => "after the one before",
                            _ => "to answer",
                        };
                        let text = p.wait.map(|w| format!("{} {what}", span(w)));
                        (text.unwrap_or_default(), false, p.frame, p.at)
                    }
                    Pick::Mark(_, _, i) => {
                        let m = l.marks.get(i)?;
                        let text = match m.what {
                            Trouble::Lost(_) => format!(
                                "{} between {} and {}",
                                trouble(m),
                                time(m.since),
                                time(m.at)
                            ),
                            _ => trouble(m),
                        };
                        (text, true, m.frame, m.since)
                    }
                    _ => {
                        let first = l.marks.first();
                        let frame = first.map(|m| m.frame).or(l.points.first().map(|p| p.frame));
                        (String::new(), false, frame?, d.first)
                    }
                };
                let to_whom = match l.kind {
                    LineKind::Event => "to",
                    _ => "from",
                };
                About {
                    title: format!("{} {to_whom} {}", named(&l.name, l.method), l.client),
                    text,
                    bad,
                    frame,
                    filter: s.line_filter(l),
                    from,
                }
            }
            Pick::Offer(s, o) => {
                let s = d.services.get(s)?;
                let o = s.offers.get(o)?;
                let end = match o.ending {
                    Ending::CaptureEnd => "to the end of the capture".into(),
                    Ending::Stopped => format!("until it was stopped at {}", time(o.to)),
                    Ending::Expired => format!("until it wasn't renewed at {}", time(o.to)),
                };
                About {
                    title: format!("{} offered by {}", named(&s.name, s.id), o.host),
                    text: format!("From {} {end}", time(o.from)),
                    bad: false,
                    frame: o.frame,
                    filter: s.discovery_filter(false),
                    from: o.from,
                }
            }
            Pick::Search(s, i) => {
                let s = d.services.get(s)?;
                let x = s.searches.get(i)?;
                About {
                    title: format!("{} looks for {}", x.host, named(&s.name, s.id)),
                    text: match s.never_offered() {
                        true => "Nobody ever offers it".into(),
                        false => String::new(),
                    },
                    bad: s.never_offered(),
                    frame: x.frame,
                    filter: s.discovery_filter(true),
                    from: x.at,
                }
            }
            Pick::Restart(i) => {
                let r = d.restarts.get(i)?;
                About {
                    title: format!("{} restarted", r.host),
                    text: "Its session numbers began again".into(),
                    bad: false,
                    frame: r.frame,
                    filter: r.filter(),
                    from: r.at,
                }
            }
        })
    }

    /// The selected row's place in the table.
    fn place(&self) -> Option<usize> {
        let row = match self.selected? {
            Pick::Request(_, r) => r,
            Pick::Line(_, l) => l,
            _ => return None,
        };
        self.rows.binary_search(&row).ok()
    }

    pub(super) fn select(&mut self, pick: Pick, cx: &mut Context<Self>) {
        self.selected = Some(pick);
        if let Some(a) = self.about(pick) {
            cx.emit(StatsPaneEvent::Look(a.frame));
        }
        cx.notify();
    }

    fn select_row(&mut self, place: usize, cx: &mut Context<Self>) {
        let Some(row) = self.rows.get(place).copied() else {
            return;
        };
        self.list.scroll_to_item(place, ScrollStrategy::Nearest);
        match self.item {
            Some(Item::Tester(t)) => self.select(Pick::Request(t, row), cx),
            Some(Item::Service(s)) => self.select(Pick::Line(s, row), cx),
            None => {}
        }
    }

    /// The filter for what is selected, or for all of the tester or service.
    fn filter(&self) -> Option<String> {
        if let Some(a) = self.selected.and_then(|p| self.about(p)) {
            return Some(a.filter);
        }
        let d = self.data.as_ref()?;
        match self.item? {
            _ if self.timeline => None,
            Item::Tester(t) => Some(d.testers.get(t)?.filter()),
            Item::Service(s) => Some(d.services.get(s)?.filter()),
        }
    }

    pub(super) fn use_filter(&mut self, cx: &mut Context<Self>) {
        if let Some(f) = self.filter() {
            cx.emit(StatsPaneEvent::Filter(f));
        }
    }

    pub(super) fn menu(&mut self, at: Point<Pixels>, cx: &mut Context<Self>) {
        let Some(a) = self.selected.and_then(|p| self.about(p)) else {
            return;
        };
        cx.emit(StatsPaneEvent::Menu {
            filter: a.filter,
            frame: Some(a.frame),
            text: self.row_text(),
            at,
        });
    }

    /// The selected row, as in the copied table; on the timeline what is said of it.
    fn row_text(&self) -> String {
        if let (Some(place), false) = (self.place(), self.timeline) {
            return self.cells(self.rows[place]).join("\t");
        }
        let about = self.selected.and_then(|p| self.about(p));
        about.map_or(String::new(), |a| {
            let d = self.data.as_ref().map_or(0, |d| d.first);
            let at = (a.from - d) as f64 / 1e9;
            format!("{at:.6}\t{}\t{}", a.title, a.text)
        })
    }

    fn cells(&self, row: usize) -> Vec<String> {
        let Some(d) = &self.data else {
            return Vec::new();
        };
        let time = |at: i64| format!("{:.6}", (at - d.first) as f64 / 1e9);
        let ms = |t: i64| format!("{:.3}", t as f64 / 1e6);
        match self.item {
            Some(Item::Tester(t)) => {
                let t = &d.testers[t];
                let r = &t.requests[row];
                let wait = matches!(r.outcome, Outcome::Open | Outcome::Silent);
                vec![
                    time(r.at),
                    ecu_name(t, r.ecu),
                    r.ask.text.clone(),
                    r.ask.data.clone(),
                    outcome_text(r),
                    match (wait, r.outcome) {
                        (true, _) => String::new(),
                        (_, Outcome::Unanswered) => ms(r.end - r.at),
                        _ => ms(r.took / i64::from(r.blocks.max(1))),
                    },
                ]
            }
            Some(Item::Service(s)) => {
                let l = &d.services[s].lines[row];
                let every = l.every.map(ms).unwrap_or_default();
                let longest = l.longest.map(|x| ms(x.0)).unwrap_or_default();
                vec![
                    named(&l.name, l.method),
                    kind_name(l.kind).into(),
                    l.client.clone(),
                    l.messages.to_string(),
                    every,
                    longest,
                    l.lost.map(|n| n.to_string()).unwrap_or_default(),
                    l.unanswered.to_string(),
                    l.errors.to_string(),
                ]
            }
            None => Vec::new(),
        }
    }

    fn sheet(&self) -> String {
        let head = match self.item {
            Some(Item::Tester(_)) => "Time\tECU\tRequest\tData\tAnswer\tTook (ms)",
            _ => {
                "Name\tKind\tClient\tMessages\tEvery (ms)\tLongest gap or answer (ms)\t\
                 Lost\tUnanswered\tFailed"
            }
        };
        let rows = self.rows.iter().map(|r| self.cells(*r).join("\t"));
        let all: Vec<String> = [head.to_string()].into_iter().chain(rows).collect();
        all.join("\n") + "\n"
    }

    pub(super) fn copy(&mut self, all: bool, cx: &mut Context<Self>) {
        let text = match (self.timeline, all, self.selected) {
            (true, ..) | (_, false, Some(_)) => self.row_text(),
            _ => self.sheet(),
        };
        if !text.is_empty() {
            cx.write_to_clipboard(ClipboardItem::new_string(text));
        }
    }

    fn on_key(&mut self, ev: &KeyDownEvent, cx: &mut Context<Self>) {
        let key = ev.keystroke.key.as_str();
        if ev.keystroke.modifiers.modified() || self.data.is_none() {
            return;
        }
        if key == "enter" {
            cx.stop_propagation();
            return self.use_filter(cx);
        }
        if self.timeline {
            return self.on_timeline_key(key, cx);
        }
        let last = self.rows.len().saturating_sub(1);
        let view = f32::from(self.list.0.borrow().base_handle.bounds().size.height);
        let page = ((view / row_h()) as usize).max(2) - 1;
        let to = match (key, self.place()) {
            ("down" | "up" | "pagedown" | "pageup" | "home", None) | ("home", _) => 0,
            ("end", _) => last,
            ("down", Some(i)) => (i + 1).min(last),
            ("up", Some(i)) => i.saturating_sub(1),
            ("pagedown", Some(i)) => (i + page).min(last),
            ("pageup", Some(i)) => i.saturating_sub(page),
            _ => return,
        };
        cx.stop_propagation();
        self.select_row(to, cx);
    }

    // ---------------------------------------------------------------- the part in view

    /// The capture's length in seconds, or the part of it that says something.
    pub(super) fn whole(&self) -> (f64, f64) {
        let Some(d) = &self.data else {
            return (0.0, 1.0);
        };
        let secs = |at: i64| (at - d.first) as f64 / 1e9;
        let end = secs(d.last).max(1e-3);
        if self.timeline && matches!(self.item, Some(Item::Tester(_))) {
            let all = || d.testers.iter().flat_map(|t| &t.connections);
            let from = all().map(|c| c.from).min().map_or(0.0, secs);
            let to = all().map(|c| c.to).max().map_or(end, secs);
            let more = ((to - from) * 0.02).max(1e-3);
            return (
                (from - more).max(0.0),
                (to + more).min(end.max(from + 1e-3)),
            );
        }
        (0.0, end)
    }

    pub(super) fn range(&self) -> (f64, f64) {
        self.zoom.unwrap_or_else(|| self.whole())
    }

    pub(super) fn along(&self, x: Pixels) -> f32 {
        let b = self.plot;
        ((x - b.left()) / b.size.width.max(px(1.0))).clamp(0.0, 1.0)
    }

    /// Shows `span` seconds more or less around how far along `x` is.
    pub(super) fn zoom_by(&mut self, factor: f64, x: f32, cx: &mut Context<Self>) {
        let (from, to) = self.range();
        let all = self.whole();
        let at = from + f64::from(x) * (to - from);
        let span = ((to - from) * factor).max(1e-4);
        self.zoom = (span < all.1 - all.0).then(|| {
            let low = (at - f64::from(x) * span).clamp(all.0, all.1 - span);
            (low, low + span)
        });
        self.over = None;
        cx.notify();
    }

    pub(super) fn on_wheel(
        &mut self,
        ev: &ScrollEvent,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let y = f64::from(f32::from(ev.delta.pixel_delta(window.line_height()).y));
        // The timeline's lanes scroll; with Ctrl it is the time.
        if y == 0.0 || (self.timeline && !ev.modifiers.secondary(cx)) {
            return;
        }
        let x = self.along(ev.position.x);
        self.zoom_by((-y / 200.0).exp(), x, cx);
        cx.stop_propagation();
    }

    pub(super) fn on_down(
        &mut self,
        ev: &MouseDownEvent,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        window.focus(&self.focus, cx);
        if ev.click_count == 2 && self.over.is_none() {
            (self.zoom, self.drag) = (None, None);
        } else if ev.click_count == 2 {
            self.drag = None;
            self.use_filter(cx);
        } else {
            let x = self.along(ev.position.x);
            self.drag = Some((x, x));
        }
        cx.notify();
    }

    pub(super) fn on_move(&mut self, ev: &MouseMoveEvent, cx: &mut Context<Self>) {
        if ev.pressed_button == Some(MouseButton::Left) {
            let x = self.along(ev.position.x);
            if let Some(d) = &mut self.drag {
                d.1 = x;
                self.over = None;
                cx.notify();
            }
            return;
        }
        self.drag = None;
        let pick = match self.timeline {
            true => self.lane_hit(ev.position),
            false => self.chart_hit(ev.position),
        };
        let over = pick.map(|p| (p, ev.position));
        if over.is_some() || self.over.is_some() {
            self.over = over;
            cx.notify();
        }
    }

    pub(super) fn on_up(&mut self, at: Option<Point<Pixels>>, cx: &mut Context<Self>) {
        let Some((a, b)) = self.drag.take() else {
            return;
        };
        cx.notify();
        let (from, to) = self.range();
        if f32::from(self.plot.size.width) * (b - a).abs() > 4.0 {
            let time = |x: f32| from + f64::from(x) * (to - from);
            let (a, b) = (time(a.min(b)), time(a.max(b)));
            self.zoom = Some((a, b.max(a + 1e-4)));
            return;
        }
        let Some(at) = at else { return };
        match self.timeline {
            true => {
                self.select_at(at, cx);
            }
            false => {
                if let Some(a) = self.chart_hit(at).and_then(|p| self.about(p)) {
                    cx.emit(StatsPaneEvent::Look(a.frame));
                }
            }
        }
    }

    /// The band that is being dragged.
    pub(super) fn band(&self) -> Option<(f32, f32)> {
        let d = self.drag.filter(|(a, b)| a != b);
        d.map(|(a, b)| (a.min(b), a.max(b)))
    }

    // ---------------------------------------------------------------- the chart

    fn chart_line(&self) -> Option<(usize, usize, &Line)> {
        let d = self.data.as_ref()?;
        let Some(Pick::Line(s, l)) = self.selected else {
            return None;
        };
        let line = d.services.get(s)?.lines.get(l)?;
        let there = line.points.iter().any(|p| p.wait.is_some());
        there.then_some((s, l, line))
    }

    fn chart_hit(&self, at: Point<Pixels>) -> Option<Pick> {
        let (s, l, line) = self.chart_line()?;
        let first = self.data.as_ref()?.first;
        let (from, to) = self.range();
        let wide = f64::from(f32::from(self.plot.size.width)).max(1.0);
        let tol = f64::from(REACH) * (to - from) / wide;
        let t = from + f64::from(self.along(at.x)) * (to - from);
        let when = |d: &Dot| (d.at - first) as f64 / 1e9;
        let begin = line.points.partition_point(|d| when(d) < t - tol);
        let near = line.points[begin..].iter().enumerate();
        let near = near.take_while(|(_, d)| when(d) <= t + tol);
        // The highest one near the pointer: it is the one that is looked at.
        let best = near.filter(|x| x.1.wait.is_some()).max_by_key(|x| x.1.wait);
        best.map(|(i, _)| Pick::Dot(s, l, begin + i))
    }

    fn chart(&self, p: Palette, cx: &mut Context<Self>) -> Option<AnyElement> {
        let (_, _, l) = self.chart_line()?;
        let first = self.data.as_ref()?.first;
        let (from, to) = self.range();
        let columns = f32::from(self.plot.size.width).max(1.0) as usize;
        let points = trace(&l.points, first, (from, to), columns);
        let seen = points.iter().filter(|x| (0.0..=1.0).contains(&x.0));
        let most = seen.map(|x| x.1).fold(1e3, f64::max);
        let (unit, unit_name) = match most {
            0.0..1e6 => (1e3, "µs"),
            1e6..1e10 => (1e6, "ms"),
            _ => (1e9, "s"),
        };
        let scale = Scale::new(0.0, most / unit, false);
        let (ticks, digits) = graph::time_ticks(from, to);
        let along = move |s: f64| ((s - from) / (to - from).max(1e-9)) as f32;
        let ticks: Vec<(f32, SharedString)> = ticks
            .iter()
            .map(|t| (along(*t), format!("{t:.digits$} s").into()))
            .collect();
        let secs = move |at: i64| (at - first) as f64 / 1e9;
        let marks: Vec<(f32, f64, SharedString)> = l
            .marks
            .iter()
            .filter(|m| matches!(m.what, Trouble::Lost(_)))
            .map(|m| {
                let text = format!("{} at {:.3}", trouble(m), secs(m.since));
                (along(secs(m.at)), (m.at - m.since) as f64, text.into())
            })
            .filter(|m| (0.0..=1.0).contains(&m.0))
            .take(200)
            .collect();
        let is_event = l.kind == LineKind::Event;
        let title = match is_event {
            true => format!(
                "{} to {}: time between messages",
                named(&l.name, l.method),
                l.client
            ),
            false => format!(
                "{} from {}: time to answer",
                named(&l.name, l.method),
                l.client
            ),
        };
        let (band, view, now) = (self.band(), cx.entity(), self.plot);
        let over = self.over.and_then(|(pick, _)| match pick {
            Pick::Dot(_, _, i) => l.points.get(i),
            _ => None,
        });
        let over = over.and_then(|d| Some((along(secs(d.at)), d.wait? as f64)));
        let drawing = canvas(
            move |b, window, cx| {
                let (top, right, bottom, left) = CHART_EDGES;
                let plot = Bounds::from_corners(
                    b.origin + point(px(left), px(top)),
                    b.bottom_right() - point(px(right), px(bottom)),
                );
                set_plot(plot, now, &view, window, cx);
                plot
            },
            move |_, plot, window, cx| {
                let line_h = px(14.0);
                for v in &scale.ticks {
                    let y = plot.bottom() - plot.size.height * scale.at(*v);
                    let line = Bounds::new(
                        point(plot.left(), y.floor()),
                        size(plot.size.width, px(1.0)),
                    );
                    window.paint_quad(fill(line, p.border));
                    let l = shape(
                        format!("{} {unit_name}", graph::short(*v)).into(),
                        p.secondary,
                        window,
                    );
                    let at = point(plot.left() - px(8.0) - l.width(), y - line_h / 2.0);
                    let _ = l.paint(at, line_h, TextAlign::Left, None, window, cx);
                }
                for (x, s) in ticks {
                    let l = shape(s, p.secondary, window);
                    let x = plot.left() + plot.size.width * x;
                    let most = plot.right() + px(CHART_EDGES.1 - 4.0) - l.width();
                    let at = point((x - l.width() / 2.0).min(most), plot.bottom() + px(6.0));
                    let _ = l.paint(at, line_h, TextAlign::Left, None, window, cx);
                }
                paint_band(band, plot, p, window);
                let at = |x: f32, v: f64| {
                    point(
                        plot.left() + plot.size.width * x,
                        plot.bottom() - plot.size.height * scale.at(v / unit),
                    )
                };
                let dot = |c: Point<Pixels>, r: f32, color: Hsla| {
                    let b = Bounds::new(c - point(px(r), px(r)), size(px(2.0 * r), px(2.0 * r)));
                    fill(b, color).corner_radii(px(r))
                };
                let mask = ContentMask {
                    bounds: Bounds::from_corners(
                        point(plot.left() - px(3.0), plot.top() - px(4.0)),
                        point(plot.right() + px(3.0), plot.bottom() + px(4.0)),
                    ),
                };
                window.with_content_mask(Some(mask), |window| {
                    if is_event && points.len() > 1 {
                        let mut path = PathBuilder::stroke(px(1.5));
                        path.move_to(at(points[0].0, points[0].1));
                        points[1..].iter().for_each(|q| path.line_to(at(q.0, q.1)));
                        if let Ok(path) = path.build() {
                            window.paint_path(path, p.series[0]);
                        }
                    } else {
                        for q in &points {
                            window.paint_quad(dot(at(q.0, q.1), 3.0, p.series[0]));
                        }
                    }
                    if let Some((x, v)) = over {
                        window.paint_quad(dot(at(x, v), 5.0, p.surface));
                        window.paint_quad(dot(at(x, v), 4.0, p.series[0]));
                    }
                });
                // Where there is room for it.
                let mut free = plot.left();
                for (x, v, s) in marks {
                    let l = shape(s, p.danger, window);
                    let c = at(x, v);
                    let left = match c.x + px(10.0) + l.width() > plot.right() {
                        true => c.x - px(10.0) - l.width(),
                        false => c.x + px(10.0),
                    };
                    if left < free {
                        continue;
                    }
                    free = left + l.width() + px(16.0);
                    let to = point(left, (c.y - px(2.0)).max(plot.top()));
                    let behind = size(l.width() + px(4.0), line_h);
                    window.paint_quad(fill(
                        Bounds::new(to - point(px(2.0), px(0.0)), behind),
                        p.surface,
                    ));
                    let _ = l.paint(to, line_h, TextAlign::Left, None, window, cx);
                }
            },
        )
        .size_full();
        Some(
            v_flex()
                .flex_none()
                .w_full()
                .h(px(CHART_H))
                .border_t_1()
                .border_color(p.border)
                .child(
                    div()
                        .flex_none()
                        .px_3()
                        .pt_2()
                        .truncate()
                        .text_size(LABEL)
                        .text_color(p.secondary)
                        .child(title),
                )
                .child(
                    self.pointed(div().id("sessions-chart"), cx)
                        .relative()
                        .flex_1()
                        .min_h_0()
                        .w_full()
                        .child(drawing)
                        .children(self.tip(&p)),
                )
                .into_any_element(),
        )
    }

    /// What the pointer does over the chart and the timeline.
    pub(super) fn pointed(&self, d: Stateful<Div>, cx: &mut Context<Self>) -> Stateful<Div> {
        d.cursor(CursorStyle::Crosshair)
            .on_mouse_down(MouseButton::Left, cx.listener(Self::on_down))
            .on_mouse_up(
                MouseButton::Left,
                cx.listener(|this, ev: &MouseUpEvent, _, cx| this.on_up(Some(ev.position), cx)),
            )
            .on_mouse_up_out(
                MouseButton::Left,
                cx.listener(|this, _, _, cx| this.on_up(None, cx)),
            )
            .on_mouse_move(cx.listener(|this, ev, _, cx| this.on_move(ev, cx)))
            .on_scroll(cx.listener(Self::on_wheel))
            .on_hover(cx.listener(|this, over: &bool, _, cx| {
                if !over && this.over.take().is_some() {
                    cx.notify();
                }
            }))
    }

    /// What the pointer is over, beside it.
    pub(super) fn tip(&self, p: &Palette) -> Option<impl IntoElement + use<>> {
        let (pick, at) = self.over?;
        let a = self.about(pick)?;
        let first = self.data.as_ref()?.first;
        let when = format!("{:.6} s", (a.from - first) as f64 / 1e9);
        let left = self.along(at.x) < 0.6;
        let box_ = v_flex()
            .max_w(px(420.0))
            .p_2()
            .gap_1()
            .rounded(px(theme::tide::radius::MD))
            .bg(p.raised)
            .border_1()
            .border_color(p.border_strong)
            .text_size(LABEL)
            .child(div().font(theme::ui_medium()).child(a.title))
            .when(!a.text.is_empty(), |d| {
                let color = if a.bad { p.danger } else { p.text };
                d.child(div().text_color(color).child(a.text))
            })
            .child(div().text_color(p.secondary).child(when));
        let corner = if left {
            Anchor::TopLeft
        } else {
            Anchor::TopRight
        };
        let away = px(if left { 14.0 } else { -14.0 });
        Some(deferred(
            anchored()
                .anchor(corner)
                .position(at + point(away, px(14.0)))
                .snap_to_window_with_margin(px(8.0))
                .child(box_),
        ))
    }

    // ---------------------------------------------------------------- looks

    fn status(&self) -> (SharedString, bool) {
        let Some(d) = &self.source else {
            return ("The dissection worker isn't running.".into(), true);
        };
        match &self.state {
            State::Failed(e) => (e.clone(), true),
            State::Running if self.scanned == 0 && d.is_busy() => (
                "Reading starts once every packet is dissected…".into(),
                false,
            ),
            State::Running => {
                let done = (self.scanned * 100 / d.rows().max(1)).min(99);
                (format!("Reading… {done} %").into(), false)
            }
            State::Done if self.partial => (
                "Read while packets were still coming in. Read again for all of them.".into(),
                false,
            ),
            State::Done => {
                let Some(d) = &self.data else {
                    return ("".into(), false);
                };
                match self.item {
                    Some(Item::Tester(t)) if d.testers[t].left_out > 0 && !self.timeline => {
                        let n = thousands(d.testers[t].left_out);
                        let s = format!("{n} more requests, all accepted, aren't listed");
                        (s.into(), false)
                    }
                    _ => ("".into(), false),
                }
            }
        }
    }

    /// A choice of two or more, one of them made.
    pub(super) fn choice(
        &self,
        p: &Palette,
        id: &'static str,
        names: &[&'static str],
        now: usize,
        cx: &mut Context<Self>,
        choose: impl Fn(&mut Self, usize, &mut Context<Self>) + Copy + 'static,
    ) -> Div {
        let parts = names.iter().enumerate().map(|(i, name)| {
            div()
                .id((id, i))
                .h_full()
                .px_2()
                .flex()
                .items_center()
                .text_size(LABEL)
                .cursor_pointer()
                .when(i > 0, |d| d.border_l_1().border_color(p.border_strong))
                .map(|d| match i == now {
                    true => d.bg(p.selected_unfocused).font(theme::ui_medium()),
                    false => d.hover(|d| d.bg(p.hover)),
                })
                .child(*name)
                .on_click(cx.listener(move |this, _, window, cx| {
                    window.focus(&this.focus, cx);
                    choose(this, i, cx);
                }))
        });
        let parts: Vec<_> = parts.collect();
        h_flex()
            .flex_none()
            .h(px(24.0))
            .rounded(px(theme::tide::radius::MD))
            .border_1()
            .border_color(p.border_strong)
            .overflow_hidden()
            .children(parts)
    }

    fn header(&self, p: &Palette, cx: &mut Context<Self>) -> impl IntoElement + use<> {
        let (status, bad) = self.status();
        let tool = |id: &'static str, img, tip: &'static str| {
            Button::new(id)
                .ghost()
                .small()
                .tooltip(tip)
                .child(icon(img).size(px(14.0)).text_color(p.secondary))
        };
        let data = self.data.as_ref();
        let title = match (data, self.item) {
            (Some(d), Some(Item::Tester(t))) => tester_among(&d.testers, t),
            (Some(d), Some(Item::Service(s))) => {
                let s = &d.services[s];
                match &s.name {
                    Some(_) => named(&s.name, s.id),
                    None => format!("Service 0x{:04X}", s.id),
                }
            }
            _ => "DoIP and SOME/IP sessions".into(),
        };
        let someip = matches!(self.item, Some(Item::Service(_)));
        let both = data.is_some_and(|d| !d.testers.is_empty() && !d.services.is_empty());
        let left = match self.timeline {
            true => h_flex()
                .flex_none()
                .gap_3()
                .when(both, |d| {
                    let names = ["DoIP", "SOME/IP"];
                    let now = usize::from(someip);
                    d.child(
                        self.choice(p, "sessions-kind", &names, now, cx, |this, i, cx| {
                            this.show_someip(i == 1, cx)
                        }),
                    )
                })
                .when(data.is_some(), |d| d.children(self.legend(p, someip))),
            false => h_flex()
                .flex_none()
                .child(div().font(theme::ui_medium()).text_size(BODY).child(title)),
        };
        h_flex()
            .flex_none()
            .w_full()
            .min_w_0()
            .flex_wrap()
            .justify_end()
            .px_3()
            .py(px(4.0))
            .gap_2()
            .child(left)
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
                h_flex()
                    .flex_none()
                    .gap_2()
                    .child(
                        Switch::new("sessions-problems")
                            .small()
                            .checked(self.problems)
                            .tooltip("Leave out what went well")
                            .on_change(cx.listener(|this, on: &bool, _, cx| {
                                this.problems = *on;
                                this.selected = None;
                                this.arrange();
                                cx.notify();
                            })),
                    )
                    .child(
                        div()
                            .text_size(LABEL)
                            .text_color(p.secondary)
                            .child("Problems only"),
                    ),
            )
            .child(self.choice(
                p,
                "sessions-look",
                &["Table", "Timeline"],
                usize::from(self.timeline),
                cx,
                |this, i, cx| this.set_timeline(i == 1, cx),
            ))
            .when(!self.timeline, |d| d.children(self.packet_buttons(cx)))
            .child(
                tool("sessions-again", "reload", "Read again")
                    .on_click(cx.listener(|this, _, _, cx| this.ask(cx))),
            )
            .child(
                Button::new("sessions-big")
                    .ghost()
                    .small()
                    .label(if self.big { "Smaller" } else { "Larger" })
                    .tooltip(match self.big {
                        true => "Show the packet list again",
                        false => "Use the packet list's room too",
                    })
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.big = !this.big;
                        cx.emit(StatsPaneEvent::Resize);
                        cx.notify();
                    })),
            )
            .child(
                tool("sessions-close", "close", "Close (Esc)")
                    .on_click(cx.listener(|_, _, _, cx| cx.emit(StatsPaneEvent::Close))),
            )
    }

    pub(super) fn packet_buttons(&self, cx: &mut Context<Self>) -> [Button; 2] {
        let tip = match self.selected {
            Some(_) => "Filter for the packets of what is selected (Enter, or double-click)",
            None => "Filter for all of its packets",
        };
        [
            Button::new("sessions-filter")
                .ghost()
                .small()
                .label("Show packets")
                .tooltip(tip)
                .disabled(self.filter().is_none())
                .on_click(cx.listener(|this, _, _, cx| this.use_filter(cx))),
            Button::new("sessions-copy")
                .ghost()
                .small()
                .label("Copy")
                .tooltip(match self.timeline {
                    true => "Copy what is said of it",
                    false => "Copy the table, to paste in a spreadsheet",
                })
                .disabled(match self.timeline {
                    true => self.selected.is_none(),
                    false => self.rows.is_empty(),
                })
                .on_click(cx.listener(|this, _, _, cx| this.copy(true, cx))),
        ]
    }

    fn sidebar(
        &self,
        d: &Sessions,
        p: &Palette,
        cx: &mut Context<Self>,
    ) -> impl IntoElement + use<> {
        let entry = |id: ElementId,
                     name: String,
                     (state, bad): (String, bool),
                     item: Item,
                     cx: &mut Context<Self>| {
            let on = self.item == Some(item);
            let tip: SharedString = format!("{name}: {state}").into();
            h_flex()
                .id(id)
                .flex_none()
                .h(px(settings::get().menu_item_h() - 2.0))
                .px_3()
                .gap_2()
                .text_size(BODY)
                .cursor_pointer()
                .map(|d| match on {
                    true => d.bg(p.selected_unfocused),
                    false => d.hover(|d| d.bg(p.hover)),
                })
                .tooltip(move |window, cx| Tooltip::new(tip.clone()).build(window, cx))
                .child(div().flex_1().min_w(px(90.0)).truncate().child(name))
                .child(
                    div()
                        .min_w_0()
                        .truncate()
                        .text_size(LABEL)
                        .text_color(if bad { p.danger } else { p.secondary })
                        .child(state),
                )
                .on_click(cx.listener(move |this, _, window, cx| {
                    window.focus(&this.focus, cx);
                    this.open(item, cx);
                }))
        };
        let title = |s: &'static str| {
            div()
                .flex_none()
                .px_3()
                .pt_2()
                .pb_1()
                .text_size(LABEL)
                .text_color(p.secondary)
                .child(s)
        };
        let testers = d.testers.iter().enumerate().map(|(i, t)| {
            let state = match t.problems() {
                0 => ("no problems".into(), false),
                n => (count(n, "problem", "problems"), true),
            };
            let name = tester_among(&d.testers, i);
            entry(("tester", i).into(), name, state, Item::Tester(i), cx)
        });
        let testers: Vec<_> = testers.collect();
        let services = d.services.iter().enumerate().map(|(i, s)| {
            let name = named(&s.name, s.id);
            let item = Item::Service(i);
            let state = match service_state(s) {
                // There is no room for all kinds of them.
                (all, true) if all.contains(',') => {
                    (count(s.problems(), "problem", "problems"), true)
                }
                one => one,
            };
            entry(("service", i).into(), name, state, item, cx)
        });
        let services: Vec<_> = services.collect();
        let none = |s: &'static str| {
            div()
                .flex_none()
                .px_3()
                .py_1()
                .text_size(BODY)
                .text_color(p.secondary)
                .child(s)
        };
        let no_services = services.is_empty();
        div()
            .flex_none()
            .relative()
            .w(px(SIDEBAR_W))
            .max_w(relative(0.36))
            .h_full()
            .border_r_1()
            .border_color(p.border)
            .child(
                v_flex()
                    .id("sessions-side")
                    .size_full()
                    .overflow_y_scroll()
                    .track_scroll(&self.side)
                    .pb_1()
                    .child(title("DoIP sessions"))
                    .when(testers.is_empty(), |d| {
                        d.child(none("None in this capture"))
                    })
                    .children(testers)
                    .child(title("SOME/IP services"))
                    .when(no_services, |d| {
                        d.child(none("None found")).child(
                            h_flex()
                                .flex_none()
                                .px_1()
                                .child(ports_button("sessions-ports", "Set its ports…")),
                        )
                    })
                    .children(services),
            )
            .vertical_scrollbar(&self.side)
    }

    /// (what, value, more of it, what colour the value has)
    fn facts(&self, d: &Sessions, p: &Palette) -> Vec<(&'static str, String, String, Hsla)> {
        let plain = |what, value: String| (what, value, String::new(), p.text);
        let bad = |what, n: u64| {
            let color = if n > 0 { p.danger } else { p.text };
            (what, thousands(n), String::new(), color)
        };
        let secs = |at: i64| {
            let s = format!("{:.2}", (at - d.first) as f64 / 1e9);
            format!("{} s", s.trim_end_matches('0').trim_end_matches('.'))
        };
        match self.item {
            Some(Item::Tester(t)) => {
                let t = &d.testers[t];
                let gateway = match t.gateway {
                    Some(g) => format!("{}, {}", ecu_name(t, g), t.gateway_host),
                    None => t.gateway_host.clone(),
                };
                let mut out = vec![
                    plain("Tester", format!("0x{:04X}, {}", t.address, t.host)),
                    plain("Gateway", gateway.replace("ECU ", "")),
                ];
                if let Some(c) = t.connections.last() {
                    let (text, more, good) = activation(c);
                    let color = match (good, &c.activation) {
                        (true, None) => p.text,
                        (true, _) => p.success,
                        _ => p.danger,
                    };
                    out.push(("Routing activation", text, more, color));
                }
                if t.connections.len() > 1 {
                    let n = t.connections.len() as u64;
                    out.push(plain("Connections", thousands(n)));
                }
                let ecus = t.ecus.iter();
                let ecus = ecus.filter(|e| !sessions::is_functional(e.address));
                out.extend([
                    plain("ECUs asked", ecus.count().to_string()),
                    plain("Requests", thousands(t.total)),
                    bad("Refused", t.refused),
                    bad("Unanswered", t.unanswered),
                ]);
                if t.slowest > 0 {
                    out.push(plain("Slowest answer", span(t.slowest)));
                }
                out
            }
            Some(Item::Service(s)) => {
                let s = &d.services[s];
                let mut out = Vec::new();
                match s.offers.last() {
                    Some(o) => {
                        let by = match o.endpoints.first() {
                            Some(e) => e.clone(),
                            None => o.host.clone(),
                        };
                        out.push(plain("Offered by", by));
                        out.push(plain("Version", format!("{}.{}", o.version.0, o.version.1)));
                        let spans = s.offers.iter().take(2).map(|o| match o.ending {
                            Ending::CaptureEnd => format!("{} to the end", secs(o.from)),
                            _ => format!("{} to {}", secs(o.from), secs(o.to)),
                        });
                        let mut text = spans.collect::<Vec<_>>().join(", ");
                        if s.offers.len() > 2 {
                            text += &format!(" and {} more", s.offers.len() - 2);
                        }
                        out.push(plain("Offered from", text));
                    }
                    None if s.never_offered() => {
                        let who = s.searches[0].host.clone();
                        let n = s.searches.len() as u64;
                        out.push(("Offered", "Never".into(), String::new(), p.danger));
                        let text = format!("{}, by {who}", count(n, "time", "times"));
                        out.push(plain("Searched for", text));
                    }
                    None => out.push(plain("Offered", "Not seen in this capture".into())),
                }
                out.extend([
                    plain("Subscribers", s.subscribers.len().to_string()),
                    plain("Messages", thousands(s.messages)),
                ]);
                let known = s.lines.iter().any(|l| l.lost.is_some());
                if known {
                    out.push(bad("Lost", s.lost));
                } else if s.lines.iter().any(|l| l.kind == LineKind::Event) {
                    out.push(("Lost", "Can't be told".into(), String::new(), p.secondary));
                }
                out.push(bad("Failed", s.errors));
                out.push(bad("Unanswered", s.unanswered));
                if s.refused > 0 {
                    out.push(bad("Refused subscriptions", s.refused));
                }
                out
            }
            None => Vec::new(),
        }
    }

    fn render_table(
        &self,
        d: &Arc<Sessions>,
        p: Palette,
        focused: bool,
        cx: &mut Context<Self>,
    ) -> Div {
        let doip = matches!(self.item, Some(Item::Tester(_)));
        let columns = if doip { DOIP } else { SOMEIP };
        let head = columns.iter().map(|c| c.cell().child(c.0));
        let head = h_flex()
            .flex_none()
            .w_full()
            .h(px(HEAD_H))
            .bg(p.raised)
            .border_y_1()
            .border_color(p.border)
            .text_size(LABEL)
            .text_color(p.secondary)
            .children(head);
        if self.rows.is_empty() {
            let text = match (self.problems, self.item) {
                (true, _) => "Nothing went wrong here.",
                (_, Some(Item::Service(_))) => {
                    "No messages of this service, only what was said about offering it."
                }
                _ => "No requests in this capture.",
            };
            return v_flex().flex_1().min_h_0().w_full().child(head).child(
                div()
                    .p_3()
                    .text_size(BODY)
                    .text_color(p.secondary)
                    .child(text),
            );
        }
        let (rows, view, data) = (self.rows.clone(), cx.entity(), d.clone());
        let list = uniform_list("sessions-rows", rows.len(), move |range, _, cx| {
            let this = view.read(cx);
            let now = this.place();
            let item = this.item;
            let one = |place: usize| {
                let row = *rows.get(place)?;
                let on = now == Some(place);
                let cells: Vec<AnyElement> = match item? {
                    Item::Tester(t) => {
                        let t = data.testers.get(t)?;
                        request_cells(&data, t, t.requests.get(row)?, &p)
                    }
                    Item::Service(s) => {
                        line_cells(&data, data.services.get(s)?.lines.get(row)?, &p)
                    }
                };
                let (left, right) = (view.clone(), view.clone());
                Some(
                    h_flex()
                        .id(("sessions-row", place))
                        .w_full()
                        .h(px(row_h()))
                        .border_b_1()
                        .border_color(p.border)
                        .map(|d| match (on, focused) {
                            (true, true) => d.bg(p.selected),
                            (true, false) => d.bg(p.selected_unfocused),
                            _ => d.hover(|d| d.bg(p.hover)),
                        })
                        .children(cells)
                        .on_click(move |ev, window, cx| {
                            let twice = ev.click_count() == 2;
                            left.update(cx, |this, cx| {
                                window.focus(&this.focus, cx);
                                this.select_row(place, cx);
                                if twice {
                                    this.use_filter(cx);
                                }
                            })
                        })
                        .on_mouse_down(MouseButton::Right, move |ev, window, cx| {
                            right.update(cx, |this, cx| {
                                window.focus(&this.focus, cx);
                                this.select_row(place, cx);
                                this.menu(ev.position, cx);
                            })
                        }),
                )
            };
            range.filter_map(one).collect::<Vec<_>>()
        })
        .track_scroll(&self.list)
        .flex_1()
        .min_h_0()
        .w_full()
        .text_size(BODY);
        v_flex()
            .relative()
            .flex_1()
            .min_h(px(HEAD_H + 2.0 * row_h()))
            .w_full()
            .child(
                div()
                    .id("sessions-across")
                    .size_full()
                    .overflow_x_scroll()
                    .track_scroll(&self.across)
                    .child(
                        v_flex()
                            .h_full()
                            .min_w_full()
                            .w(px(TABLE_W))
                            .child(head)
                            .child(list),
                    ),
            )
            .vertical_scrollbar(&self.list)
            .horizontal_scrollbar(&self.across)
    }

    fn render_page(
        &self,
        d: &Arc<Sessions>,
        p: Palette,
        focused: bool,
        cx: &mut Context<Self>,
    ) -> Div {
        let facts = self.facts(d, &p);
        let facts = facts.into_iter().map(|(what, value, more, color)| {
            v_flex()
                .flex_none()
                .child(div().text_size(LABEL).text_color(p.secondary).child(what))
                .child(
                    h_flex()
                        .gap_1()
                        .text_size(BODY)
                        .child(div().text_color(color).child(value))
                        .when(!more.is_empty(), |d| d.child(more)),
                )
        });
        let facts = h_flex()
            .flex_none()
            .w_full()
            .flex_wrap()
            .items_start()
            .px_3()
            .pb_2()
            .gap_x(px(28.0))
            .gap_y_1()
            .children(facts);
        let (table, chart) = (self.render_table(d, p, focused, cx), self.chart(p, cx));
        v_flex()
            .flex_1()
            .min_h_0()
            .w_full()
            .child(facts)
            .child(table)
            .children(chart)
    }

    /// Neither is in the capture, or Wireshark can't tell.
    fn render_nothing(&self, p: &Palette) -> Div {
        let line = |s: &'static str| div().max_w(px(560.0)).text_color(p.secondary).child(s);
        v_flex()
            .flex_1()
            .w_full()
            .p_3()
            .gap_2()
            .text_size(BODY)
            .child(
                div()
                    .font(theme::ui_medium())
                    .child("No DoIP or SOME/IP was found in this capture"),
            )
            .child(line(
                "DoIP is found by itself. SOME/IP is only found on the ports it is told: \
                 set the field someip.ports.udp in the preferences to 30490, the port that \
                 services are announced on. The services' own ports are then learned from \
                 the announcements.",
            ))
            .child(h_flex().child(ports_button("sessions-prefs", "Preferences…")))
    }
}

/// Opens the preferences.
fn ports_button(id: &'static str, label: &'static str) -> Button {
    Button::new(id)
        .ghost()
        .small()
        .label(label)
        .tooltip("Set someip.ports.udp, usually to 30490")
        .on_click(|_, window, cx| window.dispatch_action(Box::new(EditPreferences), cx))
}

/// The rows hold words, not only data: they have more room than the packet list's.
fn row_h() -> f32 {
    settings::get().row_h() + 8.0
}

/// (title, its width or None for its share, its share, whether it's on the right)
struct Column(&'static str, Option<f32>, f32, bool);

const DOIP: &[Column] = &[
    Column("Time", Some(88.0), 0.0, true),
    Column("ECU", Some(150.0), 0.0, false),
    Column("Request", None, 1.15, false),
    Column("Answer", None, 1.0, false),
    Column("Took", Some(224.0), 0.0, false),
];
const SOMEIP: &[Column] = &[
    Column("Name", None, 1.4, false),
    Column("Kind", Some(120.0), 0.0, false),
    Column("Client", None, 0.9, false),
    Column("Messages", Some(96.0), 0.0, true),
    Column("Every", Some(96.0), 0.0, false),
    Column("Longest gap or answer", None, 1.1, false),
    Column("Problems", None, 0.8, false),
];

impl Column {
    fn cell(&self) -> Div {
        let d = div().px(px(8.0)).truncate();
        let d = match self.1 {
            Some(w) => d.flex_none().w(px(w)),
            None => d
                .min_w(px(80.0))
                .flex_basis(px(0.0))
                .flex_shrink(1.0)
                .flex_grow(self.2),
        };
        d.when(self.3, |d| d.text_right())
    }
}

fn data(s: String, color: Hsla) -> Div {
    div()
        .flex_none()
        .font(theme::data_font())
        .text_size(px(settings::get().data_px))
        .text_color(color)
        .child(s)
}

fn request_cells(d: &Sessions, t: &Tester, r: &Request, p: &Palette) -> Vec<AnyElement> {
    let time = format!("{:.3}", (r.at - d.first) as f64 / 1e9);
    let (img, text, more, note) = outcome(r);
    let bad = r.outcome.is_problem();
    let color = match (bad, img) {
        (true, _) => p.danger,
        (_, None) => p.secondary,
        _ => p.text,
    };
    let share = match r.outcome {
        Outcome::Open | Outcome::Silent | Outcome::Unanswered => 0.0,
        _ => (r.took / i64::from(r.blocks.max(1))) as f32 / t.slowest.max(1) as f32,
    };
    let bar = (share > 0.0).then(|| {
        div()
            .flex_none()
            .w(px((share * 100.0).max(3.0)))
            .h(px(6.0))
            .rounded_r(px(2.0))
            .bg(p.series[0])
    });
    let waited = matches!(r.outcome, Outcome::Unanswered);
    let words = |s: String| div().flex_none().child(s);
    let cells = [
        data(time, p.text),
        words(ecu_name(t, r.ecu)),
        h_flex()
            .gap_2()
            .child(words(r.ask.text.clone()))
            .when(!r.ask.data.is_empty(), |d| {
                d.child(data(r.ask.data.clone(), p.secondary))
            }),
        h_flex()
            .gap_1()
            .children(img.map(|i| {
                let color = if bad { p.danger } else { p.success };
                icon(i).flex_none().size(px(12.0)).text_color(color)
            }))
            .when(!text.is_empty(), |d| d.child(words(text).text_color(color)))
            .when(!more.is_empty(), |d| {
                d.child(data(more, if bad { p.secondary } else { p.text }))
            })
            .when(!note.is_empty(), |d| {
                d.child(words(note).text_color(p.secondary))
            }),
        h_flex()
            .gap_2()
            .children(bar)
            .child(words(took(r)).when(waited, |d| d.text_color(p.secondary))),
    ];
    let cells = DOIP.iter().zip(cells);
    cells
        .map(|(c, x)| c.cell().child(x).into_any_element())
        .collect()
}

fn line_cells(d: &Sessions, l: &Line, p: &Palette) -> Vec<AnyElement> {
    let words = |s: String| div().flex_none().child(s);
    let name = l.name.clone();
    let id = format!("0x{:04X}", l.method);
    let messages = match l.kind {
        LineKind::Event => thousands(l.messages),
        _ => count(l.messages, "call", "calls"),
    };
    let every = match (l.kind, l.every) {
        (LineKind::Event, Some(e)) => span(e),
        (LineKind::Event, None) if l.messages > 5 => "on change".into(),
        _ => String::new(),
    };
    let longest = match (l.longest, l.kind) {
        (Some((t, ..)), LineKind::Method) => (format!("{} to answer", span(t)), String::new()),
        // Between messages that only come on a change, the time says nothing.
        (Some((t, at, _)), _) if l.every.is_some() => {
            let at = (at - d.first) as f64 / 1e9;
            (span(t), format!("at {at:.3}"))
        }
        _ => Default::default(),
    };
    let late = l.lost.unwrap_or(0) > 0;
    let all = [
        (l.lost.unwrap_or(0), "lost"),
        (l.unanswered, "unanswered"),
        (l.errors, "failed"),
    ];
    let bad = all.iter().filter(|x| x.0 > 0);
    let bad: Vec<_> = bad.map(|(n, w)| format!("{} {w}", thousands(*n))).collect();
    let cells = [
        h_flex()
            .gap_2()
            .children(name.map(words))
            .child(data(id, p.secondary)),
        words(kind_name(l.kind).into()),
        words(l.client.clone()),
        words(messages),
        words(every),
        h_flex()
            .gap_1()
            .child(words(longest.0).when(late, |d| d.text_color(p.danger)))
            .child(words(longest.1).text_color(p.secondary)),
        match bad.is_empty() {
            true => words("none".into()).text_color(p.secondary),
            false => words(bad.join(", ")).text_color(p.danger),
        },
    ];
    let cells = SOMEIP.iter().zip(cells);
    cells
        .map(|(c, x)| c.cell().child(x).into_any_element())
        .collect()
}

pub(super) fn shape(s: SharedString, color: Hsla, window: &mut Window) -> ShapedLine {
    let run = TextRun {
        len: s.len(),
        font: theme::ui_font(),
        color,
        background_color: None,
        underline: None,
        strikethrough: None,
    };
    window
        .text_system()
        .shape_line(s, theme::LABEL, &[run], None)
}

/// Tells the view where its times are, if that has changed.
pub(super) fn set_plot(
    plot: Bounds<Pixels>,
    now: Bounds<Pixels>,
    view: &Entity<SessionsView>,
    window: &mut Window,
    cx: &mut App,
) {
    if plot != now {
        let view = view.clone();
        window.defer(cx, move |_, cx| {
            view.update(cx, |this, cx| {
                this.plot = plot;
                cx.notify();
            })
        });
    }
}

pub(super) fn paint_band(
    band: Option<(f32, f32)>,
    plot: Bounds<Pixels>,
    p: Palette,
    window: &mut Window,
) {
    if let Some((a, b)) = band {
        let x = |f: f32| plot.left() + plot.size.width * f;
        window.paint_quad(fill(
            Bounds::from_corners(point(x(a), plot.top()), point(x(b), plot.bottom())),
            p.hex_hover,
        ));
    }
}

impl Render for SessionsView {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let p = palette();
        let focused = self.focus.is_focused(window);
        let data = self.data.clone();
        let any = |d: &&Arc<Sessions>| !d.testers.is_empty() || !d.services.is_empty();
        let some = data.as_ref().filter(any);
        let side = match self.timeline {
            true => None,
            false => some.map(|d| self.sidebar(d, &p, cx)),
        };
        let header = self.header(&p, cx);
        let page = match (some, &data) {
            (Some(d), _) if self.timeline => self.render_timeline(d, p, focused, cx),
            (Some(d), _) => self.render_page(d, p, focused, cx),
            (None, Some(_)) => self.render_nothing(&p),
            _ => div().flex_1(),
        };
        h_flex()
            .id("sessions")
            .key_context("Sessions")
            .size_full()
            .items_start()
            .bg(p.surface)
            .capture_key_down(cx.listener(|_, ev: &KeyDownEvent, _, cx| {
                if ev.keystroke.key == "escape" {
                    cx.stop_propagation();
                    cx.emit(StatsPaneEvent::Close);
                }
            }))
            .on_action(cx.listener(|this, _: &CopyFocused, _, cx| this.copy(false, cx)))
            .children(side)
            .child(
                v_flex()
                    .id("sessions-body")
                    .relative()
                    .track_focus(&self.focus)
                    .flex_1()
                    .min_w_0()
                    .h_full()
                    .on_key_down(cx.listener(|this, ev: &KeyDownEvent, _, cx| this.on_key(ev, cx)))
                    .child(header)
                    .child(page)
                    .when(focused, |d| d.child(focus_line())),
            )
    }
}

#[cfg(test)]
mod tests {
    use super::{Dot, span, trace};

    #[test]
    fn times_are_short() {
        let cases = [
            (850_000, "850 µs"),
            (3_200_000, "3.2 ms"),
            (99_960_000, "100 ms"),
            (999_600_000, "1 s"),
            (5_410_000_000, "5.41 s"),
            (5_000_000_000, "5 s"),
            (120_000_000_000, "120 s"),
        ];
        for (ns, s) in cases {
            assert_eq!(span(ns), s);
        }
    }

    #[test]
    fn the_longest_wait_stays_in_sight() {
        let dots: Vec<Dot> = (0..10_000)
            .map(|i| Dot {
                at: i * 1_000_000,
                frame: i as u32 + 1,
                messages: 1,
                wait: (i > 0).then_some(if i == 7777 { 9 } else { 1 }),
            })
            .collect();
        let line = trace(&dots, 0, (0.0, 10.0), 100);
        assert!((90..=102).contains(&line.len()));
        let top = line.iter().max_by(|a, b| a.1.total_cmp(&b.1)).unwrap();
        assert!((top.0 - 0.7777).abs() < 1e-4 && top.1 == 9.0);
        // Few enough: each of them, and one more on each side.
        assert_eq!(trace(&dots, 0, (1.0, 1.01), 100).len(), 13);
        assert!(trace(&[], 0, (0.0, 1.0), 100).is_empty());
    }

    #[test]
    fn testers_are_told_apart() {
        use super::tester_among;
        use packetide_engine::sessions::Tester;
        let one = |address, host: &str, gateway: &str| Tester {
            address,
            host: host.into(),
            gateway_host: gateway.into(),
            ..Default::default()
        };
        let mut all = vec![one(0xE80, "a", "x"), one(0xE81, "a", "x")];
        assert_eq!(tester_among(&all, 0), "Tester 0x0E80");
        all.push(one(0xE80, "b", "x"));
        assert_eq!(tester_among(&all, 0), "0x0E80 at a");
        all.push(one(0xE80, "a", "y"));
        assert_eq!(tester_among(&all, 0), "0x0E80 to x");
        assert_eq!(tester_among(&all, 3), "0x0E80 to y");
        assert_eq!(tester_among(&all, 2), "0x0E80 at b");
    }
}
