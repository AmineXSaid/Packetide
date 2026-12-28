//! The timeline of the DoIP and SOME/IP sessions: a lane for each connection, ECU and service,
//! with what happened where it happened.

use std::sync::Arc;

use gpui_kit::component::scroll::ScrollableElement as _;
use gpui_kit::component::{h_flex, v_flex};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;
use packetide_engine::sessions::{
    self, Ending, LineKind, Outcome, Request, Sessions, Trouble, is_functional,
};
use packetide_engine::uds;

use crate::assets::icon;
use crate::panes::io_graph as graph;
use crate::panes::sessions_view::{
    Item, Pick, REACH, SessionsView, activation, count, ecu_name, named, paint_band, service_state,
    set_plot, shape, span, tester_among,
};
use crate::settings;
use crate::theme::{self, BODY, LABEL, Palette};

const LABELS_W: f32 = 232.0;
const RIGHT: f32 = 16.0;
const AXIS_H: f32 = 24.0;
/// The bars and marks in a lane.
const BAR_H: f32 = 16.0;
const LINE_H: Pixels = px(16.0);

/// A request: when it was made and answered, and its place in the tester's.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Asked {
    at: i64,
    end: i64,
    row: u32,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Lane {
    Title(String),
    Connections(usize),
    /// The requests to one ECU, and which of them went wrong (places in the first list).
    Ecu {
        tester: usize,
        address: u16,
        rows: Vec<Asked>,
        bad: Vec<u32>,
    },
    Service(usize),
    Restarts(String, Vec<usize>),
}

pub fn lanes(d: &Sessions, someip: bool, problems: bool) -> Vec<Lane> {
    let mut out = Vec::new();
    if someip {
        let all = d.services.iter().enumerate();
        let all = all.filter(|(_, s)| !problems || s.problems() > 0 || s.never_offered());
        out.extend(all.map(|(i, _)| Lane::Service(i)));
        let mut hosts: Vec<(&str, Vec<usize>)> = Vec::new();
        for (i, r) in d.restarts.iter().enumerate() {
            match hosts.iter_mut().find(|h| h.0 == r.host) {
                Some(h) => h.1.push(i),
                None => hosts.push((&r.host, vec![i])),
            }
        }
        if !hosts.is_empty() {
            out.push(Lane::Title("Restarts".into()));
        }
        out.extend(hosts.into_iter().map(|h| Lane::Restarts(h.0.into(), h.1)));
        return out;
    }
    for (i, t) in d.testers.iter().enumerate() {
        if problems && t.problems() == 0 {
            continue;
        }
        out.push(Lane::Title(tester_among(&d.testers, i)));
        out.push(Lane::Connections(i));
        let mut ecus: Vec<_> = t.ecus.iter().collect();
        ecus.sort_by_key(|e| (is_functional(e.address), e.address));
        ecus.retain(|e| !problems || e.refused + e.unanswered > 0);
        let mut rows: std::collections::HashMap<u16, (Vec<Asked>, Vec<u32>)> = Default::default();
        for (n, r) in t.requests.iter().enumerate() {
            let (all, bad) = rows.entry(r.ecu).or_default();
            if r.outcome.is_problem() {
                bad.push(all.len() as u32);
            }
            all.push(Asked {
                at: r.at,
                end: r.end,
                row: n as u32,
            });
        }
        out.extend(ecus.into_iter().map(|e| {
            let (rows, bad) = rows.remove(&e.address).unwrap_or_default();
            Lane::Ecu {
                tester: i,
                address: e.address,
                rows,
                bad,
            }
        }));
    }
    out
}

fn lane_h() -> f32 {
    settings::get().row_h() + 32.0
}

/// (name, what is said of it, whether that is bad)
fn labels(d: &Sessions, lane: &Lane) -> (String, String, bool) {
    match lane {
        Lane::Title(s) => (s.clone(), String::new(), false),
        Lane::Connections(t) => {
            let all = &d.testers[*t].connections;
            let (text, bad) = match (all.len(), all.last()) {
                (1, Some(c)) => {
                    let (text, more, good) = activation(c);
                    match (&c.activation, good) {
                        (Some(_), true) => ("routing active".into(), false),
                        (None, _) => ("began before the capture".into(), false),
                        _ => (format!("{text} {more}").to_lowercase(), true),
                    }
                }
                (n, _) => {
                    let bad = all.iter().filter(|c| !activation(c).2).count();
                    match bad {
                        0 => (count(n as u64, "connection", "connections"), false),
                        _ => (format!("{bad} of {n} not let in"), true),
                    }
                }
            };
            ("Connection".into(), text, bad)
        }
        Lane::Ecu {
            tester, address, ..
        } => {
            let t = &d.testers[*tester];
            let e = t.ecus.iter().find(|e| e.address == *address);
            let (n, refused, unanswered) =
                e.map_or((0, 0, 0), |e| (e.requests, e.refused, e.unanswered));
            let text = match (refused, unanswered) {
                (0, 0) => count(n, "request", "requests"),
                (r, 0) => format!("{r} refused"),
                (0, u) => format!("{u} unanswered"),
                (r, u) => format!("{r} refused, {u} unanswered"),
            };
            (ecu_name(t, *address), text, refused + unanswered > 0)
        }
        Lane::Service(s) => {
            let s = &d.services[*s];
            let (state, bad) = service_state(s);
            let subscribers = || count(s.subscribers.len() as u64, "subscriber", "subscribers");
            let text = match (bad, s.subscribers.is_empty()) {
                _ if s.never_offered() => "searched for, never offered".into(),
                (true, true) => state,
                (true, false) => format!("{state}, {}", subscribers()),
                (_, false) => subscribers(),
                _ => count(s.messages, "message", "messages"),
            };
            (named(&s.name, s.id), text, bad || s.never_offered())
        }
        Lane::Restarts(host, all) => {
            let at = (d.restarts[all[0]].at - d.first) as f64 / 1e9;
            let text = match all.len() {
                1 => format!("restarted at {at:.1} s"),
                n => format!("restarted {n} times"),
            };
            (host.clone(), text, false)
        }
    }
}

// -------------------------------------------------------------------- drawing

/// A lane being painted.
struct Paint<'a> {
    d: &'a Sessions,
    p: Palette,
    /// The lane, without its label.
    b: Bounds<Pixels>,
    first: i64,
    from: f64,
    to: f64,
    selected: Option<Pick>,
    window: &'a mut Window,
    cx: &'a mut App,
}

impl Paint<'_> {
    fn x(&self, at: i64) -> Pixels {
        let s = (at - self.first) as f64 / 1e9;
        // What is far outside is as good as just outside.
        let f = ((s - self.from) / (self.to - self.from)).clamp(-0.5, 1.5);
        self.b.left() + self.b.size.width * f as f32
    }

    /// The time at `x`.
    fn at(&self, x: Pixels) -> i64 {
        let f = f64::from((x - self.b.left()) / self.b.size.width.max(px(1.0)));
        self.first + ((self.from + f * (self.to - self.from)) * 1e9) as i64
    }

    fn quad(&self, x0: Pixels, x1: Pixels, y: f32, h: f32) -> Bounds<Pixels> {
        let y = self.b.top() + px(y);
        Bounds::from_corners(point(x0, y), point(x1, y + px(h)))
    }

    fn fill(&mut self, b: Bounds<Pixels>, color: Hsla) {
        self.window.paint_quad(fill(b, color).corner_radii(px(2.0)));
    }

    fn ring(&mut self, pick: Pick, b: Bounds<Pixels>) {
        if self.selected == Some(pick) {
            let b = b.dilate(px(4.0));
            let q = quad(
                b,
                px(4.0),
                transparent_black(),
                px(2.0),
                self.p.focus,
                BorderStyle::Solid,
            );
            self.window.paint_quad(q);
        }
    }

    fn text(&mut self, l: &ShapedLine, x: Pixels, y: f32, behind: bool) {
        let at = point(x, self.b.top() + px(y));
        if behind {
            let b = Bounds::new(
                at - point(px(2.0), px(0.0)),
                size(l.width() + px(4.0), LINE_H),
            );
            self.window.paint_quad(fill(b, self.p.surface));
        }
        let _ = l.paint(at, LINE_H, TextAlign::Left, None, self.window, self.cx);
    }

    fn cross(&mut self, x: Pixels, y: f32) {
        let c = point(x, self.b.top() + px(y));
        let r = px(4.0);
        for s in [px(1.0), px(-1.0)] {
            let mut path = PathBuilder::stroke(px(1.5));
            path.move_to(point(c.x - r, c.y - r * f32::from(s)));
            path.line_to(point(c.x + r, c.y + r * f32::from(s)));
            if let Ok(path) = path.build() {
                self.window.paint_path(path, self.p.danger);
            }
        }
    }

    /// A triangle; the words beside it say what it means.
    fn warning(&mut self, x: Pixels, y: f32) {
        let c = point(x, self.b.top() + px(y));
        let mut path = PathBuilder::fill();
        path.move_to(c - point(px(0.0), px(5.0)));
        path.line_to(c + point(px(6.0), px(5.0)));
        path.line_to(c + point(px(-6.0), px(5.0)));
        path.close();
        if let Ok(path) = path.build() {
            self.window.paint_path(path, self.p.danger);
        }
        let mark = Bounds::new(c - point(px(0.5), px(1.5)), size(px(1.0), px(3.0)));
        self.window.paint_quad(fill(mark, self.p.surface));
        let mark = Bounds::new(c + point(px(-0.5), px(2.5)), size(px(1.0), px(1.0)));
        self.window.paint_quad(fill(mark, self.p.surface));
    }

    fn lane(&mut self, lane: &Lane, ticks: &[f32]) {
        for t in ticks {
            let x = (self.b.left() + self.b.size.width * *t).floor();
            let b = Bounds::new(point(x, self.b.top()), size(px(1.0), self.b.size.height));
            self.window.paint_quad(fill(b, self.p.border));
        }
        match lane {
            Lane::Title(_) => {}
            Lane::Connections(t) => self.connections(*t),
            Lane::Ecu {
                tester, rows, bad, ..
            } => self.requests(*tester, rows, bad),
            Lane::Service(s) => self.service(*s),
            Lane::Restarts(_, all) => self.restarts(all),
        }
    }

    fn bar(&mut self, pick: Pick, (from, to): (i64, i64), y: f32, text: &str, bad: bool) {
        let (x0, x1) = (self.x(from), self.x(to));
        let b = self.quad(x0, x1.max(x0 + px(3.0)), y, BAR_H);
        let color = if bad { self.p.danger } else { self.p.series[0] };
        self.fill(b, color.opacity(0.25));
        let l = shape(text.to_string().into(), self.p.text, self.window);
        let left = x0.max(self.b.left()) + px(8.0);
        if left + l.width() + px(4.0) < x1.min(self.b.right()) {
            self.text(&l, left, y, false);
        }
        self.ring(pick, b);
    }

    fn connections(&mut self, tester: usize) {
        let d = self.d;
        let t = &d.testers[tester];
        for (i, c) in t.connections.iter().enumerate() {
            let (text, more, good) = activation(c);
            let ends = format!("{} to {}", t.host, t.gateway_host);
            let text = match (good, &c.activation) {
                (true, Some(_)) => format!("Routing active, {ends}"),
                (true, None) => ends,
                _ => format!("{text} {more}"),
            };
            let pick = Pick::Connection(tester, i);
            self.bar(pick, (c.from, c.to), 12.0, &text, !good);
        }
    }

    fn requests(&mut self, tester: usize, rows: &[Asked], bad: &[u32]) {
        let d = self.d;
        let all = &d.testers[tester].requests;
        let get = |i: usize| rows.get(i).map(|r| &all[r.row as usize]);
        // The first may have begun before.
        let begin = self.at(self.b.left());
        let end = self.at(self.b.right());
        let mut i = rows.partition_point(|r| r.at < begin).saturating_sub(1);
        while let Some(r) = get(i).filter(|r| r.at <= end) {
            i += 1;
            if !r.outcome.is_problem() {
                let x = self.request(r, get(i));
                // Of those on top of each other one is enough, unless another lasts longer.
                let free = self.at(x);
                let hidden = rows[i..]
                    .iter()
                    .take_while(|r| r.at < free && r.end <= free);
                i += hidden.count();
            }
        }
        let at = |b: &u32| rows[*b as usize].at;
        let mut i = bad.partition_point(|b| at(b) < begin).saturating_sub(1);
        while let Some(b) = bad.get(i).filter(|b| at(b) <= end) {
            let place = *b as usize;
            let x = self.request(&all[rows[place].row as usize], get(place + 1));
            let free = self.at(x);
            i += 1;
            let hidden = bad[i..].iter().map(|b| rows[*b as usize]);
            i += hidden.take_while(|r| r.at < free && r.end <= free).count();
        }
        // Whatever is on top of it.
        if let Some(Pick::Request(t, n)) = self.selected
            && t == tester
            && rows.binary_search_by_key(&(n as u32), |r| r.row).is_ok()
        {
            let b = self.request_box(&all[n]);
            self.ring(Pick::Request(t, n), b);
        }
    }

    fn request_box(&self, r: &Request) -> Bounds<Pixels> {
        let x = self.x(r.at);
        self.quad(x, self.x(r.end).max(x + px(4.0)), 12.0, BAR_H)
    }

    /// Paints one and returns where the next one can be seen.
    fn request(&mut self, r: &Request, next: Option<&Request>) -> Pixels {
        let p = self.p;
        let b = self.request_box(r);
        let until = next.map_or(self.b.right(), |n| self.x(n.at));
        let wide = b.size.width > px(12.0);
        // Words: in the middle of it, or behind it as far as nothing else is there.
        let mut inside = None;
        let mut behind = None;
        match r.outcome {
            Outcome::Unanswered => {
                let q = quad(
                    b,
                    px(2.0),
                    p.danger.opacity(0.12),
                    px(1.0),
                    p.danger,
                    BorderStyle::Dashed,
                );
                self.window.paint_quad(q);
                let what = r.ask.text.to_lowercase();
                inside = Some((format!("No answer: {what}"), p.danger, 2));
            }
            Outcome::Refused(c) | Outcome::Undelivered(c) => {
                self.fill(b, p.danger);
                let why = match r.outcome {
                    Outcome::Refused(_) => uds::refusal(c),
                    _ => format!("not delivered, {}", uds::undelivered(c)),
                };
                behind = Some((why, p.danger, 1));
            }
            Outcome::Open | Outcome::Silent => self.fill(b, p.series[0].opacity(0.45)),
            Outcome::Accepted if r.waits > 0 && wide => {
                let hatch = pattern_slash(p.series[0].opacity(0.4), 2.0, 6.0);
                let q = quad(b, px(2.0), hatch, px(1.0), p.series[0], BorderStyle::Solid);
                self.window.paint_quad(q);
                let text = format!("{}, {}", r.ask.text, span(r.end - r.at));
                inside = Some((text, p.text, 0));
            }
            Outcome::Accepted => {
                self.fill(b, p.series[0]);
                if r.blocks > 1 {
                    behind = Some((format!("Transfer {}", uds::size(r.bytes)), p.text, 0));
                }
            }
        }
        let mut free = b.right() + px(1.0);
        if let Some((text, color, sign)) = inside {
            let l = shape(text.into(), color, self.window);
            let sign_w = px(if sign > 0 { 18.0 } else { 0.0 });
            let (x0, x1) = (b.left().max(self.b.left()), b.right().min(self.b.right()));
            let room = x1 - x0 - px(16.0);
            if l.width() + sign_w < room {
                let x = match sign {
                    0 => x0 + (x1 - x0 - l.width()) / 2.0,
                    _ => x0 + px(8.0),
                };
                self.text(&l, x + sign_w, 12.0, sign == 0);
                if sign > 0 {
                    self.warning(x + px(6.0), 20.0);
                }
            } else if room < px(20.0) && until - b.right() > px(24.0) {
                self.warning(b.right() + px(10.0), 20.0);
                free = b.right() + px(20.0);
            }
        }
        if let Some((text, color, sign)) = behind {
            let l = shape(text.into(), color, self.window);
            let sign_w = px(if sign > 0 { 14.0 } else { 0.0 });
            let left = b.right() + px(6.0);
            let whole = left + sign_w + l.width() + px(8.0) < until;
            if sign > 0 && left + sign_w < until {
                self.cross(left + px(4.0), 20.0);
                free = left + sign_w;
            }
            if whole {
                self.text(&l, left + sign_w, 12.0, true);
                free = left + sign_w + l.width();
            }
        }
        free
    }

    fn service(&mut self, i: usize) {
        let d = self.d;
        let (p, s) = (self.p, &d.services[i]);
        for (n, o) in s.offers.iter().enumerate() {
            let text = match n {
                0 => format!("Offered by {}", o.host),
                _ if s.offers[0].host == o.host => "Offered again".into(),
                _ => format!("Offered by {}", o.host),
            };
            self.bar(Pick::Offer(i, n), (o.from, o.to), 4.0, &text, false);
            let word = match o.ending {
                Ending::CaptureEnd => continue,
                Ending::Stopped => "stopped",
                Ending::Expired => "not renewed",
            };
            let next = s.offers.get(n + 1);
            let text = match next {
                Some(x) => format!("{word} {}", span((x.from - o.to).max(0))),
                None => word.into(),
            };
            let l = shape(text.into(), p.secondary, self.window);
            let left = self.x(o.to) + px(8.0);
            let until = next.map_or(self.b.right(), |x| self.x(x.from));
            if left > self.b.left() && left + l.width() + px(4.0) < until {
                self.text(&l, left, 4.0, true);
            }
        }
        // One tick for each four pixels in which there are any.
        let step = 4.0;
        let columns = (f32::from(self.b.size.width) / step) as usize;
        let mut taken = vec![false; columns + 1];
        let begin = self.at(self.b.left());
        for l in &s.lines {
            let mut k = l.points.partition_point(|x| x.at < begin);
            while let Some(x) = l.points.get(k) {
                let c = (f32::from(self.x(x.at) - self.b.left()) / step).max(0.0) as usize;
                if c >= columns {
                    break;
                }
                taken[c] = true;
                let end = self.at(self.b.left() + px((c + 1) as f32 * step));
                let more = l.points[k..].partition_point(|x| x.at < end);
                k += more.max(1);
            }
        }
        for (c, _) in taken.iter().enumerate().filter(|t| *t.1) {
            let x = self.b.left() + px(c as f32 * step + 1.0);
            let b = self.quad(x, x + px(2.0), 26.0, 12.0);
            self.window.paint_quad(fill(b, p.series[0]));
        }
        if s.never_offered() {
            let mut free = self.b.left();
            for (n, x) in s.searches.iter().enumerate() {
                let c = self.x(x.at);
                let b = Bounds::new(
                    point(c - px(5.0), self.b.top() + px(16.0)),
                    size(px(10.0), px(10.0)),
                );
                if b.left() >= free && c <= self.b.right() {
                    let q = quad(b, px(5.0), p.surface, px(1.5), p.danger, BorderStyle::Solid);
                    self.window.paint_quad(q);
                    free = c;
                }
                self.ring(Pick::Search(i, n), b);
            }
            let last = &s.searches[s.searches.len() - 1];
            let n = count(s.searches.len() as u64, "time", "times");
            let text = format!("{} searched {n}", last.host);
            let l = shape(text.into(), p.danger, self.window);
            let left = self.x(last.at) + px(18.0);
            if left > self.b.left() && left + px(12.0) + l.width() < self.b.right() {
                self.warning(left, 21.0);
                self.text(&l, left + px(12.0), 13.0, true);
            }
        }
        let mut marks: Vec<(usize, usize)> = Vec::new();
        for (n, l) in s.lines.iter().enumerate() {
            let near = l.marks.iter().enumerate().filter(|m| m.1.at >= begin);
            marks.extend(near.map(|m| (n, m.0)));
        }
        let mark = |x: &(usize, usize)| &s.lines[x.0].marks[x.1];
        marks.sort_by_key(|x| mark(x).at);
        let mut free = self.b.left() - px(8.0);
        for (k, m) in marks.iter().enumerate() {
            let x = self.x(mark(m).at);
            let pick = Pick::Mark(i, m.0, m.1);
            let b = self.quad(x - px(6.0), x + px(6.0), 26.0, 12.0);
            if x > self.b.right() {
                break;
            }
            if x < free {
                self.ring(pick, b);
                continue;
            }
            let l = &s.lines[m.0];
            let words = match mark(m).what {
                Trouble::Lost(_) => None,
                Trouble::Unanswered => Some(format!("No answer to {}", named(&l.name, l.method))),
                Trouble::Error(c) => Some(format!(
                    "{}: {}",
                    named(&l.name, l.method),
                    sessions::return_code(c)
                )),
            };
            self.window.paint_quad(fill(b, p.surface));
            match mark(m).what {
                Trouble::Unanswered => self.warning(x, 32.0),
                _ => self.cross(x, 32.0),
            }
            free = x + px(10.0);
            if let Some(w) = words {
                let l = shape(w.into(), p.danger, self.window);
                let next = marks.get(k + 1).map(|m| self.x(mark(m).at));
                let until = next.unwrap_or(self.b.right()) - px(12.0);
                if x + px(10.0) + l.width() < until {
                    self.text(&l, x + px(10.0), 24.0, true);
                    free = x + px(10.0) + l.width();
                }
            }
            self.ring(pick, b);
        }
        if let Some(Pick::Dot(s2, l, n)) = self.selected
            && s2 == i
            && let Some(x) = s.lines.get(l).and_then(|l| l.points.get(n))
        {
            let c = self.x(x.at);
            let b = self.quad(c - px(1.0), c + px(1.0), 26.0, 12.0);
            self.window.paint_quad(fill(b, p.series[0]));
            self.ring(Pick::Dot(i, l, n), b);
        }
    }

    fn restarts(&mut self, all: &[usize]) {
        let d = self.d;
        for (k, n) in all.iter().enumerate() {
            let x = self.x(d.restarts[*n].at);
            let b = self.quad(x, x + px(2.0), 12.0, BAR_H);
            self.window.paint_quad(fill(b, self.p.text));
            let next = all.get(k + 1).map(|n| self.x(d.restarts[*n].at));
            let text = "Restarted: session numbers began again";
            let l = shape(text.into(), self.p.text, self.window);
            if x + px(12.0) + l.width() < next.unwrap_or(self.b.right()) {
                self.text(&l, x + px(8.0), 12.0, true);
            }
            self.ring(Pick::Restart(*n), b);
        }
    }
}

impl SessionsView {
    // ---------------------------------------------------------------- finding

    /// The lane at this place, and how far down in it.
    fn lane_at(&self, at: Point<Pixels>) -> Option<(usize, f32)> {
        let s = self.lane_list.0.borrow();
        let (bounds, offset) = (s.base_handle.bounds(), s.base_handle.offset());
        if at.x < self.plot.left() || !bounds.contains(&at) {
            return None;
        }
        let y = f32::from(at.y - bounds.top() - offset.y).max(0.0);
        let lane = (y / lane_h()) as usize;
        (lane < self.lanes.len()).then_some((lane, y % lane_h()))
    }

    /// What is at this place.
    pub(super) fn lane_hit(&self, at: Point<Pixels>) -> Option<Pick> {
        let d = self.data.as_ref()?;
        let (lane, y) = self.lane_at(at)?;
        let (from, to) = self.range();
        let time = |s: f64| d.first + (s * 1e9) as i64;
        let t = time(from + f64::from(self.along(at.x)) * (to - from));
        let wide = f64::from(f32::from(self.plot.size.width)).max(1.0);
        let reach = (f64::from(REACH) * (to - from) / wide * 1e9) as i64;
        nearest(d, &self.lanes[lane], t, reach, y < 23.0)
    }

    /// Selects what is at this place; the keyboard goes on from there.
    pub(super) fn select_at(&mut self, at: Point<Pixels>, cx: &mut Context<Self>) -> bool {
        let Some(pick) = self.lane_hit(at) else {
            return false;
        };
        self.lane = self.lane_at(at).map_or(self.lane, |l| l.0);
        self.select(pick, cx);
        true
    }

    pub(super) fn on_timeline_key(&mut self, key: &str, cx: &mut Context<Self>) {
        let Some(d) = self.data.clone() else { return };
        let lanes = self.lanes.clone();
        let whole = |l: &Lane| !matches!(l, Lane::Title(_));
        match key {
            "up" | "down" => {
                let to = match key {
                    "down" => {
                        let from = self.lane + usize::from(self.selected.is_some());
                        (from..lanes.len()).find(|i| whole(&lanes[*i]))
                    }
                    _ => (0..self.lane).rev().find(|i| whole(&lanes[*i])),
                };
                if let Some(to) = to {
                    self.lane = to;
                    self.lane_list.scroll_to_item(to, ScrollStrategy::Nearest);
                    let (from, _) = self.range();
                    let begin = d.first + (from * 1e9) as i64;
                    let at = self.selected.and_then(|p| Some(self.about(p)?.from));
                    let all = steps(&d, &lanes[to]);
                    let near = all.iter().min_by_key(|p| p.0.abs_diff(at.unwrap_or(begin)));
                    match near {
                        Some((_, p)) => self.select(*p, cx),
                        None => self.selected = None,
                    }
                }
            }
            "left" | "right" | "home" | "end" => {
                let Some(lane) = lanes.get(self.lane) else {
                    return;
                };
                let all = steps(&d, lane);
                let now = all.iter().position(|p| Some(p.1) == self.selected);
                let to = match (key, now) {
                    ("end", _) => all.len().saturating_sub(1),
                    ("home", _) | (_, None) => 0,
                    ("right", Some(i)) => (i + 1).min(all.len() - 1),
                    (_, Some(i)) => i.saturating_sub(1),
                };
                if let Some((at, pick)) = all.get(to) {
                    self.bring((at - d.first) as f64 / 1e9);
                    self.select(*pick, cx);
                }
            }
            "+" | "=" | "-" => {
                let at = self.selected.and_then(|p| Some(self.about(p)?.from));
                let (from, to) = self.range();
                let x = at.map_or(0.5, |at| {
                    (((at - d.first) as f64 / 1e9 - from) / (to - from)).clamp(0.0, 1.0) as f32
                });
                self.zoom_by(if key == "-" { 2.0 } else { 0.5 }, x, cx);
            }
            "0" => self.zoom = None,
            _ => return,
        }
        cx.stop_propagation();
        cx.notify();
    }

    /// Moves the part in view so that `at` is in it.
    fn bring(&mut self, at: f64) {
        if let Some((from, to)) = self.zoom
            && !(from..=to).contains(&at)
        {
            let (all, span) = (self.whole(), to - from);
            let low = (at - span / 2.0).clamp(all.0, (all.1 - span).max(all.0));
            self.zoom = Some((low, low + span));
        }
    }

    // ---------------------------------------------------------------- looks

    pub(super) fn legend(&self, p: &Palette, someip: bool) -> Vec<Div> {
        let tick = || {
            div()
                .flex_none()
                .w(px(4.0))
                .h(px(12.0))
                .rounded(px(1.0))
                .bg(p.series[0])
        };
        let sign = |i| icon(i).flex_none().size(px(12.0)).text_color(p.danger);
        let words = |s: &'static str| div().flex_none().text_size(LABEL).child(s);
        let one = |a: AnyElement, s| h_flex().flex_none().gap_1().child(a).child(words(s));
        let (first, second) = match someip {
            true => ("Messages", "Lost or failed"),
            false => ("Request with its answer", "Refused"),
        };
        vec![
            one(tick().into_any_element(), first),
            one(sign("close").into_any_element(), second).text_color(p.danger),
            one(sign("warn").into_any_element(), "No answer").text_color(p.danger),
        ]
    }

    pub(super) fn render_timeline(
        &self,
        d: &Arc<Sessions>,
        p: Palette,
        focused: bool,
        cx: &mut Context<Self>,
    ) -> Div {
        let (from, to) = self.range();
        let (ticks, digits) = graph::time_ticks(from, to);
        let along = move |s: f64| ((s - from) / (to - from).max(1e-9)) as f32;
        let marks: Arc<Vec<f32>> = Arc::new(ticks.iter().map(|t| along(*t)).collect());
        let names: Vec<(f32, SharedString)> = ticks
            .iter()
            .map(|t| (along(*t), format!("{t:.digits$} s").into()))
            .collect();
        let (view, now, band) = (cx.entity(), self.plot, self.band());
        let axis = canvas(
            move |b, window, cx| {
                let plot = Bounds::from_corners(
                    b.origin + point(px(LABELS_W), px(0.0)),
                    b.bottom_right() - point(px(RIGHT), px(0.0)),
                );
                set_plot(plot, now, &view, window, cx);
                plot
            },
            move |_, plot, window, cx| {
                for (x, s) in names {
                    let l = shape(s, p.secondary, window);
                    let x = plot.left() + plot.size.width * x + px(4.0);
                    let most = plot.right() + px(RIGHT - 4.0) - l.width();
                    let at = point(x.min(most), plot.top() + px(4.0));
                    let _ = l.paint(at, LINE_H, TextAlign::Left, None, window, cx);
                }
            },
        )
        .w_full()
        .h(px(AXIS_H));
        let (lanes, data, selected) = (self.lanes.clone(), d.clone(), self.selected);
        let empty = lanes.is_empty();
        let at_lane = self.lane;
        let list = uniform_list("sessions-lanes", lanes.len(), move |range, _, _| {
            let one = |i: usize| {
                let lane = lanes.get(i)?;
                let (name, text, bad) = labels(&data, lane);
                let title = matches!(lane, Lane::Title(_));
                let (d, marks, all) = (data.clone(), marks.clone(), lanes.clone());
                let drawing = canvas(
                    |_, _, _| (),
                    move |b, _, window, cx| {
                        let mask = ContentMask { bounds: b };
                        window.with_content_mask(Some(mask), |window| {
                            let mut paint = Paint {
                                d: &d,
                                p,
                                b,
                                first: d.first,
                                from,
                                to,
                                selected,
                                window,
                                cx,
                            };
                            paint.lane(&all[i], &marks);
                            paint_band(band, b, p, paint.window);
                        });
                    },
                )
                .flex_1()
                .h_full();
                let on = focused && i == at_lane && selected.is_some();
                Some(
                    h_flex()
                        .w_full()
                        .h(px(lane_h()))
                        .pr(px(RIGHT))
                        .when(!title, |d| d.border_b_1().border_color(p.border))
                        .child(
                            v_flex()
                                .flex_none()
                                .w(px(LABELS_W))
                                .h_full()
                                .pr_2()
                                .map(|d| match title {
                                    true => d.pl_3().justify_end().pb_1(),
                                    false => d.pl(px(24.0)).justify_center(),
                                })
                                .child(
                                    div()
                                        .truncate()
                                        .text_size(BODY)
                                        .when(title || on, |d| d.font(theme::ui_medium()))
                                        .child(name),
                                )
                                .when(!text.is_empty(), |d| {
                                    let color = if bad { p.danger } else { p.secondary };
                                    d.child(
                                        div()
                                            .truncate()
                                            .text_size(LABEL)
                                            .text_color(color)
                                            .child(text),
                                    )
                                }),
                        )
                        .child(drawing),
                )
            };
            range.filter_map(one).collect::<Vec<_>>()
        })
        .track_scroll(&self.lane_list)
        .size_full();
        let about = self.selected.and_then(|p| self.about(p));
        let said = about.as_ref().map(|a| {
            let color = if a.bad { p.danger } else { p.secondary };
            [
                div()
                    .flex_none()
                    .font(theme::ui_medium())
                    .child(a.title.clone()),
                div()
                    .flex_1()
                    .min_w_0()
                    .truncate()
                    .text_color(color)
                    .child(a.text.clone()),
            ]
        });
        let none = div()
            .flex_1()
            .text_color(p.secondary)
            .child("A click goes to the packet. Drag to zoom in, double-click for all of it.");
        let tip = self.tip(&p);
        let area = self
            .pointed(div().id("sessions-lanes-area"), cx)
            .on_mouse_down(
                MouseButton::Right,
                cx.listener(|this, ev: &MouseDownEvent, window, cx| {
                    window.focus(&this.focus, cx);
                    if this.select_at(ev.position, cx) {
                        this.menu(ev.position, cx);
                    }
                }),
            )
            .relative()
            .flex_1()
            .min_h_0()
            .w_full()
            .when(empty, |d| {
                d.child(
                    div()
                        .p_3()
                        .text_size(BODY)
                        .text_color(p.secondary)
                        .child("Nothing went wrong here."),
                )
            })
            .child(list)
            .children(tip)
            .vertical_scrollbar(&self.lane_list);
        v_flex()
            .flex_1()
            .min_h_0()
            .w_full()
            .border_t_1()
            .border_color(p.border)
            .child(axis)
            .child(area)
            .child(
                h_flex()
                    .flex_none()
                    .w_full()
                    .h(px(32.0))
                    .px_3()
                    .gap_3()
                    .border_t_1()
                    .border_color(p.border)
                    .text_size(BODY)
                    .map(|d| match said {
                        Some(all) => d.children(all),
                        None => d.child(none),
                    })
                    .children(self.packet_buttons(cx)),
            )
    }

    /// Changes between DoIP and SOME/IP.
    pub fn show_someip(&mut self, on: bool, cx: &mut Context<Self>) {
        let item = [Item::Tester(0), Item::Service(0)][usize::from(on)];
        self.open(item, cx);
    }
}

/// What the keyboard steps through in a lane, by time. Of a service it is not every message.
fn steps(d: &Sessions, lane: &Lane) -> Vec<(i64, Pick)> {
    let mut out: Vec<(i64, Pick)> = match lane {
        Lane::Title(_) => Vec::new(),
        Lane::Connections(t) => {
            let all = d.testers[*t].connections.iter().enumerate();
            all.map(|(i, c)| (c.from, Pick::Connection(*t, i)))
                .collect()
        }
        Lane::Ecu { tester, rows, .. } => {
            let one = |r: &Asked| (r.at, Pick::Request(*tester, r.row as usize));
            rows.iter().map(one).collect()
        }
        Lane::Service(i) => {
            let s = &d.services[*i];
            let offers = s.offers.iter().enumerate();
            let offers = offers.map(|(n, o)| (o.from, Pick::Offer(*i, n)));
            let never = s.never_offered();
            let looks = s.searches.iter().enumerate().filter(move |_| never);
            let looks = looks.map(|(n, x)| (x.at, Pick::Search(*i, n)));
            let marks = s.lines.iter().enumerate().flat_map(|(l, line)| {
                let marks = line.marks.iter().enumerate();
                marks.map(move |(n, m)| (m.at, Pick::Mark(*i, l, n)))
            });
            offers.chain(looks).chain(marks).collect()
        }
        Lane::Restarts(_, all) => {
            let all = all.iter();
            all.map(|n| (d.restarts[*n].at, Pick::Restart(*n)))
                .collect()
        }
    };
    out.sort_by_key(|x| x.0);
    out
}

/// What is nearest to time `t` in a lane and no more than `reach` away; problems before the
/// rest. `upper`: in the half in which a service's offers are.
fn nearest(d: &Sessions, lane: &Lane, t: i64, reach: i64, upper: bool) -> Option<Pick> {
    // How far `t` is from something that lasts from `a` to `b`.
    let away = |a: i64, b: i64| (a - t).max(t - b).max(0);
    match lane {
        Lane::Title(_) => None,
        Lane::Connections(i) => {
            let all = d.testers[*i].connections.iter().enumerate();
            let near = all.map(|(n, c)| (away(c.from, c.to), n));
            let best = near.filter(|x| x.0 <= reach).min()?;
            Some(Pick::Connection(*i, best.1))
        }
        Lane::Ecu {
            tester, rows, bad, ..
        } => {
            let far = |i: usize| away(rows[i].at, rows[i].end);
            let around = |places: &mut dyn Iterator<Item = usize>| {
                let near = places.map(|i| (far(i), i)).filter(|x| x.0 <= reach);
                near.min()
                    .map(|x| Pick::Request(*tester, rows[x.1].row as usize))
            };
            let k = bad.partition_point(|b| rows[*b as usize].at < t);
            let close = bad.iter().skip(k.saturating_sub(2)).take(4);
            let k = rows.partition_point(|r| r.at < t);
            around(&mut close.map(|b| *b as usize))
                .or_else(|| around(&mut (k.saturating_sub(2)..(k + 2).min(rows.len()))))
        }
        Lane::Service(i) => {
            let s = &d.services[*i];
            let offers = s.offers.iter().enumerate();
            let offers = offers.map(|(n, o)| (away(o.from, o.to), Pick::Offer(*i, n)));
            let offer = offers.filter(|x| x.0 <= reach).min_by_key(|x| x.0);
            if upper && let Some(o) = offer {
                return Some(o.1);
            }
            let mut best: Option<(bool, i64, Pick)> = None;
            let mut add = |ok: bool, a: i64, p: Pick| {
                let better = best.is_none_or(|b| (ok, a) < (b.0, b.1));
                if a <= reach && better {
                    best = Some((ok, a, p));
                }
            };
            if s.never_offered() {
                for (n, x) in s.searches.iter().enumerate() {
                    add(false, away(x.at, x.at), Pick::Search(*i, n));
                }
            }
            for (n, l) in s.lines.iter().enumerate() {
                for (k, m) in l.marks.iter().enumerate() {
                    add(false, away(m.at, m.at), Pick::Mark(*i, n, k));
                }
                let k = l.points.partition_point(|x| x.at < t);
                for k in k.saturating_sub(1)..(k + 1).min(l.points.len()) {
                    let at = l.points[k].at;
                    let ok = l.kind != LineKind::Event || !upper;
                    if ok {
                        add(true, away(at, at), Pick::Dot(*i, n, k));
                    }
                }
            }
            best.map(|b| b.2)
        }
        Lane::Restarts(_, all) => {
            let near = all.iter().map(|n| (d.restarts[*n].at.abs_diff(t), *n));
            let best = near.filter(|x| x.0 <= reach as u64).min()?;
            Some(Pick::Restart(best.1))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Asked, Lane, nearest};
    use crate::panes::sessions_view::Pick;
    use packetide_engine::sessions::Sessions;

    #[test]
    fn problems_are_easier_to_hit() {
        let ms = 1_000_000;
        let one = |at: i64, end: i64, row| Asked {
            at: at * ms,
            end: end * ms,
            row,
        };
        let lane = Lane::Ecu {
            tester: 0,
            address: 1,
            rows: vec![
                one(0, 1, 3),
                one(10, 11, 5),
                one(12, 13, 6),
                one(100, 900, 9),
            ],
            bad: vec![1],
        };
        let d = Sessions::default();
        let at = |t: i64| nearest(&d, &lane, t * ms, 4 * ms, false);
        assert_eq!(at(0), Some(Pick::Request(0, 3)));
        // Nearer to the one that was answered.
        assert_eq!(at(13), Some(Pick::Request(0, 5)));
        assert_eq!(at(17), Some(Pick::Request(0, 6)));
        assert_eq!(at(50), None);
        assert_eq!(at(700), Some(Pick::Request(0, 9)));
    }
}
