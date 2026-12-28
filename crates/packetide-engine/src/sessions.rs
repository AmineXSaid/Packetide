//! DoIP and SOME/IP sessions: which request got which answer, what was lost, which services
//! were offered. The worker sends the start of every message in order; this reads them.
//!
//! What is kept is bounded: a line of messages folds its points together, and past
//! [`MOST_REQUESTS`] only the requests with problems are kept (all are counted).

use std::collections::{BTreeMap, BTreeSet, HashMap};

use packetide_ipc::{Named, Part, Protocol};

use crate::uds;

const MOST_REQUESTS: usize = 200_000;
/// Points of a line of messages; twice as many are folded in pairs.
const MOST_POINTS: usize = 8192;
const MOST_MARKS: usize = 5000;
/// A request this close to the capture's end may still have been answered.
const DIAGNOSTIC_WAIT: i64 = 2_000_000_000;
const CALL_WAIT: i64 = 1_000_000_000;
/// Calls that nobody answered are given up after this when there are very many.
const CALL_FORGET: i64 = 60_000_000_000;
const MOST_CALLS: usize = 100_000;
/// Two notices of a restart this close are of the same one.
const SAME_RESTART: i64 = 2_000_000_000;

/// Times are ns since 1970, frames from 1.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Sessions {
    pub first: i64,
    pub last: i64,
    pub testers: Vec<Tester>,
    pub services: Vec<Service>,
    pub restarts: Vec<Restart>,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Tester {
    pub address: u16,
    pub name: Option<String>,
    pub host: String,
    pub gateway_host: String,
    pub gateway: Option<u16>,
    pub connections: Vec<Connection>,
    pub ecus: Vec<Ecu>,
    pub requests: Vec<Request>,
    /// Requests that aren't in the list, all of them answered.
    pub left_out: u64,
    pub total: u64,
    pub refused: u64,
    pub unanswered: u64,
    pub slowest: i64,
}

/// A TCP connection, from its first DoIP message to its last.
#[derive(Clone, Debug, PartialEq)]
pub struct Connection {
    pub port: u16,
    pub from: i64,
    pub to: i64,
    pub frame: u32,
    pub last_frame: u32,
    pub activation: Option<Activation>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Activation {
    pub frame: u32,
    pub at: i64,
    /// (when, how it was answered)
    pub answer: Option<(i64, u8)>,
}

impl Activation {
    pub fn accepted(&self) -> bool {
        matches!(self.answer, Some((_, 0x10 | 0x11)))
    }
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Ecu {
    pub address: u16,
    pub name: Option<String>,
    pub requests: u64,
    pub refused: u64,
    pub unanswered: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    Accepted,
    /// By the ECU, and why.
    Refused(u8),
    /// By the gateway, and why.
    Undelivered(u8),
    Unanswered,
    /// The capture ends before the answer can be missed.
    Open,
    /// The request asks for no answer.
    Silent,
}

impl Outcome {
    pub fn is_problem(self) -> bool {
        use Outcome::*;
        matches!(self, Refused(_) | Undelivered(_) | Unanswered)
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Request {
    pub frame: u32,
    pub last_frame: u32,
    pub at: i64,
    /// When it was answered, or given up.
    pub end: i64,
    pub ecu: u16,
    pub service: u8,
    pub ask: uds::Said,
    pub answer: uds::Said,
    pub outcome: Outcome,
    /// How often the ECU said that it is still working.
    pub waits: u32,
    /// Blocks of a transfer, which are one row.
    pub blocks: u32,
    pub bytes: u64,
    /// The time spent waiting for answers.
    pub took: i64,
    /// Other ECUs that answered too.
    pub others: u32,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Service {
    pub id: u16,
    pub name: Option<String>,
    pub offers: Vec<Offer>,
    pub searches: Vec<Search>,
    pub subscribers: BTreeSet<String>,
    /// Subscriptions that were refused.
    pub refused: u64,
    pub lines: Vec<Line>,
    pub messages: u64,
    pub lost: u64,
    pub errors: u64,
    pub unanswered: u64,
}

impl Service {
    pub fn never_offered(&self) -> bool {
        self.offers.is_empty() && !self.searches.is_empty()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ending {
    CaptureEnd,
    Stopped,
    /// It wasn't renewed in time.
    Expired,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Offer {
    pub instance: u16,
    pub version: (u8, u32),
    pub host: String,
    pub endpoints: Vec<String>,
    pub from: i64,
    pub to: i64,
    pub frame: u32,
    pub last_frame: u32,
    pub ending: Ending,
    ttl: u32,
    renewed: i64,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Search {
    pub frame: u32,
    pub at: i64,
    pub host: String,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Restart {
    pub host: String,
    pub frame: u32,
    pub at: i64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum LineKind {
    Event,
    /// Answered.
    Method,
    /// A call without an answer.
    Send,
}

/// One event or method between one server and one client.
#[derive(Clone, Debug, PartialEq)]
pub struct Line {
    pub method: u16,
    pub name: Option<String>,
    pub kind: LineKind,
    pub client: String,
    pub server: String,
    /// Events, or calls.
    pub messages: u64,
    /// How often an event comes, if it is regular.
    pub every: Option<i64>,
    /// The longest time between two events or until an answer, when it began and the packet
    /// that ended it.
    pub longest: Option<(i64, i64, u32)>,
    /// None if the session numbers don't tell.
    pub lost: Option<u64>,
    pub unanswered: u64,
    pub errors: u64,
    pub points: Vec<Dot>,
    pub marks: Vec<Mark>,
}

/// A message, or some that are too close to tell apart.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Dot {
    pub at: i64,
    pub frame: u32,
    pub messages: u32,
    /// The longest time since the message before, or until the answer.
    pub wait: Option<i64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Trouble {
    Lost(u32),
    Unanswered,
    Error(u8),
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Mark {
    pub what: Trouble,
    pub at: i64,
    pub frame: u32,
    /// For what was lost: the message before.
    pub since: i64,
    pub before: u32,
}

/// What a SOME/IP return code means.
pub fn return_code(code: u8) -> String {
    match code {
        0x00 => "no error",
        0x01 => "not OK",
        0x02 => "unknown service",
        0x03 => "unknown method",
        0x04 => "not ready",
        0x05 => "not reachable",
        0x06 => "timeout",
        0x07 => "wrong protocol version",
        0x08 => "wrong interface version",
        0x09 => "malformed message",
        0x0A => "wrong message type",
        _ => return format!("error 0x{code:02X}"),
    }
    .into()
}

// -------------------------------------------------------------------- filters

fn host_filter(host: &str) -> Option<String> {
    let host = host.split('%').next().unwrap_or(host);
    match host.parse::<std::net::IpAddr>().ok()? {
        std::net::IpAddr::V4(a) => Some(format!("ip.addr == {a}")),
        std::net::IpAddr::V6(a) => Some(format!("ipv6.addr == {a}")),
    }
}

fn all_of(terms: impl IntoIterator<Item = Option<String>>) -> String {
    terms.into_iter().flatten().collect::<Vec<_>>().join(" && ")
}

fn frames(first: u32, last: u32) -> Option<String> {
    Some(match first == last {
        true => format!("frame.number == {first}"),
        false => format!("frame.number >= {first} && frame.number <= {last}"),
    })
}

fn doip_with(address: u16) -> Option<String> {
    Some(format!(
        "(doip.source_address == 0x{address:04x} || doip.target_address == 0x{address:04x} || \
         doip.tester_logical_address == 0x{address:04x})"
    ))
}

impl Tester {
    pub fn filter(&self) -> String {
        all_of([
            doip_with(self.address),
            host_filter(&self.host),
            host_filter(&self.gateway_host),
        ])
    }

    /// The packets of one request: it, the gateway's word that it was passed on, the answers.
    pub fn request_filter(&self, r: &Request) -> String {
        let many = is_functional(r.ecu);
        let who = if many { self.address } else { r.ecu };
        let with =
            format!("(doip.source_address == 0x{who:04x} || doip.target_address == 0x{who:04x})");
        all_of([frames(r.frame, r.last_frame), Some(with)])
    }

    pub fn connection_filter(&self, c: &Connection) -> String {
        all_of([frames(c.frame, c.last_frame), Some(self.filter())])
    }

    pub fn problems(&self) -> u64 {
        let refused = |c: &&Connection| c.activation.as_ref().is_some_and(|a| !a.accepted());
        self.refused + self.unanswered + self.connections.iter().filter(refused).count() as u64
    }
}

impl Restart {
    pub fn filter(&self) -> String {
        all_of([Some("someipsd".into()), host_filter(&self.host)])
    }
}

impl Service {
    pub fn filter(&self) -> String {
        let id = self.id;
        format!("someip.serviceid == 0x{id:04x} || someipsd.entry.serviceid == 0x{id:04x}")
    }

    /// What was said about offering it, or looking for it.
    pub fn discovery_filter(&self, search: bool) -> String {
        let (id, kind) = (self.id, if search { "0x00" } else { "0x01" });
        format!("someipsd.entry.serviceid == 0x{id:04x} && someipsd.entry.type == {kind}")
    }

    pub fn line_filter(&self, l: &Line) -> String {
        all_of([
            Some(format!("someip.serviceid == 0x{:04x}", self.id)),
            Some(format!("someip.methodid == 0x{:04x}", l.method)),
            host_filter(&l.client),
            host_filter(&l.server),
        ])
    }

    pub fn problems(&self) -> u64 {
        self.lost + self.errors + self.unanswered + self.refused
    }
}

// -------------------------------------------------------------------- reading

fn be16(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes(b.get(at..at + 2)?.try_into().ok()?))
}

fn be32(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_be_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

/// An address that several ECUs answer to (ISO 13400).
pub fn is_functional(ecu: u16) -> bool {
    (0xE000..=0xEFFF).contains(&ecu)
}

#[derive(Clone, Copy, Default)]
struct Packet {
    frame: u32,
    at: i64,
    from: u32,
    to: u32,
}

/// A request that may still be answered.
struct Open {
    row: usize,
    /// The ECU's row before it.
    before: Option<usize>,
    service: u8,
    silent: bool,
    answered: bool,
    /// The request's first bytes.
    ask: [u8; 4],
    ask_len: usize,
}

#[derive(Default)]
struct Diagnosis {
    out: Tester,
    /// (client's end, gateway's end) -> its place in the connections
    connections: HashMap<(u32, u32), usize>,
    open: HashMap<u16, Vec<Open>>,
    last_row: HashMap<u16, usize>,
    /// Rows that became part of others.
    dead: BTreeSet<usize>,
}

impl Diagnosis {
    fn touch(&mut self, p: Packet, client: u32, gateway: u32, port: u16) -> &mut Connection {
        let all = &mut self.out.connections;
        let at = *self
            .connections
            .entry((client, gateway))
            .or_insert_with(|| {
                all.push(Connection {
                    port,
                    from: p.at,
                    to: p.at,
                    frame: p.frame,
                    last_frame: p.frame,
                    activation: None,
                });
                all.len() - 1
            });
        let c = &mut all[at];
        (c.to, c.last_frame) = (p.at, p.frame);
        c
    }

    fn ecu(&mut self, address: u16) -> &mut Ecu {
        let all = &mut self.out.ecus;
        let at = all.iter().position(|e| e.address == address);
        let at = at.unwrap_or_else(|| {
            all.push(Ecu {
                address,
                ..Default::default()
            });
            all.len() - 1
        });
        &mut all[at]
    }

    fn end(&mut self, row: usize, p: Packet, outcome: Outcome) {
        let r = &mut self.out.requests[row];
        (r.end, r.outcome) = (p.at, outcome);
        let ecu = r.ecu;
        match outcome {
            Outcome::Refused(_) | Outcome::Undelivered(_) => {
                self.out.refused += 1;
                self.ecu(ecu).refused += 1;
            }
            Outcome::Unanswered => {
                self.out.unanswered += 1;
                self.ecu(ecu).unanswered += 1;
            }
            _ => {}
        }
    }

    /// No answer came to `o` until `p`.
    fn give_up(&mut self, o: &Open, p: Packet, outcome: Outcome) {
        if !o.answered {
            let silent = o.silent.then_some(Outcome::Silent);
            self.end(o.row, p, silent.unwrap_or(outcome));
            if o.silent {
                let r = &mut self.out.requests[o.row];
                r.end = r.at;
            }
        }
    }

    fn request(&mut self, p: Packet, ecu: u16, b: &[u8], length: usize) {
        let service = b[0];
        // An ECU answers one request at a time; only the tester's sign of life goes along.
        let mut open = self.open.remove(&ecu).unwrap_or_default();
        let side = |s: u8| s == uds::TESTER_PRESENT;
        open.retain(|o| {
            let stays = !o.silent && !o.answered && side(o.service) != side(service);
            if !stays {
                self.give_up(o, p, Outcome::Unanswered);
            }
            stays
        });
        self.out.total += 1;
        self.ecu(ecu).requests += 1;
        let row = self.out.requests.len();
        self.out.requests.push(Request {
            frame: p.frame,
            last_frame: p.frame,
            at: p.at,
            end: p.at,
            ecu,
            service,
            ask: uds::request(b, length),
            answer: uds::Said::default(),
            outcome: Outcome::Open,
            waits: 0,
            blocks: (service == uds::TRANSFER) as u32,
            bytes: match service {
                uds::TRANSFER => length.saturating_sub(2) as u64,
                _ => 0,
            },
            took: 0,
            others: 0,
        });
        let mut ask = [0; 4];
        let ask_len = b.len().min(4);
        ask[..ask_len].copy_from_slice(&b[..ask_len]);
        open.push(Open {
            row,
            before: self.last_row.insert(ecu, row),
            service,
            silent: uds::is_silent(b),
            answered: false,
            ask,
            // Whether it asks for one thing or several is told by its length.
            ask_len: if length > 4 { 4 } else { ask_len },
        });
        self.open.insert(ecu, open);
    }

    fn answer(&mut self, p: Packet, ecu: u16, b: &[u8], length: usize) {
        let refused = (b[0] == 0x7F).then(|| b.get(2).copied().unwrap_or(0x10));
        let service = match b[0] {
            0x7F => b.get(1).copied().unwrap_or(0),
            s => s & !0x40,
        };
        let same = |o: &&mut Open| o.service == service;
        // What was asked of this ECU, or of all of them.
        let mut found = None;
        if let Some(o) = self.open.get_mut(&ecu)
            && o.iter_mut().find(same).is_some()
        {
            found = Some(ecu);
        }
        if found.is_none() {
            let to_all = self
                .open
                .iter()
                .filter(|(e, all)| is_functional(**e) && all.iter().any(|o| o.service == service));
            // The latest of them.
            found = to_all.max_by_key(|(_, all)| all[0].row).map(|(e, _)| *e);
        }
        let Some(asked) = found else { return };
        let all = self.open.get_mut(&asked).unwrap();
        let place = all.iter().position(|o| o.service == service).unwrap();
        let (row, before) = (all[place].row, all[place].before);
        self.out.requests[row].last_frame = p.frame;
        if refused == Some(uds::STILL_WORKING) {
            self.out.requests[row].waits += 1;
            all[place].silent = false;
            return;
        }
        if all[place].answered {
            self.out.requests[row].others += 1;
            return;
        }
        let ask = all[place].ask[..all[place].ask_len].to_vec();
        if is_functional(asked) {
            all[place].answered = true;
        } else {
            all.remove(place);
        }
        let outcome = refused.map_or(Outcome::Accepted, Outcome::Refused);
        self.end(row, p, outcome);
        let r = &mut self.out.requests[row];
        r.took = r.end - r.at;
        self.out.slowest = self.out.slowest.max(r.took);
        if refused.is_none() {
            r.answer = uds::answer(b, length, &ask);
            self.fold(row, before, asked);
        }
    }

    /// A transfer's blocks become one row, and there are only so many rows.
    fn fold(&mut self, row: usize, before: Option<usize>, ecu: u16) {
        let rows = &mut self.out.requests;
        if rows[row].service == uds::TRANSFER {
            let into = before.filter(|b| {
                let b = &rows[*b];
                b.service == uds::TRANSFER && b.outcome == Outcome::Accepted
            });
            if let Some(into) = into {
                let r = rows[row].clone();
                let to = &mut rows[into];
                to.blocks += r.blocks;
                to.bytes += r.bytes;
                to.took += r.took;
                to.waits += r.waits;
                (to.end, to.last_frame) = (r.end, r.last_frame);
                self.last_row.insert(ecu, into);
                self.drop_row(row)
            }
        } else if rows.len() > MOST_REQUESTS && !is_functional(ecu) {
            self.last_row.remove(&ecu);
            self.out.left_out += 1;
            self.drop_row(row);
        }
    }

    fn drop_row(&mut self, row: usize) {
        self.dead.insert(row);
        // Nothing refers to the last rows any more once they are gone.
        while let Some(last) = self.dead.last()
            && last + 1 == self.out.requests.len()
        {
            self.dead.pop_last();
            self.out.requests.pop();
        }
    }

    fn finish(mut self, last: i64, names: &Names) -> Tester {
        let open: Vec<Open> = self.open.drain().flat_map(|(_, o)| o).collect();
        for o in open {
            let at = self.out.requests[o.row].at;
            let end = Packet {
                at: last.max(at),
                ..Default::default()
            };
            let early = last - at < DIAGNOSTIC_WAIT;
            let what = if early {
                Outcome::Open
            } else {
                Outcome::Unanswered
            };
            self.give_up(&o, end, what);
        }
        let mut i = 0;
        let dead = std::mem::take(&mut self.dead);
        self.out.requests.retain(|_| {
            i += 1;
            !dead.contains(&(i - 1))
        });
        for r in &mut self.out.requests {
            if r.service == uds::TRANSFER && r.blocks > 1 {
                r.ask.text = format!("Transfer data, {} blocks", r.blocks);
            }
        }
        for e in &mut self.out.ecus {
            e.name = names.of(Named::Ecu, e.address.into());
        }
        self.out.name = names.of(Named::Ecu, self.out.address.into());
        self.out
    }
}

#[derive(Default)]
struct Names(HashMap<(Named, u32), String>);

impl Names {
    fn of(&self, what: Named, key: u32) -> Option<String> {
        self.0.get(&(what, key)).cloned()
    }
}

/// How long the times between messages are: eight steps for each doubling.
struct Spread(Box<[(u32, u64); 512]>);

impl Spread {
    fn add(&mut self, wait: i64) {
        let w = wait.max(8) as u64;
        let top = 63 - w.leading_zeros() as usize;
        let step = &mut self.0[top * 8 + (w >> (top - 3) & 7) as usize];
        step.0 += 1;
        step.1 += w;
    }

    /// The usual time between messages, if there is one: most are about as long.
    fn usual(&self) -> Option<i64> {
        let n: u64 = self.0.iter().map(|s| u64::from(s.0)).sum();
        if n < 5 {
            return None;
        }
        let at = |part: u64| {
            let mut left = n * part / 100;
            let step = self.0.iter().find(|s| {
                let here = u64::from(s.0);
                let found = left < here;
                left = left.saturating_sub(here);
                found
            });
            step.map_or(0.0, |s| s.1 as f64 / f64::from(s.0))
        };
        let (low, middle, high) = (at(10), at(50), at(90));
        let near = |v: f64| (0.65 * middle..1.5 * middle).contains(&v);
        if !near(low) || !near(high) {
            return None;
        }
        let steps = self.0.iter().filter(|s| s.0 > 0);
        let close = steps.filter(|s| near(s.1 as f64 / f64::from(s.0)));
        let (n, sum) = close.fold((0u64, 0u64), |a, s| (a.0 + u64::from(s.0), a.1 + s.1));
        Some((sum / n) as i64)
    }
}

struct LineState {
    out: Line,
    spread: Option<Spread>,
    /// The last message's packet, time and session number.
    before: Option<(u32, i64, u16)>,
    lost: u64,
    /// Steps from one session number to another, and those by one.
    steps: u64,
    ones: u64,
}

impl LineState {
    fn mark(&mut self, m: Mark) {
        if self.out.marks.len() < MOST_MARKS {
            self.out.marks.push(m);
        }
    }

    fn dot(&mut self, d: Dot) {
        let all = &mut self.out.points;
        all.push(d);
        if all.len() >= 2 * MOST_POINTS {
            let mut kept = 0;
            for i in (0..all.len()).step_by(2) {
                let (a, b) = (all[i], all.get(i + 1).copied());
                let b = b.unwrap_or(Dot { messages: 0, ..a });
                // The packet to go to is the one that ends the longest wait.
                let first = a.wait >= b.wait;
                all[kept] = Dot {
                    at: if first { a.at } else { b.at },
                    frame: if first { a.frame } else { b.frame },
                    messages: a.messages + b.messages,
                    wait: a.wait.max(b.wait),
                };
                kept += 1;
            }
            all.truncate(kept);
        }
    }

    fn waited(&mut self, wait: i64, from: i64, frame: u32) {
        if self.out.longest.is_none_or(|l| wait > l.0) {
            self.out.longest = Some((wait, from, frame));
        }
    }

    fn event(&mut self, p: Packet, session: u16) {
        self.out.messages += 1;
        let mut wait = None;
        if let Some((frame, at, before)) = self.before {
            let gap = p.at - at;
            wait = Some(gap);
            self.waited(gap, at, p.frame);
            let new = || Spread(Box::new([(0, 0); 512]));
            self.spread.get_or_insert_with(new).add(gap);
            // 0 says that the sender doesn't count. After 0xFFFF comes 1.
            if session != 0 && before != 0 {
                let mut step = session.wrapping_sub(before);
                if session < before && step < 0x8000 {
                    step -= 1;
                }
                match step {
                    0 => {}
                    1 => (self.steps, self.ones) = (self.steps + 1, self.ones + 1),
                    2..0x8000 => {
                        self.steps += 1;
                        let n = u32::from(step) - 1;
                        self.lost += u64::from(n);
                        self.mark(Mark {
                            what: Trouble::Lost(n),
                            at: p.at,
                            frame: p.frame,
                            since: at,
                            before: frame,
                        });
                    }
                    // A little back: it was overtaken, not lost. The number to go on from
                    // stays the higher one.
                    0xFFF0.. => {
                        self.overtaken();
                        self.before = Some((p.frame, p.at, before));
                        return self.dot(Dot {
                            at: p.at,
                            frame: p.frame,
                            messages: 1,
                            wait,
                        });
                    }
                    // The sender began again.
                    _ => {}
                }
            }
        }
        self.before = Some((p.frame, p.at, session));
        self.dot(Dot {
            at: p.at,
            frame: p.frame,
            messages: 1,
            wait,
        });
    }

    fn overtaken(&mut self) {
        if let Some(Mark {
            what: Trouble::Lost(n),
            ..
        }) = self.out.marks.last_mut()
            && self.lost > 0
        {
            self.lost -= 1;
            *n -= 1;
            if *n == 0 {
                self.out.marks.pop();
                self.ones += 1;
            }
        }
    }

    fn finish(mut self) -> Line {
        let l = &mut self.out;
        l.every = self.spread.as_ref().and_then(Spread::usual);
        if l.kind == LineKind::Event {
            // Some senders count all they send with one number: then a step says nothing about
            // this event.
            if self.steps > 0 && self.ones * 2 >= self.steps {
                l.lost = Some(self.lost);
            } else {
                l.marks.retain(|m| !matches!(m.what, Trouble::Lost(_)));
            }
        }
        l.marks.sort_by_key(|m| m.at);
        l.points.sort_by_key(|d| d.at);
        self.out
    }
}

/// (service, method, kind, client's host, server's end)
type LineKey = (u16, u16, LineKind, u32, u32);

#[derive(Default)]
pub(crate) struct Reader {
    names: Names,
    hosts: HashMap<String, u32>,
    host_names: Vec<String>,
    /// An end's host and port.
    ends: HashMap<u32, (u32, u16)>,
    packet: Packet,
    /// The addresses of the diagnostic message whose content comes next.
    diagnostic: Option<(u16, u16)>,
    /// The session number of the service discovery whose content comes next.
    discovery: Option<u16>,
    testers: Vec<Diagnosis>,
    /// (tester's address, its host, the gateway's)
    tester_at: HashMap<(u16, u32, u32), usize>,
    services: BTreeMap<u16, Service>,
    lines: Vec<LineState>,
    line_at: HashMap<LineKey, usize>,
    /// (line, client, session) -> the call
    calls: HashMap<(usize, u16, u16), (u32, i64)>,
    /// (sender's host, receiver's) -> session number, reboot flag, time
    senders: HashMap<(u32, u32), (u16, bool, i64)>,
    restarts: Vec<Restart>,
    times: (i64, i64),
}

impl Reader {
    pub fn read(&mut self, parts: Vec<Part>) {
        for p in parts {
            match p {
                Part::Name { what, key, name } => {
                    self.names.0.insert((what, key), name);
                }
                Part::End { id, address, port } => {
                    let host = *self.hosts.entry(address.clone()).or_insert_with(|| {
                        self.host_names.push(address);
                        self.host_names.len() as u32 - 1
                    });
                    self.ends.insert(id, (host, port));
                }
                Part::Packet {
                    frame,
                    at,
                    from,
                    to,
                } => {
                    self.packet = Packet {
                        frame,
                        at,
                        from,
                        to,
                    };
                    (self.diagnostic, self.discovery) = (None, None);
                }
                Part::Message {
                    protocol,
                    length,
                    start,
                } => {
                    // What is cut short is left out.
                    let _ = match protocol {
                        Protocol::Doip => self.doip(&start),
                        Protocol::Uds => self.uds(&start, length as usize),
                        Protocol::SomeIp => self.someip(&start),
                        Protocol::Discovery => self.discovery(&start),
                    };
                }
                Part::Times { first, last } => self.times = (first, last),
            }
        }
    }

    fn end(&self, id: u32) -> (u32, u16) {
        self.ends.get(&id).copied().unwrap_or((u32::MAX, 0))
    }

    fn host(&self, id: u32) -> String {
        let name = self.host_names.get(id as usize);
        name.cloned().unwrap_or_default()
    }

    /// The tester's session at `client` with the gateway at `gateway` (both ends), and its
    /// connection.
    fn tester(&mut self, address: u16, client: u32, gateway: u32) -> &mut Diagnosis {
        let ((a, port), (b, _)) = (self.end(client), self.end(gateway));
        let at = match self.tester_at.get(&(address, a, b)) {
            Some(at) => *at,
            None => {
                self.testers.push(Diagnosis {
                    out: Tester {
                        address,
                        host: self.host(a),
                        gateway_host: self.host(b),
                        ..Default::default()
                    },
                    ..Default::default()
                });
                self.tester_at
                    .insert((address, a, b), self.testers.len() - 1);
                self.testers.len() - 1
            }
        };
        let p = self.packet;
        self.testers[at].touch(p, client, gateway, port);
        &mut self.testers[at]
    }

    fn doip(&mut self, b: &[u8]) -> Option<()> {
        let p = self.packet;
        self.diagnostic = None;
        match be16(b, 2)? {
            0x0005 => {
                let t = self.tester(be16(b, 8)?, p.from, p.to);
                t.touch(p, p.from, p.to, 0).activation = Some(Activation {
                    frame: p.frame,
                    at: p.at,
                    answer: None,
                });
            }
            0x0006 => {
                let (tester, gateway, code) = (be16(b, 8)?, be16(b, 10)?, *b.get(12)?);
                let t = self.tester(tester, p.to, p.from);
                t.out.gateway = Some(gateway);
                let c = t.touch(p, p.to, p.from, 0);
                let a = c.activation.get_or_insert(Activation {
                    frame: p.frame,
                    at: p.at,
                    answer: None,
                });
                a.answer = Some((p.at, code));
            }
            0x8001 => self.diagnostic = Some((be16(b, 8)?, be16(b, 10)?)),
            0x8002 => {
                self.tester(be16(b, 10)?, p.to, p.from);
            }
            0x8003 => {
                let (ecu, tester, code) = (be16(b, 8)?, be16(b, 10)?, *b.get(12)?);
                let t = self.tester(tester, p.to, p.from);
                let o = t.open.get_mut(&ecu)?.pop()?;
                t.out.requests[o.row].last_frame = p.frame;
                t.end(o.row, p, Outcome::Undelivered(code));
            }
            _ => {}
        }
        Some(())
    }

    fn uds(&mut self, b: &[u8], length: usize) -> Option<()> {
        let p = self.packet;
        let (from, to) = self.diagnostic.take()?;
        if b.first()? & 0x40 == 0 {
            self.tester(from, p.from, p.to).request(p, to, b, length);
        } else {
            self.tester(to, p.to, p.from).answer(p, from, b, length);
        }
        Some(())
    }

    fn line(&mut self, key: LineKey) -> usize {
        if let Some(at) = self.line_at.get(&key) {
            return *at;
        }
        let (_, method, kind, client, server) = key;
        self.lines.push(LineState {
            out: Line {
                method,
                name: None,
                kind,
                client: self.host(client),
                server: self.host(self.end(server).0),
                messages: 0,
                every: None,
                longest: None,
                lost: None,
                unanswered: 0,
                errors: 0,
                points: Vec::new(),
                marks: Vec::new(),
            },
            spread: None,
            before: None,
            lost: 0,
            steps: 0,
            ones: 0,
        });
        self.line_at.insert(key, self.lines.len() - 1);
        self.lines.len() - 1
    }

    fn unanswered(&mut self, line: usize, frame: u32, at: i64) {
        let l = &mut self.lines[line];
        l.out.unanswered += 1;
        l.mark(Mark {
            what: Trouble::Unanswered,
            at,
            frame,
            since: at,
            before: frame,
        });
    }

    fn someip(&mut self, b: &[u8]) -> Option<()> {
        let p = self.packet;
        self.discovery = None;
        let (service, method) = (be16(b, 0)?, be16(b, 2)?);
        let (client, session) = (be16(b, 8)?, be16(b, 10)?);
        let (kind, code) = (*b.get(14)?, *b.get(15)?);
        // Service discovery, and what only marks a TCP stream.
        if service == 0xFFFF {
            self.discovery = (method == 0x8100).then_some(session);
            return None;
        }
        // Of a message in segments the first one counts.
        if kind & 0x20 != 0 && be32(b, 16)? & !15 != 0 {
            return None;
        }
        let (from, to) = (self.end(p.from).0, self.end(p.to).0);
        match kind & !0x20 {
            0x00 => {
                let line = self.line((service, method, LineKind::Method, from, p.to));
                self.lines[line].out.messages += 1;
                if let Some((f, at)) = self.calls.insert((line, client, session), (p.frame, p.at)) {
                    self.unanswered(line, f, at);
                }
                if self.calls.len() > MOST_CALLS {
                    self.forget(p.at - CALL_FORGET);
                }
            }
            0x01 => {
                let line = self.line((service, method, LineKind::Send, from, p.to));
                let l = &mut self.lines[line];
                l.out.messages += 1;
                l.dot(Dot {
                    at: p.at,
                    frame: p.frame,
                    messages: 1,
                    wait: None,
                });
            }
            0x02 => {
                let line = self.line((service, method, LineKind::Event, to, p.from));
                self.lines[line].event(p, session);
            }
            kind @ (0x80 | 0x81) => {
                let line = self.line((service, method, LineKind::Method, to, p.from));
                let call = self.calls.remove(&(line, client, session));
                let l = &mut self.lines[line];
                if let Some((_, at)) = call {
                    l.waited(p.at - at, at, p.frame);
                    l.dot(Dot {
                        at,
                        frame: p.frame,
                        messages: 1,
                        wait: Some(p.at - at),
                    });
                }
                if kind == 0x81 || code != 0 {
                    l.out.errors += 1;
                    let (before, since) = call.unwrap_or((p.frame, p.at));
                    l.mark(Mark {
                        what: Trouble::Error(code),
                        at: p.at,
                        frame: p.frame,
                        since,
                        before,
                    });
                }
            }
            _ => {}
        }
        Some(())
    }

    /// Gives up the calls from before `until`.
    fn forget(&mut self, until: i64) {
        let old: Vec<_> = self.calls.extract_if(|_, c| c.1 < until).collect();
        for ((line, ..), (frame, at)) in old {
            self.unanswered(line, frame, at);
        }
    }

    fn service(&mut self, id: u16) -> &mut Service {
        self.services.entry(id).or_insert_with(|| Service {
            id,
            ..Default::default()
        })
    }

    fn discovery(&mut self, b: &[u8]) -> Option<()> {
        let p = self.packet;
        let session = self.discovery.take()?;
        let (from, to) = (self.end(p.from).0, self.end(p.to).0);
        let host = self.host(from);
        let rebooted = b.first()? & 0x80 != 0;
        // A sender counts from 1, and says since when: with the flag until the first wrap.
        let was = self
            .senders
            .insert((from, to), (session, rebooted, p.at))
            .filter(|(s, ..)| *s != 0 && session != 0);
        if let Some((s, flag, at)) = was {
            // The same packet captured twice isn't one.
            let again = session == s && p.at - at < 10_000_000;
            if rebooted && (!flag || session <= s) && !again {
                let near = |r: &Restart| r.host == host && p.at - r.at < SAME_RESTART;
                if !self.restarts.iter().rev().take(16).any(near) {
                    self.restarts.push(Restart {
                        host: host.clone(),
                        frame: p.frame,
                        at: p.at,
                    });
                }
            }
        }
        let entries = be32(b, 4)? as usize;
        let options = endpoints(b, 8 + entries);
        for e in b.get(8..8 + entries)?.as_chunks::<16>().0 {
            let ttl = be32(e, 8)? & 0xFF_FFFF;
            let (id, instance) = (be16(e, 4)?, be16(e, 6)?);
            let s = self.service(id);
            match (e[0], ttl) {
                (0, _) => {
                    if s.searches.len() < MOST_MARKS {
                        s.searches.push(Search {
                            frame: p.frame,
                            at: p.at,
                            host: host.clone(),
                        });
                    }
                }
                (1, _) => {
                    let runs = [(e[1], e[3] >> 4), (e[2], e[3] & 15)];
                    let run = |(at, n): (u8, u8)| (at as usize..).take(n as usize);
                    let used = runs.into_iter().flat_map(run);
                    let ends: Vec<String> = used.filter_map(|i| options.get(i)?.clone()).collect();
                    let version = (e[8], be32(e, 12)?);
                    s.offer(p, &host, instance, version, ends, ttl);
                }
                (6, 1..) => {
                    s.subscribers.insert(host.clone());
                }
                (7, 0) => s.refused += 1,
                _ => {}
            }
        }
        Some(())
    }

    pub fn finish(mut self) -> Sessions {
        let (first, last) = self.times;
        self.forget(last - CALL_WAIT);
        let names = &self.names;
        let mut services = self.services;
        let mut at: Vec<(LineKey, usize)> = self.line_at.into_iter().collect();
        at.sort_unstable_by_key(|(_, at)| *at);
        for (state, ((id, method, ..), _)) in self.lines.into_iter().zip(at) {
            let mut l = state.finish();
            let key = u32::from(id) << 16 | u32::from(method);
            l.name = names.of(Named::Method, key);
            let s = services.entry(id).or_insert_with(|| Service {
                id,
                ..Default::default()
            });
            s.messages += l.messages;
            s.lost += l.lost.unwrap_or(0);
            s.errors += l.errors;
            s.unanswered += l.unanswered;
            s.lines.push(l);
        }
        for s in services.values_mut() {
            s.name = names.of(Named::Service, s.id.into());
            s.lines.sort_by(|a, b| {
                let events = |l: &Line| l.kind != LineKind::Event;
                (events(a), a.method, &a.client).cmp(&(events(b), b.method, &b.client))
            });
            for o in &mut s.offers {
                if o.ending == Ending::CaptureEnd {
                    o.to = last;
                    o.expire(last);
                }
            }
        }
        let testers = self.testers.into_iter();
        Sessions {
            first,
            last,
            testers: testers.map(|t| t.finish(last, names)).collect(),
            services: services.into_values().collect(),
            restarts: self.restarts,
        }
    }
}

/// The endpoints in service discovery's options; None for one that is something else.
fn endpoints(b: &[u8], at: usize) -> Vec<Option<String>> {
    let mut all = Vec::new();
    let mut read = || {
        let options = b.get(at + 4..)?;
        let mut left = &options[..options.len().min(be32(b, at)? as usize)];
        while left.len() >= 3 {
            let length = be16(left, 0)? as usize + 3;
            let one = left.get(..length)?;
            let address = match (one[2], length) {
                (0x04, 12) => {
                    let ip: [u8; 4] = one[4..8].try_into().ok()?;
                    Some((std::net::IpAddr::from(ip), be16(one, 10)?))
                }
                (0x06, 24) => {
                    let ip: [u8; 16] = one[4..20].try_into().ok()?;
                    Some((std::net::IpAddr::from(ip), be16(one, 22)?))
                }
                _ => None,
            };
            all.push(address.map(|(ip, port)| std::net::SocketAddr::new(ip, port).to_string()));
            left = &left[length..];
        }
        Some(())
    };
    read();
    all
}

impl Offer {
    /// It ended if it wasn't renewed until `now`.
    fn expire(&mut self, now: i64) {
        let until = self.renewed + i64::from(self.ttl) * 1_000_000_000;
        if self.ttl != 0xFF_FFFF && until < now {
            (self.to, self.ending) = (until, Ending::Expired);
        }
    }
}

impl Service {
    fn offer(
        &mut self,
        p: Packet,
        host: &str,
        instance: u16,
        version: (u8, u32),
        ends: Vec<String>,
        ttl: u32,
    ) {
        let mut mine = self.offers.iter_mut().rev();
        let running = mine
            .find(|o| o.ending == Ending::CaptureEnd && o.instance == instance && o.host == host);
        if let Some(o) = running {
            o.expire(p.at);
            if o.ending == Ending::CaptureEnd {
                (o.last_frame, o.to, o.renewed) = (p.frame, p.at, p.at);
                if ttl == 0 {
                    o.ending = Ending::Stopped;
                } else {
                    o.ttl = ttl;
                }
                return;
            }
        }
        if ttl > 0 && self.offers.len() < MOST_MARKS {
            self.offers.push(Offer {
                instance,
                version,
                host: host.into(),
                endpoints: ends,
                from: p.at,
                to: p.at,
                frame: p.frame,
                last_frame: p.frame,
                ending: Ending::CaptureEnd,
                ttl,
                renewed: p.at,
            });
        }
    }
}
