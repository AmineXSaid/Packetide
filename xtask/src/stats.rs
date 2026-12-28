//! The statistics, compared with what `tshark -z` prints.

use std::collections::BTreeMap;
use std::io;
use std::sync::mpsc;
use std::time::Duration;

use packetide_engine::{Cell, Engine, Points, Series, Stats, StatsEvent, Table, Unit};

/// Protocols tshark is always asked about, so that one missing here shows.
const TALKERS: [&str; 10] = [
    "bluetooth",
    "eth",
    "ip",
    "ipv6",
    "ncp",
    "sctp",
    "tcp",
    "udp",
    "usb",
    "wlan",
];

/// About as many intervals as the I/O graph compared has.
const INTERVALS: i64 = 20;

struct Got {
    tables: Vec<Table>,
    points: Option<Points>,
    seconds: f64,
}

fn ask(engine: &Engine, what: Stats) -> io::Result<Got> {
    let (tx, rx) = mpsc::channel();
    engine.stats(what.clone(), false, move |ev| {
        let _ = tx.send(ev);
    });
    let mut got = Got {
        tables: Vec::new(),
        points: None,
        seconds: 0.0,
    };
    loop {
        let ev = rx.recv_timeout(Duration::from_secs(300));
        match ev.map_err(|e| io::Error::other(format!("{what:?}: {e}")))? {
            StatsEvent::Table(t) => match got.tables.last_mut() {
                Some(last) if last.id == t.id => last.rows.extend(t.rows),
                _ => got.tables.push(t),
            },
            StatsEvent::Points(p) => got.points = Some(p),
            StatsEvent::Properties(p) => {
                got.seconds = p.all.times.map_or(0.0, |(a, b)| (b - a) as f64 / 1e9)
            }
            StatsEvent::Progress { .. } | StatsEvent::Parts(_) => {}
            StatsEvent::Done { error: None, .. } => return Ok(got),
            StatsEvent::Done { error: Some(e), .. } => {
                return Err(io::Error::other(format!("{what:?}: {e}")));
            }
        }
    }
}

fn whole(c: &Cell) -> u64 {
    match c {
        Cell::Whole(n) => *n,
        _ => u64::MAX,
    }
}

fn real(c: &Cell) -> f64 {
    match c {
        Cell::Real(v) => *v,
        _ => 0.0,
    }
}

fn text(c: &Cell) -> &str {
    match c {
        Cell::Text(t) => t,
        _ => "",
    }
}

fn squeeze(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn first_difference(what: &str, ours: &[String], theirs: &[String]) -> Option<String> {
    if ours == theirs {
        return None;
    }
    let at = (0..ours.len().max(theirs.len())).find(|i| ours.get(*i) != theirs.get(*i))?;
    let none = "nothing".to_string();
    Some(format!(
        "{what}: `{}`, tshark `{}`",
        ours.get(at).unwrap_or(&none),
        theirs.get(at).unwrap_or(&none)
    ))
}

/// tshark prints the ports of these only, so that others' rows look alike.
fn has_ports(t: &Table) -> bool {
    ["TCP", "UDP", "SCTP"].contains(&t.title.as_str())
}

/// Conversations as tshark prints them, spaces aside, whatever their order.
fn conversations(t: &Table) -> Vec<String> {
    let port = |p: &Cell| match text(p) {
        "" => String::new(),
        _ if !has_ports(t) => String::new(),
        p => format!(":{p}"),
    };
    let row = |r: &packetide_engine::StatsRow| {
        let c = &r.cells;
        squeeze(&format!(
            "{}{} <-> {}{} {} {} {} {} {} {} {:.9} {:.4}",
            text(&c[0]),
            port(&c[1]),
            text(&c[2]),
            port(&c[3]),
            whole(&c[9]),
            whole(&c[10]),
            whole(&c[7]),
            whole(&c[8]),
            whole(&c[4]),
            whole(&c[5]),
            real(&c[11]),
            real(&c[12]),
        ))
    };
    t.rows.iter().map(row).collect()
}

fn endpoints(t: &Table) -> Vec<String> {
    let row = |r: &packetide_engine::StatsRow| {
        let c = &r.cells;
        let n: Vec<_> = c[2..8].iter().map(|c| whole(c).to_string()).collect();
        let port = if has_ports(t) { text(&c[1]) } else { "" };
        squeeze(&format!("{} {port} {}", text(&c[0]), n.join(" ")))
    };
    t.rows.iter().map(row).collect()
}

/// The lines of a tree, those at the top in the order of their text with what is under each:
/// tshark doesn't sort the top. A line is (is it under another, its text).
fn by_top(lines: impl Iterator<Item = (bool, String)>) -> Vec<String> {
    let mut tops: Vec<Vec<String>> = Vec::new();
    for (under, l) in lines {
        match tops.last_mut() {
            Some(top) if under => top.push(l),
            _ => tops.push(vec![l]),
        }
    }
    tops.sort();
    tops.concat()
}

/// The lines under `title` up to the `=====` that ends them, without `head` lines.
fn section<'a>(out: &'a str, title: &str, head: usize) -> Option<Vec<&'a str>> {
    let mut lines = out.lines().skip_while(|l| *l != title);
    lines.next()?;
    Some(
        lines
            .skip(head)
            .take_while(|l| !l.starts_with("====="))
            .collect(),
    )
}

/// Packets by the way to each protocol. The app has one that is in itself once; tshark twice.
fn hierarchy(t: &Table) -> BTreeMap<String, u64> {
    let mut path: Vec<&str> = Vec::new();
    let mut all = BTreeMap::new();
    for r in &t.rows {
        path.truncate(r.depth as usize);
        path.push(&r.filter);
        all.insert(path.join("/"), whole(&r.cells[2]));
    }
    all
}

fn tshark_hierarchy(lines: &[&str]) -> BTreeMap<String, u64> {
    let mut path: Vec<&str> = Vec::new();
    let mut all = BTreeMap::new();
    for l in lines {
        let depth = (l.len() - l.trim_start().len()) / 2;
        let mut words = l.split_whitespace();
        let (Some(name), Some(n)) = (words.next(), words.next()) else {
            continue;
        };
        path.truncate(depth);
        path.push(name);
        if path.len() > 1 && path[path.len() - 2] == name {
            continue;
        }
        let mut once = path.clone();
        once.dedup();
        let n: u64 = n.trim_start_matches("frames:").parse().unwrap_or(0);
        *all.entry(once.join("/")).or_default() += n;
    }
    all
}

/// How often each kind of expert information was given.
type Experts = BTreeMap<(String, String), u64>;

fn experts(t: &Table) -> Experts {
    let mut all = Experts::new();
    for r in &t.rows {
        let kind = format!("{:>10} {:>18}  ", text(&r.cells[2]), text(&r.cells[3]));
        let key = (text(&r.cells[0]).to_string(), kind);
        *all.entry(key).or_default() += whole(&r.cells[4]);
    }
    all
}

fn tshark_experts(out: &str, ours: &Experts) -> Experts {
    let mut all = Experts::new();
    let mut severity = None;
    for l in out.lines() {
        let title = l.split(" (").next().unwrap_or_default();
        let known = [
            ("Errors", "Error"),
            ("Warns", "Warning"),
            ("Notes", "Note"),
            ("Chats", "Chat"),
            ("Comments", "Comment"),
        ];
        if l.ends_with(')') && !l.starts_with(' ') {
            severity = known.iter().find(|k| k.0 == title).map(|k| k.1);
            continue;
        }
        let (Some(s), true) = (severity, l.len() > 13 && l.is_char_boundary(13)) else {
            continue;
        };
        let (n, rest) = l.split_at(13);
        let Ok(n) = n.trim().parse::<u64>() else {
            continue;
        };
        let kinds = ours.keys().map(|k| &k.1);
        let kind = kinds
            .filter(|k| rest.starts_with(k.as_str()))
            .max_by_key(|k| k.len());
        let kind = kind.cloned().unwrap_or_else(|| rest.to_string());
        *all.entry((s.to_string(), kind)).or_default() += n;
    }
    all
}

/// Asks for every kind of statistics. `in_order`: no packet is earlier than the one before.
/// `run` runs tshark with these arguments more.
pub fn check(
    engine: &Engine,
    in_order: bool,
    checked: &mut usize,
    run: impl Fn(&[String]) -> io::Result<String>,
) -> io::Result<Vec<String>> {
    let mut bad = Vec::new();
    let talkers = ask(engine, Stats::Talkers)?.tables;
    let kinds = ask(engine, Stats::Kinds)?.tables.remove(0).rows;
    let seconds = ask(engine, Stats::Properties)?.seconds;
    let interval_us = (seconds * 1e6) as i64 / INTERVALS;
    // Some captures jump over years.
    let interval_us = (interval_us / 1000 * 1000).clamp(1000, 2_000_000_000) as u32;

    // Not all in one run: some dissectors find more or fewer packets once another statistic
    // wants the packets' trees (ZigBee's conversations), or wants all of them (TCP's experts).
    let ask_tshark = |what: Vec<String>| {
        let mut args: Vec<String> = ["-2", "-q", "-o", "conv.machine_readable:TRUE"]
            .map(String::from)
            .into();
        for w in what {
            args.extend(["-z".into(), w]);
        }
        run(&args)
    };
    let mut plain: Vec<String> = Vec::new();
    let ours = |kind: &str| -> Vec<&Table> {
        let of = talkers.iter().filter(|t| t.id.starts_with(kind));
        of.collect()
    };
    for (kind, option) in [("conversations.", "conv"), ("endpoints.", "endpoints")] {
        let mut names: Vec<&str> = ours(kind).iter().map(|t| &t.id[kind.len()..]).collect();
        names.extend(TALKERS);
        names.sort();
        names.dedup();
        for n in names {
            plain.push(format!("{option},{n}"));
        }
    }
    // With a filter: the packets' trees are made then, as the app makes them.
    let expert = vec!["expert,comment,frame".to_string()];
    plain.extend(kinds.iter().map(|k| format!("{},tree", k.filter)));
    let secs = f64::from(interval_us) / 1e6;
    let columns = [
        (Unit::Packets, "", None),
        (Unit::Bytes, "", None),
        (Unit::CountFrames, "", Some("COUNT(frame.len)frame.len")),
        (Unit::Sum, "tcp", Some("SUM(tcp.len)tcp.len")),
        (Unit::Max, "", Some("MAX(frame.len)frame.len")),
        (Unit::Min, "", Some("MIN(frame.len)frame.len")),
    ];
    let asked: Vec<&str> = columns.iter().filter_map(|c| c.2).collect();
    let io = format!("io,stat,{secs},,{}", asked.join(","));
    let mut out = ask_tshark(plain)?;
    out += &ask_tshark(expert)?;
    out += &ask_tshark(vec!["io,phs".into(), io])?;

    for (kind, word, head) in [
        ("conversations.", "Conversations", 3),
        ("endpoints.", "Endpoints", 2),
    ] {
        for t in ours(kind) {
            let title = format!("{} {word}", t.title);
            let Some(theirs) = section(&out, &title, head) else {
                bad.push(format!("tshark has no {title}"));
                continue;
            };
            let mut theirs: Vec<_> = theirs.into_iter().map(squeeze).collect();
            let mut rows = match kind {
                "endpoints." => endpoints(t),
                _ => conversations(t),
            };
            rows.sort();
            theirs.sort();
            bad.extend(first_difference(&title, &rows, &theirs));
            *checked += rows.len();
        }
        // Those it has and the app hasn't.
        let ending = format!(" {word}");
        for l in out.lines().filter(|l| l.ends_with(&ending)) {
            let name = l.trim_end_matches(&ending);
            let none = section(&out, l, head).is_none_or(|s| s.is_empty());
            if !none && !ours(kind).iter().any(|t| t.title == name) {
                bad.push(format!("no {l}"));
            }
        }
    }

    let layers = ask(engine, Stats::Hierarchy)?.tables.remove(0);
    let ours_ = hierarchy(&layers);
    let theirs = section(&out, "Protocol Hierarchy Statistics", 2).unwrap_or_default();
    let theirs = tshark_hierarchy(&theirs);
    let lines = |m: &BTreeMap<String, u64>| -> Vec<String> {
        m.iter().map(|(k, n)| format!("{k} {n}")).collect()
    };
    bad.extend(first_difference(
        "hierarchy",
        &lines(&ours_),
        &lines(&theirs),
    ));
    *checked += ours_.len();

    let ours_ = experts(&ask(engine, Stats::Expert)?.tables.remove(0));
    let theirs = tshark_experts(&out, &ours_);
    let lines = |m: &Experts| -> Vec<String> {
        m.iter().map(|((s, k), n)| format!("{s} {k} {n}")).collect()
    };
    bad.extend(first_difference("expert", &lines(&ours_), &lines(&theirs)));
    *checked += ours_.len();

    for k in &kinds {
        let t = ask(engine, Stats::Tree(k.filter.clone()))?.tables.remove(0);
        // Two may have the same title: any of them will do.
        let title = format!("{}:", t.title);
        let mut found: Vec<Vec<String>> = Vec::new();
        let mut lines = out.lines();
        while lines.by_ref().any(|l| l == title) {
            let rows = lines
                .by_ref()
                .skip(2)
                .take_while(|l| !l.starts_with("-----"))
                .filter(|l| !l.trim().is_empty());
            found.push(by_top(rows.map(|l| (l.starts_with(' '), squeeze(l)))));
        }
        let ours_ = by_top(t.rows.iter().map(|r| {
            let cells: Vec<_> = r.cells.iter().map(text).collect();
            (r.depth > 0, squeeze(&cells.join(" ")))
        }));
        if !found.contains(&ours_) {
            let theirs = found.first().map_or(&[][..], |f| f);
            let d = first_difference(&t.title, &ours_, theirs);
            bad.push(d.unwrap_or_else(|| format!("tshark has no {}", t.title)));
        }
        *checked += ours_.len();
    }

    // Rows of `| from <> to | value | ... |`.
    let rows: Vec<Vec<&str>> = out
        .lines()
        .filter(|l| l.starts_with('|') && l.contains("<>"))
        .map(|l| l.split('|').map(str::trim).collect())
        .collect();
    for (at, (unit, filter, field)) in columns.into_iter().enumerate() {
        let field = field.and_then(|f| f.split(')').nth(1)).unwrap_or_default();
        let s = Series {
            unit,
            interval_us,
            filter: filter.into(),
            field: field.into(),
        };
        // Too long for a graph, as when one packet has no time; tshark's can't go back in time.
        if seconds * 1e6 / f64::from(interval_us) > 1e5 || !in_order {
            continue;
        }
        let points = ask(engine, Stats::Series(s))?.points.unwrap_or_default();
        let ours_: Vec<String> = points
            .points
            .iter()
            // tshark leaves the last interval out if it starts where the capture ends.
            .filter(|p| p.1 != 0.0 && p.0 as usize != rows.len())
            .map(|p| format!("{} {}", p.0, p.1))
            .collect();
        let theirs: Vec<String> = rows
            .iter()
            .enumerate()
            .filter_map(|(i, r)| Some((i, r.get(at + 2)?.parse::<f64>().ok()?)))
            .filter(|(_, v)| *v != 0.0)
            .map(|(i, v)| format!("{i} {v}"))
            .collect();
        bad.extend(first_difference(
            &format!("I/O graph, {unit:?} {field}, {secs} s"),
            &ours_,
            &theirs,
        ));
        *checked += ours_.len();
    }
    Ok(bad)
}
