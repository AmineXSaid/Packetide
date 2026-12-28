//! Statistics: tables, I/O graphs and properties. That they say what tshark's do is checked by
//! `cargo xtask oracle`, over every test capture.
mod common;
use common::*;
use packetide_engine::*;
use std::path::Path;
use std::sync::{Arc, Mutex};

fn open(worker: &Path, cap: &Path, dir: &Path) -> Engine {
    let w = Waker::default();
    let cfg = EngineConfig::new(worker.into(), cap.into(), dir.into());
    let e = Engine::start(cfg, w.callback()).unwrap();
    w.wait_until("the session", || e.session_done());
    e
}

#[derive(Clone, Default)]
struct Got {
    tables: Vec<Table>,
    points: Option<Points>,
    about: Option<Properties>,
    done: Option<(bool, Option<String>)>,
}

fn ask(e: &Engine, what: Stats, displayed: bool) -> impl FnOnce() -> Got + use<> {
    let w = Waker::default();
    let got = Arc::new(Mutex::new(Got::default()));
    let (g2, wk) = (got.clone(), w.callback());
    e.stats(what, displayed, move |ev| {
        let mut g = g2.lock().unwrap();
        match ev {
            StatsEvent::Table(t) => match g.tables.last_mut() {
                Some(last) if last.id == t.id => last.rows.extend(t.rows),
                _ => g.tables.push(t),
            },
            StatsEvent::Points(p) => g.points = Some(p),
            StatsEvent::Properties(p) => g.about = Some(*p),
            StatsEvent::Progress { .. } | StatsEvent::Parts(_) => {}
            StatsEvent::Done {
                cancelled, error, ..
            } => g.done = Some((cancelled, error)),
        }
        drop(g);
        wk();
    });
    move || {
        w.wait_until("the statistics", || got.lock().unwrap().done.is_some());
        got.lock().unwrap().clone()
    }
}

fn count(e: &Engine, what: Stats, displayed: bool) -> Got {
    let got = ask(e, what, displayed)();
    assert_eq!(got.done, Some((false, None)));
    got
}

fn table<'a>(got: &'a Got, id: &str) -> &'a Table {
    let ids: Vec<_> = got.tables.iter().map(|t| &t.id).collect();
    let t = got.tables.iter().find(|t| t.id == id);
    t.unwrap_or_else(|| panic!("no {id} in {ids:?}"))
}

fn whole(t: &Table, row: usize, column: &str) -> u64 {
    let c = t.columns.iter().position(|c| c.0 == column).unwrap();
    match t.rows[row].cells[c] {
        Cell::Whole(n) => n,
        ref other => panic!("{column}: {other:?}"),
    }
}

fn series(unit: Unit, interval_us: u32, filter: &str, field: &str) -> Stats {
    Stats::Series(Series {
        unit,
        interval_us,
        filter: filter.into(),
        field: field.into(),
    })
}

/// Every row's filter finds the packets the row counts.
#[test]
fn rows_filter_what_they_count() {
    let Some((worker, corpus)) = setup() else {
        return;
    };
    let dir = tmp("stats-filters");
    let e = open(&worker, &corpus.join("http-brotli.pcapng"), &dir);
    let mut checked = 0;
    for what in [Stats::Hierarchy, Stats::Talkers, Stats::Expert] {
        let got = count(&e, what.clone(), false);
        assert!(!got.tables.is_empty(), "{what:?}");
        for t in &got.tables {
            assert_eq!(t.all as usize, t.rows.len(), "{}", t.id);
            for (i, r) in t.rows.iter().enumerate() {
                let (found, _, error) = run_filter(&e, &r.filter);
                assert_eq!(error, None, "{}: {}", t.id, r.filter);
                let column = if t.id == "expert" { "Count" } else { "Packets" };
                assert_eq!(whole(t, i, column), found.len() as u64, "{}: {r:?}", t.id);
                if let Some(f) = r.frame {
                    assert_eq!(found[0] + 1, u64::from(f), "{r:?}");
                }
                checked += 1;
            }
        }
    }
    assert!(checked > 12, "only {checked} rows");
    drop(e);
    remove(&dir);
}

#[test]
fn only_what_is_displayed_counts() {
    let Some((worker, corpus)) = setup() else {
        return;
    };
    let dir = tmp("stats-displayed");
    let e = open(&worker, &corpus.join("http-brotli.pcapng"), &dir);
    e.mark(MarkKind::Mark, true, &[(0, 1)]);
    let (found, ..) = run_filter(&e, "http");
    assert!(!found.is_empty() && (found.len() as u64) < e.rows());

    let all = count(&e, Stats::Hierarchy, false);
    assert_eq!(whole(table(&all, "hierarchy"), 0, "Packets"), e.rows());
    let some = count(&e, Stats::Hierarchy, true);
    let t = table(&some, "hierarchy");
    assert_eq!(whole(t, 0, "Packets"), found.len() as u64);
    let some = count(&e, Stats::Talkers, true);
    let t = table(&some, "conversations.tcp");
    let n: u64 = (0..t.rows.len()).map(|i| whole(t, i, "Packets")).sum();
    assert_eq!(n, found.len() as u64);

    let about = count(&e, Stats::Properties, false).about.unwrap();
    assert_eq!(u64::from(about.all.packets), e.rows());
    assert_eq!(about.displayed.packets as usize, found.len());
    assert_eq!(about.marked.packets, 2);
    assert!(about.format.contains("pcapng") && about.link == "Ethernet");
    assert_eq!(about.interfaces.len(), 1);
    let len = std::fs::metadata(corpus.join("http-brotli.pcapng")).unwrap();
    assert_eq!(about.size, len.len());
    let (first, last) = about.all.times.unwrap();
    assert!(first > 1_000_000_000_000_000_000 && last > first);
    drop(e);
    remove(&dir);
}

#[test]
fn graphs_count_packets_bytes_and_fields() {
    let Some((worker, corpus)) = setup() else {
        return;
    };
    let dir = tmp("stats-series");
    let e = open(&worker, &corpus.join("http-brotli.pcapng"), &dir);
    let points = |s: Stats, displayed| count(&e, s, displayed).points.unwrap();
    let sum = |p: &Points| p.points.iter().map(|p| p.1).sum::<f64>();

    // Without a filter nothing is dissected; the result is the same as with one.
    for unit in [Unit::Packets, Unit::Bytes, Unit::Bits] {
        for ms in [1, 10, 1000] {
            let quick = points(series(unit, ms * 1000, " ", ""), false);
            let slow = points(series(unit, ms * 1000, "frame", ""), false);
            assert_eq!(quick, slow, "{unit:?} {ms} ms");
        }
    }
    let p = points(series(Unit::Packets, 1000, "", ""), false);
    assert_eq!(sum(&p), e.rows() as f64);
    assert_eq!(p.points[0].2, 1);
    let bytes = points(series(Unit::Bytes, 1000, "", ""), false);
    let len = points(series(Unit::Sum, 1000, "", "frame.len"), false);
    assert_eq!(bytes, len);
    let (found, ..) = run_filter(&e, "tcp.len > 0");
    let shown = points(series(Unit::Packets, 1000, "", ""), true);
    let filtered = points(series(Unit::Packets, 1000, "tcp.len > 0", ""), false);
    assert_eq!(shown, filtered);
    assert_eq!(sum(&shown), found.len() as f64);

    for (bad, why) in [
        (series(Unit::Max, 1000, "", ""), "field"),
        (series(Unit::Max, 1000, "", "no.such"), "no.such"),
        (series(Unit::Max, 1000, "", "ip.src"), "ip.src"),
        (series(Unit::Packets, 1000, "tcp &&", ""), "end"),
        (series(Unit::Packets, 0, "", ""), "no such"),
    ] {
        let got = ask(&e, bad.clone(), false)();
        let error = got.done.unwrap().1.unwrap_or_default();
        assert!(error.contains(why), "{bad:?}: {error}");
    }
    drop(e);
    remove(&dir);
}

/// Statistics asked for together, beside a followed stream and a filter, don't mix.
#[test]
fn several_run_at_once() {
    let Some((worker, corpus)) = setup() else {
        return;
    };
    let dir = tmp("stats-many");
    let e = open(&worker, &corpus.join("http-brotli.pcapng"), &dir);
    let alone = count(&e, Stats::Talkers, false).tables;
    let experts = count(&e, Stats::Expert, false).tables;
    let first = ask(&e, Stats::Talkers, false);
    let followed = Arc::new(Mutex::new((0, false)));
    let f2 = followed.clone();
    let second = ask(&e, Stats::Expert, false);
    e.follow("tcp", Which::Number(0, None), move |ev| match ev {
        FollowEvent::Data(p) => {
            f2.lock().unwrap().0 += p.iter().map(|p| p.data.len()).sum::<usize>()
        }
        FollowEvent::Done { .. } => f2.lock().unwrap().1 = true,
        _ => {}
    });
    let third = ask(&e, Stats::Talkers, false);
    assert_eq!(first().tables, alone);
    assert_eq!(second().tables, experts);
    assert_eq!(third().tables, alone);
    while !followed.lock().unwrap().1 {
        std::thread::yield_now();
    }
    let n = followed.lock().unwrap().0 as f64;
    let len = series(Unit::Sum, 1_000_000_000, "tcp.stream == 0", "tcp.len");
    let len = count(&e, len, false).points.unwrap();
    assert_eq!(n, len.points[0].1);
    drop(e);
    remove(&dir);
}

#[test]
fn protocols_have_their_own() {
    let Some((worker, corpus)) = setup() else {
        return;
    };
    let dir = tmp("stats-trees");
    let e = open(&worker, &corpus.join("http-brotli.pcapng"), &dir);
    // Which of them the capture has is known once all of it has been gone through.
    let t = std::time::Instant::now();
    let kinds = loop {
        let kinds = count(&e, Stats::Kinds, false);
        if table(&kinds, "kinds").rows[0].cells[1] != Cell::None {
            break kinds;
        }
        assert!(t.elapsed().as_secs() < 20);
        std::thread::sleep(std::time::Duration::from_millis(50));
    };
    let kinds = &table(&kinds, "kinds").rows;
    let seen = |name: &str| {
        let k = kinds.iter().find(|r| r.filter == name);
        k.map(|k| k.cells[1].clone())
    };
    assert_eq!(seen("http"), Some(Cell::Whole(1)));
    assert_eq!(seen("someip_messages"), Some(Cell::Whole(0)));
    assert_eq!(seen("lbmr_topic_ads_topic"), Some(Cell::Whole(0)));
    assert_eq!(seen("plen"), Some(Cell::Whole(1)));
    for name in ["plen", "someip_messages", "someipsd_entries", "http", "dns"] {
        assert!(kinds.iter().any(|r| r.filter == name), "{name}");
    }
    for k in kinds {
        let got = count(&e, Stats::Tree(k.filter.clone()), false);
        assert_eq!(got.tables.len(), 1, "{k:?}");
    }
    let got = count(&e, Stats::Tree("plen".into()), false);
    let t = table(&got, "plen");
    assert_eq!(t.rows[0].cells[1], Cell::Text(e.rows().to_string()));
    assert!(t.rows[1..].iter().all(|r| r.depth == 1));
    let got = ask(&e, Stats::Tree("none".into()), false)();
    assert!(got.done.unwrap().1.is_some());
    drop(e);
    remove(&dir);
}
