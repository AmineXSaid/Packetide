//! Searches, followed streams and the user's marks.
mod common;
use common::*;
use packetide_engine::*;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

const T: Duration = Duration::from_secs(20);

fn open(worker: &Path, cap: &Path, dir: &Path) -> Engine {
    let w = Waker::default();
    let cfg = EngineConfig::new(worker.into(), cap.into(), dir.into());
    let e = Engine::start(cfg, w.callback()).unwrap();
    w.wait_until("the session", || e.session_done());
    e
}

fn search(what: &str, place: FindIn) -> Search {
    Search {
        what: what.into(),
        place,
        how: FindHow::default(),
        from: 0,
        to: None,
        selected: None,
    }
}

fn find(e: &Engine, s: &Search) -> Result<Vec<u64>, String> {
    let w = Waker::default();
    let got = Arc::new(Mutex::new((Vec::new(), None)));
    let (g2, wk) = (got.clone(), w.callback());
    e.find(s, move |ev| {
        match ev {
            FilterEvent::Matches(f) => g2.lock().unwrap().0.extend(f),
            FilterEvent::Progress { .. } => {}
            FilterEvent::Done { error, .. } => g2.lock().unwrap().1 = Some(error),
        }
        wk();
    });
    w.wait_until("the search", || got.lock().unwrap().1.is_some());
    let (found, done) = got.lock().unwrap().clone();
    match done.unwrap() {
        None => Ok(found),
        Some(e) => Err(e),
    }
}

type Followed = (Stream, Vec<StreamPart>);

fn follow(e: &Engine, protocol: &str, which: Which) -> Result<Followed, String> {
    let w = Waker::default();
    let got = Arc::new(Mutex::new((Stream::default(), Vec::new(), None)));
    let (g2, wk) = (got.clone(), w.callback());
    e.follow(protocol, which, move |ev| {
        let mut g = g2.lock().unwrap();
        match ev {
            FollowEvent::Stream(s) => g.0 = s,
            FollowEvent::Data(p) => g.1.extend(p),
            FollowEvent::Progress { .. } => {}
            FollowEvent::Done { error, .. } => g.2 = Some(error),
        }
        drop(g);
        wk();
    });
    w.wait_until("the stream", || got.lock().unwrap().2.is_some());
    let (stream, parts, done) = got.lock().unwrap().clone();
    match done.unwrap() {
        None => Ok((stream, parts)),
        Some(e) => Err(e),
    }
}

/// Every label of a packet's details, whole tree.
fn labels(e: &Engine, frame: u64) -> Vec<String> {
    let mut out = Vec::new();
    let mut todo = vec![0];
    while let Some(id) = todo.pop() {
        for n in e.tree(frame, None, id, T).unwrap().nodes {
            out.push(n.label.clone());
            if n.has_children {
                todo.push(n.id);
            }
        }
    }
    out
}

fn field(e: &Engine, frame: u64, abbrev: &str) -> String {
    let roots = e.tree(frame, None, 0, T).unwrap();
    let kids = e.tree(frame, None, roots.nodes[0].id, T).unwrap();
    let n = kids.nodes.iter().find(|n| n.abbrev == abbrev);
    let n = n.unwrap_or_else(|| panic!("no {abbrev} in packet {frame}"));
    n.label.clone()
}

#[test]
fn a_search_finds_what_is_shown() {
    let Some((worker, corpus)) = setup() else {
        return;
    };
    let dir = tmp("find");
    let e = open(&worker, &corpus.join("http-brotli.pcapng"), &dir);
    let n = e.rows();
    let rows: Vec<_> = e.final_rows(0, n as u32, T).unwrap().unwrap();
    let texts: Vec<String> = rows
        .iter()
        .map(|r| {
            let r = r.as_ref().unwrap();
            [&*r.src, &r.dst, &r.protocol, &r.info].join("\n")
        })
        .collect();
    let details: Vec<Vec<String>> = (0..n).map(|f| labels(&e, f)).collect();
    let want = |f: &dyn Fn(u64) -> bool| (0..n).filter(|i| f(*i)).collect::<Vec<_>>();
    for what in [
        "http",
        "HTTP",
        "Ack",
        "get",
        "10.",
        "(",
        "[SYN",
        "nothing has this",
    ] {
        let lower = what.to_lowercase();
        for case in [false, true] {
            let has = |s: &str| match case {
                true => s.contains(what),
                false => s.to_lowercase().contains(&lower),
            };
            let mut s = search(what, FindIn::List);
            s.how.case = case;
            let list = want(&|i| has(&texts[i as usize]));
            assert_eq!(find(&e, &s).unwrap(), list, "list, {what:?}, {case}");
            s.place = FindIn::Details;
            // Generated fields are shown in brackets, which are no part of their text.
            let tree = want(&|i| {
                let bare = |l: &str| match l.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
                    Some(l) if !has(l) => false,
                    _ => has(l),
                };
                details[i as usize].iter().any(|l| bare(l))
            });
            assert_eq!(find(&e, &s).unwrap(), tree, "details, {what:?}, {case}");
        }
    }
    // The field a search in the details stops at.
    let hits = find(&e, &search("user-agent", FindIn::Details)).unwrap();
    e.tree(hits[0], None, 0, T).unwrap();
    let path = e
        .find_field(hits[0], None, "user-agent", FindHow::default(), T)
        .unwrap();
    assert!(path.len() >= 2, "{path:?}");
    let kids = e.tree(hits[0], None, path[path.len() - 2], T).unwrap();
    let found = kids.nodes.iter().find(|n| Some(&n.id) == path.last());
    assert!(found.unwrap().label.to_lowercase().contains("user-agent"));

    let mut s = search("^get|^POST", FindIn::List);
    s.how.regex = true;
    let gets = run_filter(&e, "http.request").0;
    s.what = "GET /|POST /".into();
    assert_eq!(find(&e, &s).unwrap(), gets);
    s.what = "(".into();
    assert!(find(&e, &s).is_err(), "a bad regular expression");
    assert!(find(&e, &search("tcp ==", FindIn::Filter)).is_err());

    // Only part of the capture.
    let all = find(&e, &search("tcp", FindIn::Filter)).unwrap();
    let mut s = search("tcp", FindIn::Filter);
    (s.from, s.to) = (3, Some(5));
    let some: Vec<_> = all.into_iter().filter(|f| (3..=5).contains(f)).collect();
    assert_eq!(find(&e, &s).unwrap(), some);
    drop(e);
    remove(&dir);
}

#[test]
fn a_search_leaves_the_applied_filter_alone() {
    let Some((worker, corpus)) = setup() else {
        return;
    };
    let dir = tmp("find-aside");
    let e = open(&worker, &corpus.join("http-brotli.pcapng"), &dir);
    let (shown, ..) = run_filter(&e, "http");
    let last = *shown.last().unwrap();
    let before = field(&e, last, "frame.time_delta_displayed");
    let mut s = search("tcp", FindIn::Filter);
    let all = find(&e, &s).unwrap();
    assert!(all.len() > shown.len());
    assert_eq!(field(&e, last, "frame.time_delta_displayed"), before);
    s.how.displayed = true;
    assert_eq!(find(&e, &s).unwrap(), shown);
    // A filter on how packets are displayed sees them as they are.
    let zero = search("frame.time_delta_displayed > 0", FindIn::Filter);
    let with = find(&e, &zero).unwrap();
    run_filter(&e, "");
    assert_ne!(find(&e, &zero).unwrap(), with);

    // Both at once: neither stops the other.
    let w = Waker::default();
    let done = Arc::new(Mutex::new(None));
    let (d2, wk) = (done.clone(), w.callback());
    let mut n = 0;
    e.apply_filter("tcp", 0, None, move |ev| {
        match ev {
            FilterEvent::Matches(f) => n += f.len(),
            FilterEvent::Done { cancelled, .. } => *d2.lock().unwrap() = Some((n, cancelled)),
            _ => {}
        }
        wk();
    });
    assert_eq!(find(&e, &search("http", FindIn::Filter)).unwrap(), shown);
    w.wait_until("the filter", || done.lock().unwrap().is_some());
    assert_eq!(done.lock().unwrap().unwrap(), (all.len(), false));
    drop(e);
    remove(&dir);
}

#[test]
fn a_stream_is_followed() {
    let Some((worker, corpus)) = setup() else {
        return;
    };
    let dir = tmp("follow");
    let e = open(&worker, &corpus.join("http-brotli.pcapng"), &dir);
    let get = run_filter(&e, "http.request").0[0];
    let about = e.about(get, None, T).unwrap();
    let kinds: Vec<_> = about.streams.iter().map(|s| &*s.protocol).collect();
    assert_eq!(kinds, ["tcp", "http"]);
    let (stream, parts) = follow(&e, "tcp", Which::Of(get)).unwrap();
    assert_eq!(stream.filter, about.streams[0].filter);
    assert!(stream.client.contains(':') && stream.server.ends_with(":80"));
    assert!(parts[0].data.starts_with(b"GET ") && !parts[0].from_server);
    assert_eq!(parts[0].frame as u64, get + 1);
    assert!(parts.iter().any(|p| p.from_server));
    let (again, same) = follow(&e, "tcp", Which::Number(stream.number, None)).unwrap();
    assert_eq!((again, same), (stream, parts));
    assert!(follow(&e, "udp", Which::Of(get)).is_err());
    assert!(follow(&e, "eth", Which::Of(get)).is_err());
    // What is displayed stays, and other work goes on.
    assert!(run_filter(&e, "http").0.contains(&get));
    drop(e);

    // Sub-streams.
    let dir2 = tmp("follow-h2");
    let e = open(
        &worker,
        &corpus.join("http2_follow_multistream.pcapng"),
        &dir2,
    );
    let at = run_filter(&e, "http2.data.data").0[0];
    let (stream, parts) = follow(&e, "http2", Which::Of(at)).unwrap();
    assert!(
        stream.sub_stream.is_some() && !parts.is_empty(),
        "{stream:?}"
    );
    drop(e);
    remove(&dir);
    remove(&dir2);
}

#[test]
fn marks_and_time_references_reach_filters_and_details() {
    let Some((worker, corpus)) = setup_test_worker() else {
        return;
    };
    let dir = tmp("mark");
    let w = Waker::default();
    let mut cfg = EngineConfig::new(worker, corpus.join("http-brotli.pcapng"), dir.clone());
    cfg.start_paused = true;
    let e = Engine::start(cfg, w.callback()).unwrap();
    // Before the packets are read, and after.
    e.mark(MarkKind::Mark, true, &[(2, 4)]);
    e.mark(MarkKind::TimeReference, true, &[(3, 3)]);
    e.run_to_end();
    w.wait_until("the session", || e.session_done());
    e.mark(MarkKind::Mark, true, &[(7, 7)]);
    e.mark(MarkKind::Mark, false, &[(3, 3)]);
    let marked = |e: &Engine| run_filter(e, "frame.marked == 1").0;
    let refs = |e: &Engine| run_filter(e, "frame.ref_time").0;
    assert_eq!(marked(&e), [2, 4, 7]);
    assert_eq!(refs(&e), [3]);
    run_filter(&e, "");
    assert_eq!(field(&e, 4, "frame.marked"), "[Frame is marked: True]");
    let number = |f: u64, abbrev: &str| {
        let roots = e.tree(f, None, 0, T).unwrap();
        let kids = e.tree(f, None, roots.nodes[0].id, T).unwrap();
        let n = kids.nodes.iter().find(|n| n.abbrev == abbrev).unwrap();
        let v = e.value(f, None, n.id, T).unwrap().value;
        v.parse::<f64>().unwrap_or_else(|_| panic!("{v}"))
    };
    let since = |f| number(f, "frame.time_relative");
    let epoch = |f| number(f, "frame.time_epoch");
    assert_eq!(since(3), 0.0);
    assert!((since(6) - (epoch(6) - epoch(3))).abs() < 1e-6);
    assert!((since(2) - (epoch(2) - epoch(0))).abs() < 1e-6);
    // Filters count from it too, also when they skip it.
    let late: Vec<_> = (0..e.rows()).filter(|f| since(*f) > 0.0003).collect();
    assert_eq!(run_filter(&e, "frame.time_relative > 0.0003").0, late);
    let http = run_filter(&e, "http").0;
    let both: Vec<_> = late.into_iter().filter(|f| http.contains(f)).collect();
    assert_eq!(
        run_filter(&e, "http && frame.time_relative > 0.0003").0,
        both
    );
    // A mark changes what was found before.
    e.mark(MarkKind::Mark, true, &[(0, 0)]);
    assert_eq!(marked(&e), [0, 2, 4, 7]);
    e.unmark_all(MarkKind::Mark);
    assert_eq!(marked(&e), [0u64; 0]);
    assert_eq!(refs(&e), [3]);
    e.unmark_all(MarkKind::TimeReference);
    assert_eq!(refs(&e), [0u64; 0]);
    drop(e);
    remove(&dir);
}

#[test]
fn a_restarted_worker_knows_the_marks() {
    let Some((worker, corpus)) = setup_test_worker() else {
        return;
    };
    let dir = tmp("mark-crash");
    let w = Waker::default();
    let mut cfg = EngineConfig::new(worker, corpus.join("http-brotli.pcapng"), dir.clone());
    cfg.start_paused = true;
    let e = Engine::start(cfg, w.callback()).unwrap();
    e.mark(MarkKind::Mark, true, &[(2, 4)]);
    e.run_to_end();
    w.wait_until("the session", || e.session_done());
    let first = e.incarnation();
    e.set_memory(MemoryMode::Bounded);
    w.wait_until("another worker", || {
        e.incarnation() > first && e.session_done()
    });
    assert_eq!(run_filter(&e, "frame.marked == 1").0, [2, 3, 4]);
    drop(e);
    remove(&dir);
}
