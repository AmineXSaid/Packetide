mod common;
use common::*;
use packetide_engine::*;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const T: Duration = Duration::from_secs(20);

#[test]
fn pass1_sidecars_requests_and_instant_reopen() {
    let Some((worker, corpus)) = setup() else {
        return;
    };
    let cap = corpus.join("http-ooo.pcap");
    let dir = tmp("main");
    index(&cap, &dir);
    let w = Waker::default();
    let e = Engine::start(
        EngineConfig::new(worker.clone(), cap.clone(), dir.clone()),
        w.callback(),
    )
    .unwrap();
    w.wait_until("pass 1", || e.state() == Pass1State::Done);
    let rows = all_rows(&e);
    assert_eq!(rows.len() as u64, e.rows());
    assert_eq!(rows.len(), 16);
    // Matches `tshark -r http-ooo.pcap` row 4.
    assert_eq!(
        (rows[3].2.as_str(), rows[3].3.as_str()),
        ("HTTP", "[TCP Out-Of-Order] PUT /1 HTTP/1.1 ")
    );
    assert!(rows.iter().all(|r| r.4), "every row has a coloring rule");
    assert!(e.protocols().iter().any(|p| p == "http"));

    let http_frame = rows.iter().position(|r| r.2 == "HTTP").unwrap() as u64;
    let t = e.tree(http_frame, 0, 0, T).unwrap();
    assert!(!t.provisional);
    assert_eq!(t.nodes.last().unwrap().abbrev, "http");
    let b = e.bytes(http_frame, 0, T).unwrap();
    assert!(!b.sources[0].data.is_empty());

    assert!(matches!(
        e.check_filter("http.request.method == \"GET\"", T).unwrap(),
        FilterCheck::Ok { .. }
    ));
    let FilterCheck::Invalid { span, message } =
        e.check_filter("http && ip.addr == 1.2.3.999", T).unwrap()
    else {
        panic!()
    };
    assert_eq!(span, Some((19, 28)), "{message}");
    assert!(matches!(
        e.check_filter("http.request.method == ", T).unwrap(),
        FilterCheck::Invalid { .. }
    ));
    let fields = e.fields(T).unwrap();
    assert!(fields.iter().any(|f| f.abbrev == "http.request.method"));

    let got = Arc::new(Mutex::new((Vec::new(), None)));
    let g2 = got.clone();
    let wk = w.callback();
    e.apply_filter("http", 0, move |ev| {
        let mut g = g2.lock().unwrap();
        match ev {
            FilterEvent::Matches(f) => g.0.extend(f),
            FilterEvent::Done {
                scanned_to,
                error,
                cancelled,
                ..
            } => g.1 = Some((scanned_to, error, cancelled)),
        }
        wk();
    });
    w.wait_until("filter", || got.lock().unwrap().1.is_some());
    let (matches, done) = got.lock().unwrap().clone();
    assert_eq!(done, Some((rows.len() as u64, None, false)));
    // `tshark -2 -Y http` gives frames 4 7 10 11 14. Frame 13 is HTTP in the first pass but
    // a TCP reassembly error once the whole file is known, as in Wireshark.
    assert_eq!(matches, [3, 6, 9, 10, 13]);
    drop(e);

    // Reopen: columns are there before the worker does anything.
    let t0 = Instant::now();
    let e = Engine::start(EngineConfig::new(worker, cap, dir.clone()), || {}).unwrap();
    let first = e.block(0).unwrap().unwrap();
    let reopen = t0.elapsed();
    assert_eq!(e.state(), Pass1State::Done);
    assert_eq!(e.rows() as usize, rows.len());
    assert_eq!(first.row(0).unwrap().info, rows[0].3);
    assert!(
        reopen < Duration::from_millis(200),
        "reopen took {reopen:?}"
    );
    // And the replaying worker still answers trees once it reaches the frame.
    assert_eq!(
        e.tree(http_frame, 0, 0, T)
            .unwrap()
            .nodes
            .last()
            .unwrap()
            .abbrev,
        "http"
    );
    drop(e);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn far_jumps_are_answered_provisionally_by_the_peek_worker() {
    let Some((worker, corpus)) = setup() else {
        return;
    };
    let cap = corpus.join("dhcp.pcap");
    let dir = tmp("peek");
    let p = packetide_core::pass0::Pass0Progress::default();
    packetide_core::pass0::run(&cap, &dir.join("idx"), &p).unwrap();
    let idx = packetide_core::frames::FrameIndex::open(dir.join("idx").join("frames.idx")).unwrap();
    let off = idx.get(2).unwrap().block_offset();

    let mut cfg = EngineConfig::new(worker, cap, dir.clone());
    cfg.peek_distance = 0;
    cfg.start_paused = true;
    let w = Waker::default();
    let e = Engine::start(cfg, w.callback()).unwrap();
    let t = e.tree(2, off, 0, T).unwrap();
    assert!(t.provisional);
    let names: Vec<_> = t.nodes.iter().map(|n| n.abbrev.as_str()).collect();
    assert_eq!(names, ["frame", "eth", "ip", "udp", "dhcp"]);
    assert!(
        t.nodes[0].label.starts_with("Frame 3: "),
        "{}",
        t.nodes[0].label
    );
    assert!(e.bytes(2, off, T).unwrap().provisional);

    e.run_to_end();
    w.wait_until("pass 1", || e.state() == Pass1State::Done);
    let t = e.tree(2, off, 0, T).unwrap();
    assert!(!t.provisional, "after Pass 1 the stateful worker answers");
    drop(e);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn row_colors_follow_the_rule_that_matches_once_the_file_is_known() {
    let Some((worker, corpus)) = setup() else {
        return;
    };
    // Frame 4 is plain TCP data until later frames show the stream is HTTP/2.
    let cap = corpus.join("packet-h2-14_headers.pcapng");
    let dir = tmp("colors");
    let w = Waker::default();
    let mut cfg = EngineConfig::new(worker, cap, dir.clone());
    cfg.start_paused = true;
    let e = Engine::start(cfg, w.callback()).unwrap();
    assert_eq!(e.colors(0, 64, T).unwrap(), None, "Pass 1 isn't done");
    e.run_to_end();
    w.wait_until("pass 1", || e.state() == Pass1State::Done);
    let colors = e.colors(0, 64, T).unwrap().unwrap();
    assert_eq!(colors.len() as u64, e.rows());
    let bg = |i: usize| match colors[i] {
        RowColor::Final(Some(c)) => c.bg,
        other => panic!("row {i}: {other:?}"),
    };
    let block = e.block(0).unwrap().unwrap();
    let pass1 = |i: usize| block.row(i).unwrap().bg.unwrap();
    assert_eq!(bg(2), pass1(2), "a plain TCP row keeps its color");
    assert_eq!(pass1(3), pass1(2), "Pass 1 took frame 4 for plain TCP");
    assert_ne!(bg(3), pass1(3), "it is HTTP/2");
    // Past the end is an error, not a crash.
    assert!(e.colors(e.rows(), 1, T).is_err());
    drop(e);
    let _ = std::fs::remove_dir_all(&dir);
}
