//! Regressions from the M2 review: cache invalidation, read errors, reopen warm-up and
//! the peek worker's lifecycle.
mod common;
use common::*;
use packetide_engine::*;
use std::time::{Duration, Instant};

const T: Duration = Duration::from_secs(20);

fn run(worker: &std::path::Path, cap: &std::path::Path, dir: &std::path::Path) -> Engine {
    index(cap, dir);
    let w = Waker::default();
    let e = Engine::start(
        EngineConfig::new(worker.into(), cap.into(), dir.into()),
        w.callback(),
    )
    .unwrap();
    w.wait_until("pass 1", || e.state() != Pass1State::Running);
    e
}

#[test]
fn a_replaced_capture_is_never_shown_from_the_old_cache() {
    let Some((worker, corpus)) = setup() else {
        return;
    };
    let dir = tmp("stale");
    let cap = dir.join("capture.pcap");
    std::fs::copy(corpus.join("dhcp.pcap"), &cap).unwrap();
    let e = run(&worker, &cap, &dir.join("cache"));
    assert_eq!(e.rows(), 4);
    drop(e);

    // Same path, different file.
    std::fs::copy(corpus.join("http-ooo.pcap"), &cap).unwrap();
    let e = run(&worker, &cap, &dir.join("cache"));
    assert_eq!(e.state(), Pass1State::Done);
    let rows = all_rows(&e);
    assert_eq!(rows.len(), 16, "rows of http-ooo.pcap, not dhcp.pcap");
    assert!(rows.iter().all(|r| r.2 != "DHCP"));
    drop(e);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_read_error_is_kept_with_the_cache_not_recorded_as_a_clean_finish() {
    let Some((worker, corpus)) = setup() else {
        return;
    };
    let dir = tmp("trunc");
    let cap = dir.join("cut.pcap");
    let full = std::fs::read(corpus.join("http-ooo.pcap")).unwrap();
    std::fs::write(&cap, &full[..full.len() - 10]).unwrap();
    let e = run(&worker, &cap, &dir.join("cache"));
    let Pass1State::Failed(why) = e.state() else {
        panic!("state {:?}", e.state())
    };
    assert!(why.contains("frame 16"), "{why}");
    assert_eq!(e.rows(), 15);
    drop(e);

    // Reopen: instant, and still says why it stopped.
    let e = Engine::start(EngineConfig::new(worker, cap, dir.join("cache")), || {}).unwrap();
    assert_eq!(e.state(), Pass1State::Failed(why));
    assert_eq!(e.rows(), 15);
    drop(e);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn after_an_instant_reopen_filters_follow_the_rebuilt_session() {
    let Some((worker, corpus)) = setup() else {
        return;
    };
    let dir = tmp("warm");
    let cap = corpus.join("http-ooo.pcap");
    drop(run(&worker, &cap, &dir));

    let e = Engine::start(EngineConfig::new(worker, cap, dir.clone()), || {}).unwrap();
    assert_eq!(e.state(), Pass1State::Done);
    // Sent before the worker has re-dissected anything: it must still see every frame.
    let (m, scanned, err) = run_filter(&e, "http");
    assert_eq!((scanned, err), (16, None));
    assert_eq!(m, [3, 6, 9, 10, 13]);
    assert_eq!(e.warming(), None);
    drop(e);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn concurrent_far_jumps_share_one_peek_worker_and_close_cleanly() {
    let Some((worker, corpus)) = setup() else {
        return;
    };
    let cap = corpus.join("dhcp.pcap");
    let dir = tmp("peekrace");
    let mut cfg = EngineConfig::new(worker, cap, dir.clone());
    cfg.peek_distance = 0;
    cfg.start_paused = true;
    let e = std::sync::Arc::new(Engine::start(cfg, || {}).unwrap());
    for _ in 0..5 {
        let hs: Vec<_> = (0..4)
            .map(|i| {
                let e = e.clone();
                std::thread::spawn(move || {
                    // Offset 24: frame 1 of a classic pcap.
                    if i % 2 == 0 {
                        e.tree(0, Some(24), 0, T).map(|t| t.provisional)
                    } else {
                        e.bytes(0, Some(24), T).map(|b| b.provisional)
                    }
                })
            })
            .collect();
        for h in hs {
            assert!(h.join().unwrap().unwrap(), "answered by the peek worker");
        }
    }
    // Closing must not hang on a peek worker either.
    let t = Instant::now();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        drop(e);
        let _ = tx.send(());
    });
    rx.recv_timeout(Duration::from_secs(10))
        .expect("dropping the engine hung");
    assert!(t.elapsed() < Duration::from_secs(10));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn what_the_peek_worker_cannot_read_is_not_an_error_yet() {
    let Some((worker, corpus)) = setup() else {
        return;
    };
    let dir = tmp("peekoff");
    let mut cfg = EngineConfig::new(worker, corpus.join("dhcp.pcap"), dir.clone());
    cfg.peek_distance = 0;
    cfg.start_paused = true;
    let e = Engine::start(cfg, || {}).unwrap();
    // The peek worker can't tell damage from what it lacks: "not yet", until the main one
    // has got there.
    let err = e.tree(0, Some(1 << 30), 0, T).unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::WouldBlock, "{err}");
    let err = e.tree(0, None, 0, T).unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::WouldBlock, "{err}");
    drop(e);
    let _ = std::fs::remove_dir_all(&dir);
}

/// A worker stopped from outside (out of memory, Task Manager) is restarted, and no
/// innocent frame is blamed.
#[cfg(unix)]
#[test]
fn a_killed_worker_restarts_without_quarantining_a_frame() {
    let Some((worker, corpus)) = setup() else {
        return;
    };
    let dir = tmp("killed");
    let mut cfg = EngineConfig::new(worker, corpus.join("http-ooo.pcap"), dir.clone());
    cfg.start_paused = true;
    let w = Waker::default();
    let e = Engine::start(cfg, w.callback()).unwrap();
    e.advance(8);
    w.wait_until("8 rows", || e.rows() == 8);
    let crumb = std::fs::read(e.breadcrumb()).unwrap();
    let pid = u32::from_le_bytes(crumb[12..16].try_into().unwrap());
    assert!(
        std::process::Command::new("kill")
            .args(["-9", &pid.to_string()])
            .status()
            .unwrap()
            .success()
    );
    std::thread::sleep(Duration::from_millis(300));
    e.run_to_end();
    w.wait_until("pass 1", || e.state() != Pass1State::Running);
    assert_eq!(e.state(), Pass1State::Done);
    assert_eq!(e.quarantined(), Vec::<u64>::new());
    assert_eq!(e.rows(), 16);
    drop(e);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Children of `parent`, as (abbrev, label).
fn kids(e: &Engine, frame: u64, off: u64, parent: u32) -> Vec<(String, String)> {
    e.tree(frame, Some(off), parent, T)
        .unwrap()
        .nodes
        .into_iter()
        .map(|n| (n.abbrev, n.label))
        .collect()
}

#[test]
fn filters_wait_for_the_whole_file_like_tshark_2() {
    let Some((worker, corpus)) = setup() else {
        return;
    };
    let dir = tmp("filterwait");
    let cap = corpus.join("http-ooo.pcap");
    // Reference: after Pass 1 (matches `tshark -2 -Y tcp.reassembled_in`).
    let e = run(&worker, &cap, &dir.join("a"));
    let (after, _, _) = run_filter(&e, "tcp.reassembled_in");
    assert_eq!(after, [0, 1, 4, 7, 8, 11]);
    drop(e);

    // Applied before Pass 1 has read anything.
    let mut cfg = EngineConfig::new(worker.clone(), cap.clone(), dir.join("b"));
    cfg.start_paused = true;
    let e = std::sync::Arc::new(Engine::start(cfg, || {}).unwrap());
    let e2 = e.clone();
    let h = std::thread::spawn(move || run_filter(&e2, "tcp.reassembled_in"));
    std::thread::sleep(Duration::from_millis(300));
    e.advance(3);
    std::thread::sleep(Duration::from_millis(300));
    e.run_to_end();
    let (during, scanned, err) = h.join().unwrap();
    assert_eq!((during, scanned, err), (after.clone(), 16, None));
    drop(e);

    // Applied right after an instant reopen, while the session is rebuilt.
    let e = Engine::start(EngineConfig::new(worker, cap, dir.join("a")), || {}).unwrap();
    assert_eq!(e.state(), Pass1State::Done);
    let (warm, _, _) = run_filter(&e, "tcp.reassembled_in");
    assert_eq!(warm, after);
    drop(e);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_tree_shown_during_pass1_is_provisional_and_fresh_afterwards() {
    let Some((worker, corpus)) = setup() else {
        return;
    };
    let dir = tmp("staletree");
    let mut cfg = EngineConfig::new(worker, corpus.join("http-ooo.pcap"), dir.clone());
    cfg.start_paused = true;
    let w = Waker::default();
    let e = Engine::start(cfg, w.callback()).unwrap();
    e.advance(2);
    w.wait_until("2 rows", || e.rows() >= 2);
    let early = e.tree(0, Some(0), 0, T).unwrap();
    assert!(early.provisional, "Pass 1 hasn't seen the rest of the file");
    e.run_to_end();
    w.wait_until("pass 1", || e.state() == Pass1State::Done);
    let t = e.tree(0, Some(0), 0, T).unwrap();
    assert!(!t.provisional);
    let tcp = t.nodes.iter().find(|n| n.abbrev == "tcp").unwrap().id;
    let labels: Vec<_> = kids(&e, 0, 0, tcp).into_iter().map(|k| k.1).collect();
    assert!(
        labels
            .iter()
            .any(|l| l.contains("Reassembled PDU in frame")),
        "{labels:?}"
    );
    drop(e);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn expanding_a_provisional_tree_asks_the_worker_that_numbered_it() {
    let Some((worker, corpus)) = setup() else {
        return;
    };
    let dir = tmp("treeids");
    let cap = corpus.join("http-ooo.pcap");
    let p = packetide_core::pass0::Pass0Progress::default();
    packetide_core::pass0::run(&cap, &dir.join("idx"), &p).unwrap();
    let idx = packetide_core::frames::FrameIndex::open(dir.join("idx").join("frames.idx")).unwrap();
    let off = idx.get(3).unwrap().block_offset();
    let mut cfg = EngineConfig::new(worker, cap, dir.clone());
    cfg.peek_distance = 0;
    cfg.start_paused = true;
    let w = Waker::default();
    let e = Engine::start(cfg, w.callback()).unwrap();
    let roots = e.tree(3, Some(off), 0, T).unwrap();
    assert!(roots.provisional);
    let tcp = roots.nodes.iter().find(|n| n.abbrev == "tcp").unwrap().id;
    let from_peek = kids(&e, 3, off, tcp);
    assert!(!from_peek.is_empty());
    // The session overtakes the frame (and the peek worker exits) before the expand.
    e.run_to_end();
    w.wait_until("pass 1", || e.state() == Pass1State::Done);
    assert_eq!(kids(&e, 3, off, tcp), from_peek);
    drop(e);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_peeked_frame_looks_the_same_every_time() {
    let Some((worker, corpus)) = setup() else {
        return;
    };
    let dir = tmp("peekfresh");
    let cap = corpus.join("http-ooo.pcap");
    let p = packetide_core::pass0::Pass0Progress::default();
    packetide_core::pass0::run(&cap, &dir.join("idx"), &p).unwrap();
    let idx = packetide_core::frames::FrameIndex::open(dir.join("idx").join("frames.idx")).unwrap();
    let off = |f| idx.get(f).unwrap().block_offset();
    let mut cfg = EngineConfig::new(worker, cap, dir.clone());
    cfg.peek_distance = 0;
    cfg.start_paused = true;
    let e = Engine::start(cfg, || {}).unwrap();
    let all = |f: u64| {
        let mut out = Vec::new();
        let mut todo = vec![0u32];
        while let Some(p) = todo.pop() {
            for n in e.tree(f, Some(off(f)), p, T).unwrap().nodes {
                if n.has_children {
                    todo.push(n.id);
                }
                out.push(n.label);
            }
        }
        out
    };
    let first = all(9);
    all(5);
    assert_eq!(all(9), first);
    drop(e);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_worker_that_cannot_start_reports_why_without_restarting() {
    let Some((worker, corpus)) = setup() else {
        return;
    };
    let dir = tmp("nostart");
    let junk = dir.join("not-a-capture.bin");
    std::fs::write(
        &junk,
        [0x5au8, 0xc3, 0x11, 0x07, 0x99, 0x00, 0xfe, 0x42].repeat(8),
    )
    .unwrap();
    let t = Instant::now();
    let e = run(&worker, &junk, &dir.join("a"));
    let Pass1State::Failed(why) = e.state() else {
        panic!("{:?}", e.state())
    };
    assert!(why.contains("can't open"), "{why}");
    assert!(t.elapsed() < Duration::from_secs(5), "{:?}", t.elapsed());
    drop(e);

    let mut cfg = EngineConfig::new(worker, corpus.join("dhcp.pcap"), dir.join("b"));
    cfg.prefs = vec!["no.such.pref:1".into()];
    let w = Waker::default();
    let e = Engine::start(cfg, w.callback()).unwrap();
    w.wait_until("failure", || e.state() != Pass1State::Running);
    let Pass1State::Failed(why) = e.state() else {
        panic!("{:?}", e.state())
    };
    assert!(why.contains("no.such.pref"), "{why}");
    assert_eq!(e.warming(), None);
    drop(e);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn new_settings_use_a_fresh_session_folder_and_reopen_reuses_it() {
    let Some((worker, corpus)) = setup() else {
        return;
    };
    let dir = tmp("sessions");
    let cap = corpus.join("dhcp.pcap");
    let e = run(&worker, &cap, &dir);
    let first = e.session_dir();
    assert!(first.join("cols.lz4").exists());
    drop(e);

    // Same settings: reopened from the same folder, instantly.
    let e = Engine::start(
        EngineConfig::new(worker.clone(), cap.clone(), dir.clone()),
        || {},
    )
    .unwrap();
    assert_eq!(
        (e.state(), e.session_dir()),
        (Pass1State::Done, first.clone())
    );
    drop(e);

    // Other preferences: a new folder; the old one is gone once nothing holds it.
    let mut cfg = EngineConfig::new(worker, cap, dir.clone());
    cfg.prefs = vec!["ip.defragment:FALSE".into()];
    let w = Waker::default();
    let e = Engine::start(cfg, w.callback()).unwrap();
    w.wait_until("pass 1", || e.state() != Pass1State::Running);
    let second = e.session_dir();
    assert_ne!(second, first);
    assert!(second.join("cols.lz4").exists());
    assert!(!first.exists());
    assert_eq!(e.rows(), 4);
    drop(e);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn compressed_and_wiretap_only_formats_open_like_tshark() {
    use packetide_core::{cache, pass0::Pass0Progress, pcapng::CaptureFormat};
    let Some((worker, corpus)) = setup() else {
        return;
    };
    let dir = tmp("formats");
    // gzip: decompressed into the index folder, then indexed by Pass 0; reopen reuses it.
    let gz = corpus.join("dns+icmp.pcapng.gz");
    let o = cache::open_or_scan(&gz, &dir, &Pass0Progress::default()).unwrap();
    assert_eq!((o.result.frames, o.reused), (33, false));
    assert!(o.result.capture_path.ends_with(cache::DECOMPRESSED));
    let o = cache::open_or_scan(&gz, &dir, &Pass0Progress::default()).unwrap();
    assert_eq!((o.result.frames, o.reused), (33, true));

    // A format Pass 0 doesn't parse: indexed by the worker through libwiretap.
    let txt = corpus.join("canlogger-cl2000.txt");
    let e = cache::open_or_scan(&txt, &dir, &Pass0Progress::default()).unwrap_err();
    assert!(e.to_string().contains("unrecognized capture magic"), "{e}");
    let o = cache::open_or_scan_with(&txt, &dir, &Pass0Progress::default(), Some(&worker)).unwrap();
    assert_eq!(
        (o.result.frames, o.result.format),
        (8, CaptureFormat::Unknown)
    );
    let o = cache::open_or_scan_with(&txt, &dir, &Pass0Progress::default(), Some(&worker)).unwrap();
    assert!(o.reused);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn two_engines_on_one_capture_never_share_or_delete_a_session_folder() {
    let Some((worker, corpus)) = setup() else {
        return;
    };
    let dir = tmp("twowindows");
    let cap = corpus.join("dhcp.pcap");
    let a = run(&worker, &cap, &dir);
    // Same settings while `a` is open: a folder of its own, not `a`'s.
    let b = run(&worker, &cap, &dir);
    assert_ne!(a.session_dir(), b.session_dir());
    // Other settings: starting it must not remove the folders `a` and `b` are using.
    let mut cfg = EngineConfig::new(worker.clone(), cap.clone(), dir.clone());
    cfg.prefs = vec!["ip.defragment:FALSE".into()];
    let w = Waker::default();
    let c = Engine::start(cfg, w.callback()).unwrap();
    w.wait_until("pass 1", || c.state() != Pass1State::Running);
    for e in [&a, &b, &c] {
        assert!(e.session_dir().join("cols.lz4").exists());
        assert_eq!(e.rows(), 4);
    }
    let (ad, bd) = (a.session_dir(), b.session_dir());
    drop((a, b, c));
    std::thread::sleep(Duration::from_millis(300));
    // Once they're closed, the next start keeps one folder and clears the rest.
    let d = run(&worker, &cap, &dir);
    let left: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().starts_with("session_"))
        .collect();
    assert_eq!(left.len(), 1, "{left:?}");
    assert!(!ad.exists() || !bd.exists());
    drop(d);
    let _ = std::fs::remove_dir_all(&dir);
}
