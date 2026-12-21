//! Regressions from the M2 review: cache invalidation, read errors, reopen warm-up and
//! the peek worker's lifecycle.
mod common;
use common::*;
use packetide_engine::*;
use std::time::{Duration, Instant};

const T: Duration = Duration::from_secs(20);

fn run(worker: &std::path::Path, cap: &std::path::Path, dir: &std::path::Path) -> Engine {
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
                        e.tree(0, 24, 0, T).map(|t| t.provisional)
                    } else {
                        e.bytes(0, 24, T).map(|b| b.provisional)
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
fn a_peek_read_past_the_file_says_so() {
    let Some((worker, corpus)) = setup() else {
        return;
    };
    let dir = tmp("peekoff");
    let mut cfg = EngineConfig::new(worker, corpus.join("dhcp.pcap"), dir.clone());
    cfg.peek_distance = 0;
    cfg.start_paused = true;
    let e = Engine::start(cfg, || {}).unwrap();
    let err = e.tree(0, 1 << 30, 0, T).unwrap_err().to_string();
    assert!(!err.contains("Success"), "{err}");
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
    let crumb = std::fs::read(dir.join("worker.crumb")).unwrap();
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
