//! Own test binary: the crash switch is an environment variable the worker inherits. Only
//! the test build of the worker has it.
mod common;
use common::*;
use packetide_engine::*;
use std::time::Duration;

#[test]
fn a_crashing_frame_is_quarantined_and_pass1_completes() {
    let Some((worker, corpus)) = setup_test_worker() else {
        return;
    };
    let cap = corpus.join("http-ooo.pcap");
    let dir = tmp("crash");
    let (worker2, cap2) = (worker.clone(), cap.clone());
    index(&cap, &dir);
    // SAFETY: set before any thread of this test binary spawns a process.
    unsafe { std::env::set_var("PACKETIDE_TEST_CRASH_FRAME", "5") };
    let w = Waker::default();
    let e = Engine::start(
        EngineConfig::new(worker.clone(), cap.clone(), dir.clone()),
        w.callback(),
    )
    .unwrap();
    w.wait_until("pass 1", || e.state() != Pass1State::Running);
    assert_eq!(e.state(), Pass1State::Done);
    assert_eq!(e.quarantined(), [4]);
    let rows = all_rows(&e);
    assert!(rows[4].5, "frame 5 is marked quarantined");
    assert_eq!(rows[4].3, "[Worker fault quarantined on frame #5]");
    assert!(rows.iter().enumerate().all(|(i, r)| i == 4 || !r.5));
    let t = e.tree(4, Some(0), 0, Duration::from_secs(20)).unwrap();
    assert_eq!(t.nodes.len(), 1);
    assert!(t.nodes[0].label.contains("skipped"));
    // Its bytes are still there to look at.
    let b = e.bytes(4, Some(0), Duration::from_secs(20)).unwrap();
    assert_eq!(b.sources.len(), 1);
    let p = packetide_core::pass0::Pass0Progress::default();
    let r = packetide_core::pass0::run(&cap2, &dir.join("raw"), &p).unwrap();
    let idx = packetide_core::frames::FrameIndex::open(&r.frames_idx_path).unwrap();
    let f = idx.get(4).unwrap();
    let at = f.packet_offset() as usize;
    let file = std::fs::read(&cap2).unwrap();
    assert_eq!(b.sources[0].data, file[at..at + f.cap_len as usize]);
    // Neighbours dissect normally after the restart.
    assert!(
        e.tree(5, Some(0), 0, Duration::from_secs(20))
            .unwrap()
            .nodes
            .len()
            > 2
    );
    drop(e);

    // The quarantine survives a reopen.
    unsafe { std::env::remove_var("PACKETIDE_TEST_CRASH_FRAME") };
    let e = Engine::start(EngineConfig::new(worker, cap, dir.clone()), || {}).unwrap();
    assert_eq!(e.quarantined(), [4]);
    assert_eq!(e.state(), Pass1State::Done);
    drop(e);
    let _ = std::fs::remove_dir_all(&dir);

    // A crash while dissecting rows again: by the time the caller hears of it the session
    // no longer counts as complete, and after the restart the other rows answer.
    unsafe { std::env::set_var("PACKETIDE_TEST_CRASH_VISIT", "7") };
    index(&cap2, &dir);
    let w = Waker::default();
    let e = Engine::start(EngineConfig::new(worker2, cap2, dir.clone()), w.callback()).unwrap();
    w.wait_until("pass 1", || e.session_done());
    let t = Duration::from_secs(20);
    assert!(e.final_rows(0, 64, t).is_err());
    w.wait_until("the rebuild", || e.session_done());
    let rows = e.final_rows(0, 64, t).unwrap().unwrap();
    assert_eq!(rows.len(), 16);
    assert!(
        rows.iter()
            .enumerate()
            .all(|(i, r)| r.is_none() == (i == 6))
    );
    unsafe { std::env::remove_var("PACKETIDE_TEST_CRASH_VISIT") };
    drop(e);
    let _ = std::fs::remove_dir_all(&dir);
}
