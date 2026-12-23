//! Own test binary: the crash switch is an environment variable the worker inherits.
mod common;
use common::*;
use packetide_engine::*;

#[test]
fn a_crash_while_indexing_skips_the_packet_and_loses_nothing_else() {
    let Some((worker, corpus)) = setup_test_worker() else {
        return;
    };
    let cap = corpus.join("http-ooo.pcap");
    let dir = tmp("index-crash");
    // SAFETY: set before any thread of this test binary spawns a process.
    unsafe { std::env::set_var("PACKETIDE_TEST_CRASH_INDEX", "7") };
    let w = Waker::default();
    let e = Engine::start(EngineConfig::new(worker, cap, dir.clone()), w.callback()).unwrap();
    w.wait_until("the index", || {
        e.session_done() && e.indexing().is_none() && !e.quarantined().is_empty()
    });
    assert_eq!(e.state(), Pass1State::Done);
    assert_eq!(e.quarantined(), [6]);
    // Its row stays as Pass 1 made it; filters leave it out, as they do after any crash.
    assert_eq!(all_rows(&e)[6].2, "HTTP");
    assert_eq!(run_filter(&e, "http").0, [3, 9, 10, 13]);
    drop(e);
    remove(&dir);
}
