//! Exit gate: reopening a fully dissected large capture takes under 200 ms.
//! Opt-in: set `PACKETIDE_BIG_CAPTURE` to a multi-GB capture (and `PACKETIDE_WORKER`).
//! Run with `--release --nocapture` to see the timings.
use packetide_engine::*;
use std::path::PathBuf;
use std::time::{Duration, Instant};

#[test]
fn reopening_a_dissected_capture_is_instant() {
    let (Some(worker), Some(cap)) = (
        std::env::var_os("PACKETIDE_WORKER").map(PathBuf::from),
        std::env::var_os("PACKETIDE_BIG_CAPTURE").map(PathBuf::from),
    ) else {
        return;
    };
    let dir = std::env::temp_dir().join(format!("pi-engine-big-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);

    let t = Instant::now();
    let e = Engine::start(
        EngineConfig::new(worker.clone(), cap.clone(), dir.clone()),
        || {},
    )
    .unwrap();
    while e.state() == Pass1State::Running {
        assert!(t.elapsed() < Duration::from_secs(1800), "Pass 1 timed out");
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(e.state(), Pass1State::Done);
    let frames = e.rows();
    println!(
        "Pass 1: {frames} frames in {:.1} s",
        t.elapsed().as_secs_f64()
    );
    drop(e);

    // Reopen: rows must be available, and the first and last blocks readable, at once.
    let t = Instant::now();
    let e = Engine::start(EngineConfig::new(worker, cap, dir.clone()), || {}).unwrap();
    assert_eq!(e.state(), Pass1State::Done);
    assert_eq!(e.rows(), frames);
    let first = e.block(0).unwrap().unwrap();
    let last = e
        .block(((frames - 1) / BLOCK_ROWS as u64) as usize)
        .unwrap()
        .unwrap();
    let took = t.elapsed();
    println!(
        "reopen: {} ms ({} + {} rows read)",
        took.as_millis(),
        first.len(),
        last.len()
    );
    assert!(took < Duration::from_millis(200), "reopen took {took:?}");
    drop(e);
    let _ = std::fs::remove_dir_all(&dir);
}
