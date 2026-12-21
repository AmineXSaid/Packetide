//! Exit gate: reopening a fully dissected large capture takes under 200 ms.
//! Opt-in: set `PACKETIDE_BIG_CAPTURE` to a multi-GB capture (and `PACKETIDE_WORKER`).
//! Run with `--release --nocapture` to see the timings.
use packetide_engine::*;
use std::path::PathBuf;
use std::time::{Duration, Instant};

/// File offset of the last frame (for the peek worker), from a fresh Pass 0 index.
fn last_offset(cap: &std::path::Path, frames: u64) -> u64 {
    let dir = std::env::temp_dir().join(format!("pi-engine-big-idx-{}", std::process::id()));
    let p = packetide_core::pass0::Pass0Progress::default();
    packetide_core::pass0::run(cap, &dir, &p).unwrap();
    let idx = packetide_core::frames::FrameIndex::open(dir.join("frames.idx")).unwrap();
    let off = idx.get(frames - 1).unwrap().block_offset();
    let _ = std::fs::remove_dir_all(&dir);
    off
}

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

    let last_off = last_offset(&cap, frames);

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

    // Until the worker has rebuilt its session, a far tree comes from the peek worker
    // right away, and a filter follows the rebuild to the end of the file.
    let t = Instant::now();
    let tree = e.tree(frames - 1, last_off, 0, Duration::from_secs(60));
    let tree_took = t.elapsed();
    let tree = tree.unwrap();
    println!(
        "last frame's tree after reopen: {} ms (provisional: {})",
        tree_took.as_millis(),
        tree.provisional
    );
    assert!(
        tree_took < Duration::from_secs(2),
        "tree took {tree_took:?}"
    );
    let t = Instant::now();
    let (tx, rx) = std::sync::mpsc::channel();
    e.apply_filter("frame", 0, move |ev| {
        if let FilterEvent::Done {
            scanned_to,
            matched,
            ..
        } = ev
        {
            let _ = tx.send((scanned_to, matched));
        }
    });
    let (scanned, matched) = rx.recv_timeout(Duration::from_secs(1800)).unwrap();
    println!(
        "filter `frame` after reopen: {matched} of {scanned} in {:.1} s",
        t.elapsed().as_secs_f64()
    );
    assert_eq!((scanned, matched), (frames, frames));
    drop(e);
    let _ = std::fs::remove_dir_all(&dir);
}
