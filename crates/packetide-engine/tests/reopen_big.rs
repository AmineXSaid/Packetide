//! Exit gate: reopening a fully dissected large capture takes under 200 ms.
//! The M2 reopen gate, `#[ignore]`d: run it with `--ignored`, `PACKETIDE_BIG_CAPTURE` set to a
//! multi-GB capture and `PACKETIDE_WORKER` to the worker.
//! Run with `--release --nocapture` to see the timings.
use packetide_engine::*;
use std::path::PathBuf;
use std::time::{Duration, Instant};

/// File offset of the last frame (for the peek worker), from a fresh Pass 0 index.
/// Block offsets of the given 0-based frames, from Pass 0's index.
fn offsets(cap: &std::path::Path, frames: &[u64]) -> Vec<u64> {
    let dir = std::env::temp_dir().join(format!("pi-engine-big-idx-{}", std::process::id()));
    let p = packetide_core::pass0::Pass0Progress::default();
    packetide_core::pass0::run(cap, &dir, &p).unwrap();
    let idx = packetide_core::frames::FrameIndex::open(dir.join("frames.idx")).unwrap();
    let off = frames
        .iter()
        .map(|&f| idx.get(f).unwrap().block_offset())
        .collect();
    let _ = std::fs::remove_dir_all(&dir);
    off
}

/// The M2 reopen gate. Run on purpose, with a multi-GB capture:
/// `PACKETIDE_BIG_CAPTURE=... cargo test --release -p packetide-engine --test reopen_big -- --ignored`
#[test]
#[ignore = "needs PACKETIDE_BIG_CAPTURE (a multi-GB capture) and minutes of Pass 1"]
fn reopening_a_dissected_capture_is_instant() {
    let worker = PathBuf::from(std::env::var_os("PACKETIDE_WORKER").expect("set PACKETIDE_WORKER"));
    let cap = PathBuf::from(
        std::env::var_os("PACKETIDE_BIG_CAPTURE").expect("set PACKETIDE_BIG_CAPTURE"),
    );
    let root = std::env::temp_dir().join(format!("pi-engine-big-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    // As the app opens a file: Pass 0 into the capture's index folder, Pass 1 beside it.
    let dir = packetide_core::cache::index_dir_for(&root, &cap).unwrap();
    let p = packetide_core::pass0::Pass0Progress::default();
    let o = packetide_core::cache::open_or_scan(&cap, &root, &p).unwrap();
    assert!(!o.reused);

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
    let near = frames / 6; // ahead of the rebuild, but not far
    let offs = offsets(&cap, &[frames - 1, near]);
    let (last_off, near_off) = (offs[0], offs[1]);

    // Reopen, all of what the app does: the frame index reused by file stamp, the engine
    // started from its sidecars, and the first and last blocks of rows read.
    // The clock covers closing the finished capture too: nothing may wait for its worker.
    let t = Instant::now();
    drop(e);
    let p = packetide_core::pass0::Pass0Progress::default();
    let o = packetide_core::cache::open_or_scan(&cap, &root, &p).unwrap();
    assert!(o.reused, "the frame index was scanned again");
    assert_eq!(o.result.frames, frames);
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
        "close and reopen (frame index + engine + rows): {} ms ({} + {} rows read)",
        took.as_millis(),
        first.len(),
        last.len()
    );
    assert!(took < Duration::from_millis(200), "reopen took {took:?}");

    // Until the worker has rebuilt its session, a far tree comes from the peek worker
    // right away, and a filter follows the rebuild to the end of the file.
    let t = Instant::now();
    let tree = e.tree(frames - 1, Some(last_off), 0, Duration::from_secs(60));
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
    // A frame a sixth of the way in: the rebuild hasn't reached it yet either.
    let t = Instant::now();
    let tree = e
        .tree(near, Some(near_off), 0, Duration::from_secs(60))
        .unwrap();
    let took = t.elapsed();
    println!(
        "tree of frame {near} after reopen: {} ms (provisional: {})",
        took.as_millis(),
        tree.provisional
    );
    assert!(took < Duration::from_secs(2), "tree took {took:?}");
    assert!(tree.provisional);
    let t = Instant::now();
    let (tx, rx) = std::sync::mpsc::channel();
    e.apply_filter("frame", 0, None, move |ev| {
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
    let _ = std::fs::remove_dir_all(&root);
}
