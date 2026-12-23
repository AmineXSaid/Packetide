//! Bounded-RAM mode: what it leaves out, and when a session turns to it.
mod common;
use common::*;
use packetide_engine::*;
use std::path::{Path, PathBuf};
use std::time::Duration;

const T: Duration = Duration::from_secs(20);

/// `n` packets of a TCP connection with `data` bytes each, and the 11th sent twice.
fn stream(path: &Path, n: u32, data: usize) -> PathBuf {
    let mut f = Vec::new();
    f.extend(0xA1B2_C3D4u32.to_le_bytes());
    f.extend([
        2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF, 0, 0, 1, 0, 0, 0,
    ]);
    let (mut seq, mut us) = (1u32, 0u32);
    let mut packet = |seq: u32, data: usize| {
        let mut p = vec![2, 0, 0, 0, 0, 1, 2, 0, 0, 0, 0, 2, 8, 0, 0x45, 0];
        p.extend((40 + data as u16).to_be_bytes());
        p.extend([0, 0, 0x40, 0, 64, 6, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2]);
        p.extend([0x9C, 0x40, 0x23, 0x28]); // 40000 -> 9000
        p.extend(seq.to_be_bytes());
        p.extend([0, 0, 0, 1, 0x50, 0x18, 0xFF, 0xFF, 0, 0, 0, 0]);
        p.extend(vec![0xA5; data]);
        us += 1000;
        for v in [
            us / 1_000_000,
            us % 1_000_000,
            p.len() as u32,
            p.len() as u32,
        ] {
            f.extend(v.to_le_bytes());
        }
        f.extend(p);
    };
    for i in 0..n {
        packet(seq, data);
        if i == 10 {
            packet(seq, data);
        }
        seq += data as u32;
    }
    std::fs::write(path, f).unwrap();
    path.to_path_buf()
}

fn open(cfg: EngineConfig) -> (Engine, Waker) {
    let w = Waker::default();
    (Engine::start(cfg, w.callback()).unwrap(), w)
}

fn finish(e: &Engine, w: &Waker, bounded: bool) {
    w.wait_until("the analysis", || {
        e.bounded() == bounded && e.session_done() && e.indexing().is_none()
    });
}

const AGAIN: &str = "tcp.analysis.retransmission";

#[test]
fn bounded_leaves_out_sequence_analysis_and_nothing_else() {
    let Some((worker, _)) = setup() else {
        return;
    };
    let dir = tmp("bounded");
    let cap = stream(&dir.join("s.pcap"), 50, 100);
    let cache = dir.join("c");
    index(&cap, &cache);
    let mut cfg = EngineConfig::new(worker, cap, cache);
    let (e, w) = open(cfg.clone());
    finish(&e, &w, false);
    assert_eq!(run_filter(&e, AGAIN).0, [11]);
    assert_eq!(run_filter(&e, "tcp.stream == 0").0.len(), 51);

    // Changed while it's open: the analysis starts over.
    let epoch = e.epoch();
    e.set_memory(MemoryMode::Bounded);
    finish(&e, &w, true);
    assert_ne!(e.epoch(), epoch);
    assert_eq!((e.state(), e.rows()), (Pass1State::Done, 51));
    assert_eq!(all_rows(&e).len(), 51);
    assert_eq!(run_filter(&e, AGAIN).0, []);
    assert_eq!(run_filter(&e, "tcp.stream == 0").0.len(), 51);
    assert!(e.tree(3, Some(0), 0, T).unwrap().nodes.len() > 3);
    drop(e);

    // It opens the way it was last analyzed, at once ...
    let (e, w) = open(cfg.clone());
    assert_eq!(
        (e.bounded(), e.state(), e.rows()),
        (true, Pass1State::Done, 51)
    );
    finish(&e, &w, true);
    drop(e);
    // ... unless told otherwise.
    cfg.memory = MemoryMode::Full;
    let (e, w) = open(cfg);
    finish(&e, &w, false);
    assert_eq!(run_filter(&e, AGAIN).0, [11]);
    drop(e);
    remove(&dir);
}

/// What the worker takes before it has read a packet, roughly.
fn own_memory(worker: &Path, dir: &Path) -> u64 {
    let (e, w) = open(EngineConfig::new(
        worker.into(),
        stream(&dir.join("small.pcap"), 1000, 0),
        dir.join("small"),
    ));
    finish(&e, &w, false);
    e.memory_used().unwrap()
}

#[test]
fn running_out_of_memory_turns_to_bounded_then_ends_early() {
    let Some((worker, _)) = setup() else {
        return;
    };
    let dir = tmp("memory");
    let cap = stream(&dir.join("s.pcap"), 400_000, 0);
    let own = own_memory(&worker, &dir);
    let cache = dir.join("c");
    index(&cap, &cache);
    let mut cfg = EngineConfig::new(worker, cap, cache);
    // An eighth of the limit is kept free. Room for the bounded analysis, not for the full one.
    cfg.memory_limit = Some((own + (180 << 20)) / 7 * 8);
    let (e, w) = open(cfg.clone());
    w.wait_until("a forecast", || e.memory_forecast().is_some());
    let f = e.memory_forecast().unwrap();
    assert!(f.needed > f.room, "{f:?}");
    finish(&e, &w, true);
    assert_eq!((e.state(), e.rows()), (Pass1State::Done, 400_001));
    assert!(e.ran_out_of_memory());
    drop(e);

    // Not even room for that: what fits stays usable.
    cfg.memory = MemoryMode::Bounded;
    cfg.memory_limit = Some((own + (30 << 20)) / 7 * 8);
    cfg.cache_dir = dir.join("c2");
    index(&cfg.capture, &cfg.cache_dir);
    let (e, w) = open(cfg);
    w.wait_until("the end", || {
        e.session_done() && e.state() != Pass1State::Running
    });
    let Pass1State::Failed(why) = e.state() else {
        panic!("{:?}", e.state());
    };
    assert!(why.contains("ran out of memory"), "{why}");
    let rows = e.rows();
    assert!(rows > 1000 && rows < 400_001, "{rows}");
    assert_eq!(all_rows(&e).len() as u64, rows);
    assert!(!e.tree(rows - 1, Some(0), 0, T).unwrap().provisional);
    assert_eq!(run_filter(&e, "tcp").0.len() as u64, rows);
    drop(e);
    remove(&dir);
}
