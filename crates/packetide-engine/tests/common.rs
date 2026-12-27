#![allow(dead_code)]
use packetide_engine::*;
use std::path::PathBuf;
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

/// The worker and Wireshark's test/captures folder, from PACKETIDE_WORKER and
/// PACKETIDE_CORPUS. Without them the test fails, so that a run that tested nothing can't
/// pass for one that did; PACKETIDE_SKIP_WORKER_TESTS=1 skips it instead.
pub fn setup() -> Option<(PathBuf, PathBuf)> {
    let w = std::env::var_os("PACKETIDE_WORKER").map(PathBuf::from);
    let c = std::env::var_os("PACKETIDE_CORPUS").map(PathBuf::from);
    match (w, c) {
        (Some(w), Some(c)) => Some((w, c)),
        _ => skip("PACKETIDE_WORKER and PACKETIDE_CORPUS aren't set"),
    }
}

pub fn skip<T>(why: &str) -> Option<T> {
    assert!(
        std::env::var_os("PACKETIDE_SKIP_WORKER_TESTS").is_some(),
        "{why}. Build the worker (worker/packetide-worker/build.sh) and set them, or set \
         PACKETIDE_SKIP_WORKER_TESTS=1 to leave these tests out."
    );
    eprintln!("skipped: {why}");
    None
}

/// The test build of the worker (`packetide-worker-test`, built next to the worker; it
/// alone has the crash switch), as [`setup`] finds the worker.
pub fn setup_test_worker() -> Option<(PathBuf, PathBuf)> {
    let (w, c) = setup()?;
    let name = if cfg!(windows) {
        "packetide-worker-test.exe"
    } else {
        "packetide-worker-test"
    };
    let t = w.with_file_name(name);
    if t.is_file() {
        return Some((t, c));
    }
    skip(&format!("{} doesn't exist", t.display()))
}

/// Pass 0 into `dir`, as the app runs it before reopening: the engine reuses sidecars
/// only when Pass 0's content hash backs them. A file Pass 0 refuses is left unindexed
/// (tests of files that aren't captures).
pub fn index(cap: &std::path::Path, dir: &std::path::Path) {
    let p = packetide_core::pass0::Pass0Progress::default();
    let _ = packetide_core::cache::open_or_scan_in(cap, dir, &p, None);
}

pub fn tmp(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("pi-engine-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// Removes a test's folder. On Windows that fails while a worker that was just stopped still
/// has its log open.
pub fn remove(dir: &std::path::Path) {
    let t = Instant::now();
    while dir.exists() && std::fs::remove_dir_all(dir).is_err() {
        assert!(
            t.elapsed() < Duration::from_secs(20),
            "{} can't be removed",
            dir.display()
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Wakes waiters whenever the engine calls back.
#[derive(Clone, Default)]
pub struct Waker(pub Arc<(Mutex<u64>, Condvar)>);

impl Waker {
    pub fn callback(&self) -> impl Fn() + Send + Sync + 'static {
        let w = self.0.clone();
        move || {
            *w.0.lock().unwrap() += 1;
            w.1.notify_all();
        }
    }
    pub fn wait_until(&self, what: &str, mut f: impl FnMut() -> bool) {
        let t = Instant::now();
        let mut g = self.0.0.lock().unwrap();
        while !f() {
            assert!(
                t.elapsed() < Duration::from_secs(60),
                "timed out waiting for {what}"
            );
            g = self
                .0
                .1
                .wait_timeout(g, Duration::from_millis(50))
                .unwrap()
                .0;
        }
    }
}

pub fn all_rows(e: &Engine) -> Vec<(String, String, String, String, bool, bool)> {
    let mut out = Vec::new();
    let mut b = 0;
    while let Some(block) = e.block(b).unwrap() {
        for i in 0..block.len() {
            let r = block.row(i).unwrap();
            out.push((
                r.src.into(),
                r.dst.into(),
                r.protocol.into(),
                r.info.into(),
                r.fg.is_some(),
                r.quarantined,
            ));
        }
        b += 1;
    }
    out
}

/// Runs `apply_filter` to completion: (matches, scanned_to, error).
pub fn run_filter(e: &Engine, expr: &str) -> (Vec<u64>, u64, Option<String>) {
    run_filter_at(e, expr, None)
}

/// As [`run_filter`], with `selected` as the packet `${field}` refers to.
pub fn run_filter_at(
    e: &Engine,
    expr: &str,
    selected: Option<u64>,
) -> (Vec<u64>, u64, Option<String>) {
    let w = Waker::default();
    let got = Arc::new(Mutex::new((Vec::new(), None)));
    let g2 = got.clone();
    let wk = w.callback();
    e.apply_filter(expr, 0, selected, move |ev| {
        {
            let mut g = g2.lock().unwrap();
            match ev {
                FilterEvent::Matches(f) => g.0.extend(f),
                FilterEvent::Progress { .. } => {}
                FilterEvent::Done {
                    scanned_to, error, ..
                } => g.1 = Some((scanned_to, error)),
            }
        }
        // Not under `got`'s lock: the waiter holds the waker's lock while it reads `got`.
        wk();
    });
    w.wait_until("filter", || got.lock().unwrap().1.is_some());
    let (m, done) = got.lock().unwrap().clone();
    let (scanned, err) = done.unwrap();
    (m, scanned, err)
}
