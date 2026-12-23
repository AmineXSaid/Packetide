//! How long Packetide and tshark take to load the same capture.
//!
//! The programs take turns, round after round, because a computer isn't equally fast from one
//! minute to the next. The best time of each says the most: everything else only adds to it.

use std::io;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use packetide_engine::{Engine, EngineConfig, Pass1State};

use crate::automotive;

pub struct Options {
    pub worker: Option<PathBuf>,
    pub tshark: Option<PathBuf>,
    /// Measured instead of the generated capture.
    pub file: Option<PathBuf>,
    pub packets: u64,
    pub rounds: usize,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            worker: None,
            tshark: None,
            file: None,
            packets: 300_000,
            rounds: 5,
        }
    }
}

/// Seconds to dissect every packet, to have the index and colors too, and memory then.
fn packetide(worker: &Path, file: &Path, prefs: &[String]) -> io::Result<(f64, f64, u64)> {
    static RUN: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let n = RUN.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    // A new cache each time: a capture opened again needs no analysis.
    let dir = std::env::temp_dir().join(format!("packetide-bench-{}-{n}", std::process::id()));
    let mut cfg = EngineConfig::new(worker.into(), file.into(), dir.clone());
    cfg.prefs = prefs.to_vec();
    let t = Instant::now();
    let wait = || std::thread::sleep(Duration::from_millis(2));
    let e = Engine::start(cfg, || {})?;
    while e.state() == Pass1State::Running {
        wait();
    }
    let analysis = t.elapsed().as_secs_f64();
    let why = match e.state() {
        Pass1State::Failed(why) => Some(why),
        _ => None,
    };
    while why.is_none() && !(e.marked() && e.indexing().is_none()) {
        wait();
    }
    let ready = t.elapsed().as_secs_f64();
    let memory = e.memory_used().unwrap_or(0);
    drop(e);
    let _ = std::fs::remove_dir_all(&dir);
    match why {
        Some(why) => Err(io::Error::other(why)),
        None => Ok((analysis, ready, memory)),
    }
}

/// tshark printing the packet list, which needs no protocol tree: Wireshark's load and the text.
fn tshark(tshark: &Path, file: &Path, prefs: &[String]) -> io::Result<f64> {
    let t = Instant::now();
    let status = Command::new(tshark)
        .args(prefs.iter().flat_map(|p| ["-o", p.as_str()]))
        .arg("-r")
        .arg(file)
        .env("WIRESHARK_RUN_FROM_BUILD_DIRECTORY", "1")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()?;
    if !status.success() {
        return Err(io::Error::other(format!("tshark: {status}")));
    }
    Ok(t.elapsed().as_secs_f64())
}

fn best_and_middle(mut v: Vec<f64>) -> (f64, f64) {
    v.sort_by(f64::total_cmp);
    (v[0], v[v.len() / 2])
}

pub fn run(o: Options) -> io::Result<()> {
    let env =
        |given: Option<PathBuf>, var: &str| given.or_else(|| std::env::var_os(var).map(Into::into));
    let worker = env(o.worker, "PACKETIDE_WORKER")
        .or_else(packetide_engine::find_worker)
        .ok_or_else(|| io::Error::other("no worker: --worker or PACKETIDE_WORKER"))?;
    let ts = env(o.tshark, "PACKETIDE_TSHARK");
    let made = std::env::temp_dir().join(format!("packetide-bench-{}.pcap", std::process::id()));
    let (file, settings) = match &o.file {
        Some(f) => (f.clone(), vec![("your settings", vec![])]),
        None => {
            let w = io::BufWriter::new(std::fs::File::create(&made)?);
            automotive::write(w, o.packets)?;
            let someip = vec![automotive::SOMEIP_PORT.to_string()];
            let all = vec![("SOME/IP not set up", vec![]), ("SOME/IP set up", someip)];
            (made.clone(), all)
        }
    };
    // Every program finds the file in the system's cache.
    io::copy(&mut std::fs::File::open(&file)?, &mut io::sink())?;
    let result = (|| {
        for (name, prefs) in &settings {
            let (mut first, mut ready, mut theirs) = (Vec::new(), Vec::new(), Vec::new());
            let mut memory = 0;
            for _ in 0..o.rounds.max(1) {
                let (a, r, m) = packetide(&worker, &file, prefs)?;
                first.push(a);
                ready.push(r);
                memory = memory.max(m);
                if let Some(ts) = &ts {
                    theirs.push(tshark(ts, &file, prefs)?);
                }
            }
            println!("{name}, {} rounds: best, middle", first.len());
            let line = |what: &str, v: Vec<f64>| {
                let (best, middle) = best_and_middle(v);
                println!("  {what:<34}{best:>8.2} s{middle:>8.2} s");
            };
            line("Packetide, packets analyzed", first);
            line("Packetide, index and colors too", ready);
            if !theirs.is_empty() {
                line("tshark, packet list", theirs);
            }
            println!("  Packetide's worker uses {} MB", memory >> 20);
        }
        Ok(())
    })();
    let _ = std::fs::remove_file(&made);
    result
}
