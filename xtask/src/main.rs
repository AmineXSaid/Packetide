//! `cargo xtask <task>`: developer tasks that need the built worker and tshark.

#[path = "../../crates/packetide-core/examples/gen_automotive/traffic.rs"]
mod automotive;
mod bench;
mod exports;
mod oracle;
mod stats;

use std::path::PathBuf;
use std::process::ExitCode;

const USAGE: &str = "\
usage: cargo xtask oracle [options]

Runs every capture in the corpus through the Packetide worker and through tshark 5.0.1,
and fails on any difference in columns (single pass), trees or display filters (tshark -2).

options:
  --corpus DIR    captures to check     (default: $PACKETIDE_CORPUS)
  --worker PATH   packetide-worker      (default: $PACKETIDE_WORKER)
  --tshark PATH   tshark of the same build (default: $PACKETIDE_TSHARK, else next to the worker)
  --only TEXT     only files whose name contains TEXT
  --profile DIR   add the files of this Wireshark profile (xtask/oracle-profile is one)
  --jobs N        files checked at once (default: number of CPUs)
  --report PATH   markdown report       (default: target/oracle/report.md)
  --no-tree       skip tree comparison
  --no-filters    skip filter comparison
  --no-exports    skip the comparison of exported files
  --wine          the worker is the Windows one, run by Wine: exports may differ as that makes them

usage: cargo xtask bench [options]

Times Packetide and tshark, in turns, on a generated capture of car network traffic.

options:
  --packets N     size of that capture  (default: 300000)
  --file PATH     measure this capture instead
  --rounds N      how often each runs   (default: 5)
  --worker PATH, --tshark PATH          as above; without a tshark only Packetide is timed";

fn main() -> ExitCode {
    if std::env::args().skip(1).any(|a| a == "-h" || a == "--help") {
        println!("{USAGE}");
        return ExitCode::SUCCESS;
    }
    let mut args = std::env::args().skip(1);
    match args.next().as_deref() {
        Some("oracle") => {
            let mut o = oracle::Options::default();
            let rest: Vec<String> = args.collect();
            let mut i = 0;
            let val = |i: &mut usize| -> Option<String> {
                *i += 1;
                rest.get(*i).cloned()
            };
            while i < rest.len() {
                let ok = match rest[i].as_str() {
                    "--corpus" => val(&mut i).map(|v| o.corpus = Some(PathBuf::from(v))),
                    "--worker" => val(&mut i).map(|v| o.worker = Some(PathBuf::from(v))),
                    "--tshark" => val(&mut i).map(|v| o.tshark = Some(PathBuf::from(v))),
                    "--profile" => val(&mut i).map(|v| o.profile = Some(PathBuf::from(v))),
                    "--only" => val(&mut i).map(|v| o.only = Some(v)),
                    "--report" => val(&mut i).map(|v| o.report = Some(PathBuf::from(v))),
                    "--jobs" => val(&mut i)
                        .and_then(|v| v.parse().ok())
                        .map(|n| o.jobs = Some(n)),
                    "--no-tree" => {
                        o.tree = false;
                        Some(())
                    }
                    "--no-filters" => {
                        o.filters = false;
                        Some(())
                    }
                    "--no-exports" => {
                        o.exports = false;
                        Some(())
                    }
                    "--wine" => {
                        o.wine = true;
                        Some(())
                    }
                    _ => None,
                };
                if ok.is_none() {
                    eprintln!("{USAGE}");
                    return ExitCode::from(2);
                }
                i += 1;
            }
            match oracle::run(o) {
                Ok(true) => ExitCode::SUCCESS,
                Ok(false) => ExitCode::FAILURE,
                Err(e) => {
                    eprintln!("oracle: {e}");
                    ExitCode::from(2)
                }
            }
        }
        Some("bench") => {
            let mut o = bench::Options::default();
            while let Some(a) = args.next() {
                let v = args.next();
                let mut ok = true;
                match (a.as_str(), v) {
                    ("--worker", Some(v)) => o.worker = Some(v.into()),
                    ("--tshark", Some(v)) => o.tshark = Some(v.into()),
                    ("--file", Some(v)) => o.file = Some(v.into()),
                    ("--packets", Some(v)) => {
                        v.parse().map_or_else(|_| ok = false, |n| o.packets = n)
                    }
                    ("--rounds", Some(v)) => {
                        v.parse().map_or_else(|_| ok = false, |n| o.rounds = n)
                    }
                    _ => ok = false,
                }
                if !ok {
                    eprintln!("{USAGE}");
                    return ExitCode::from(2);
                }
            }
            match bench::run(o) {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => {
                    eprintln!("bench: {e}");
                    ExitCode::from(2)
                }
            }
        }
        _ => {
            eprintln!("{USAGE}");
            ExitCode::from(2)
        }
    }
}
