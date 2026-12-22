//! `cargo xtask <task>`: developer tasks that need the built worker and tshark.

mod oracle;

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
  --no-filters    skip filter comparison";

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
        _ => {
            eprintln!("{USAGE}");
            ExitCode::from(2)
        }
    }
}
