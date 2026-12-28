//! Export: packets, text, objects and keys written to files, and captures merged. That the
//! files say what tshark's do is checked by `cargo xtask oracle`, over every test capture.
mod common;
use common::*;
use packetide_engine::*;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

fn open(worker: &Path, cap: &Path, dir: &Path) -> Engine {
    let w = Waker::default();
    let cfg = EngineConfig::new(worker.into(), cap.into(), dir.into());
    let e = Engine::start(cfg, w.callback()).unwrap();
    w.wait_until("the session", || e.session_done());
    e
}

/// Runs to the end: how much was written, or why not.
fn write(e: &Engine, path: &Path, what: ExportKind) -> Result<u64, String> {
    let w = Waker::default();
    let done = Arc::new(Mutex::new(None));
    let (d, wake) = (done.clone(), w.callback());
    let path = path.to_str().unwrap().to_string();
    e.export(Export { path, what }, move |ev| {
        if let StatsEvent::Done { matched, error, .. } = ev {
            *d.lock().unwrap() = Some(match error {
                Some(e) => Err(e),
                None => Ok(matched),
            });
            wake();
        }
    });
    w.wait_until("the file", || done.lock().unwrap().is_some());
    done.lock().unwrap().take().unwrap()
}

fn table(e: &Engine, what: Stats) -> Table {
    let w = Waker::default();
    let got = Arc::new(Mutex::new((None, false)));
    let (g, wake) = (got.clone(), w.callback());
    e.stats(what, false, move |ev| {
        let mut g = g.lock().unwrap();
        match ev {
            StatsEvent::Table(t) => g.0 = Some(t),
            StatsEvent::Done { error, .. } => {
                assert_eq!(error, None);
                g.1 = true;
            }
            _ => {}
        }
        drop(g);
        wake();
    });
    w.wait_until("the table", || got.lock().unwrap().1);
    got.lock().unwrap().0.take().unwrap()
}

fn packets(which: Packets, needed: bool) -> ExportKind {
    ExportKind::Packets {
        which,
        format: "pcapng".into(),
        compress: false,
        needed,
        keys: false,
    }
}

fn text(format: TextFormat, which: Packets) -> ExportKind {
    ExportKind::Text {
        which,
        format,
        summary: true,
        details: true,
        bytes: false,
        time: Clock::SinceStart,
        columns: vec![
            ("No.".into(), "%m".into()),
            ("Time".into(), "%t".into()),
            ("Say \"hi\"".into(), "%Cus:ip.proto:0:R".into()),
            ("Info".into(), "%i".into()),
        ],
    }
}

fn runs(runs: &[(u32, u32)]) -> Packets {
    Packets {
        runs: runs.to_vec(),
        ..Default::default()
    }
}

/// The packets' source, destination, protocol and info in a capture.
fn rows(worker: &Path, cap: &Path, name: &str) -> Vec<(String, String)> {
    let dir = tmp(name);
    let e = open(worker, cap, &dir);
    let rows = all_rows(&e).into_iter().map(|r| (r.2, r.3)).collect();
    drop(e);
    remove(&dir);
    rows
}

#[test]
fn packets_picked_are_written() {
    let Some((worker, corpus)) = setup() else {
        return;
    };
    let dir = tmp("export-packets");
    let e = open(&worker, &corpus.join("http-brotli.pcapng"), &dir);
    let all = e.rows() as u32;
    let out = dir.join("ä b.pcapng");
    assert_eq!(
        write(&e, &out, packets(Packets::default(), false)),
        Ok(all.into())
    );
    assert_eq!(rows(&worker, &out, "export-1").len() as u32, all);

    // Numbers past the end and in any order.
    let some = runs(&[(4, 5), (1, 2), (2, 2), (all, u32::MAX)]);
    assert_eq!(write(&e, &out, packets(some, false)), Ok(5));

    // Displayed, marked, both.
    let (found, ..) = run_filter(&e, "http");
    let first = found[0];
    e.mark(MarkKind::Mark, true, &[(0, first)]);
    let mut which = Packets {
        displayed: true,
        ..Default::default()
    };
    let n = found.len() as u64;
    assert_eq!(write(&e, &out, packets(which.clone(), false)), Ok(n));
    which.marked = true;
    assert_eq!(write(&e, &out, packets(which.clone(), false)), Ok(1));
    which.displayed = false;
    assert_eq!(write(&e, &out, packets(which, false)), Ok(first + 1));

    // Formats.
    let formats = table(&e, Stats::Formats).rows;
    let names: Vec<_> = formats.iter().map(|r| r.filter.as_str()).collect();
    assert_eq!(names[0], "pcapng");
    assert!(names.contains(&"pcap"), "{names:?}");
    let gz = dir.join("a.pcapng.gz");
    let what = ExportKind::Packets {
        which: Packets::default(),
        format: "pcapng".into(),
        compress: true,
        needed: false,
        keys: false,
    };
    assert_eq!(write(&e, &gz, what), Ok(all.into()));
    assert_eq!(std::fs::read(&gz).unwrap()[..2], [0x1f, 0x8b]);
    drop(e);
    remove(&dir);
}

/// With the packets a message is put together from, it reads as before.
#[test]
fn packets_that_others_need_come_along() {
    let Some((worker, corpus)) = setup() else {
        return;
    };
    let dir = tmp("export-needed");
    let e = open(&worker, &corpus.join("http-ooo.pcap"), &dir);
    let (found, ..) = run_filter(&e, "http");
    let which = Packets {
        displayed: true,
        ..Default::default()
    };
    let out = dir.join("out.pcapng");
    let n = write(&e, &out, packets(which.clone(), false)).unwrap();
    assert_eq!(n, found.len() as u64);
    let puts = |cap: &Path, name| {
        let r = rows(&worker, cap, name);
        let http = |r: &&(String, String)| r.0 == "HTTP" && r.1.contains("PUT /");
        r.iter().filter(http).count()
    };
    let before = puts(&corpus.join("http-ooo.pcap"), "export-3");
    let alone = puts(&out, "export-4");
    let with = write(&e, &out, packets(which, true)).unwrap();
    assert!(with > n, "{with} {n}");
    assert!(alone < before, "{alone} {before}");
    assert_eq!(puts(&out, "export-5"), before);
    drop(e);
    remove(&dir);
}

/// What can't be written says why, and leaves what is there alone.
#[test]
fn a_file_is_whole_or_untouched() {
    let Some((worker, corpus)) = setup() else {
        return;
    };
    let dir = tmp("export-bad");
    let cap = dir.join("own.pcapng");
    std::fs::copy(corpus.join("http-brotli.pcapng"), &cap).unwrap();
    let before = std::fs::read(&cap).unwrap();
    let e = open(&worker, &cap, &dir.join("cache"));
    let all = || packets(Packets::default(), false);
    let why = write(&e, &cap, all()).unwrap_err();
    assert!(why.contains("open"), "{why}");
    assert_eq!(std::fs::read(&cap).unwrap(), before);
    assert!(write(&e, &dir.join("no/such/folder.pcap"), all()).is_err());
    let odd = ExportKind::Packets {
        which: Packets::default(),
        format: "nonsense".into(),
        compress: false,
        needed: false,
        keys: false,
    };
    assert!(write(&e, &dir.join("x"), odd).is_err());
    let keys = write(&e, &dir.join("keys.log"), ExportKind::Keys);
    assert!(keys.unwrap_err().contains("No TLS keys"));
    let left = std::fs::read_dir(&dir).unwrap();
    let left: Vec<_> = left.map(|f| f.unwrap().file_name()).collect();
    assert_eq!(left.len(), 2, "{left:?}");

    // A second file under the same name replaces the first.
    let out = dir.join("out.pcapng");
    std::fs::write(&out, "old").unwrap();
    assert!(write(&e, &out, all()).unwrap() > 0);
    assert_ne!(std::fs::read(&out).unwrap(), b"old");
    drop(e);
    remove(&dir);
}

#[test]
fn text_has_the_columns_asked_for() {
    let Some((worker, corpus)) = setup() else {
        return;
    };
    let dir = tmp("export-text");
    let e = open(&worker, &corpus.join("http-brotli.pcapng"), &dir);
    let read = |format, name: &str| {
        let out = dir.join(name);
        assert_eq!(write(&e, &out, text(format, runs(&[(2, 3)]))), Ok(2));
        std::fs::read_to_string(&out).unwrap()
    };
    let csv = read(TextFormat::Csv, "a.csv");
    let lines: Vec<_> = csv.trim_start_matches('\u{feff}').lines().collect();
    assert_eq!(lines[0], r#""No.","Time","Say ""hi""","Info""#);
    assert!(lines[1].starts_with(r#""2","0."#), "{csv}");
    assert!(lines[1].contains(r#","TCP",""#), "{csv}");
    assert_eq!(lines.len(), 3);

    let plain = read(TextFormat::Plain, "a.txt");
    assert!(plain.starts_with("No."), "{plain}");
    assert_eq!(plain.matches("\nFrame ").count(), 2, "{plain}");
    let json = read(TextFormat::Json, "a.json");
    assert!(json.starts_with('[') && json.trim_end().ends_with(']'));
    assert_eq!(json.matches("\"frame.number\"").count(), 2);
    let pdml = read(TextFormat::Pdml, "a.pdml");
    assert_eq!(pdml.matches("<packet>").count(), 2);
    assert!(pdml.trim_end().ends_with("</pdml>"));
    let psml = read(TextFormat::Psml, "a.psml");
    assert!(
        psml.contains("<section>Say &quot;hi&quot;</section>"),
        "{psml}"
    );
    let c = read(TextFormat::CArrays, "a.c");
    assert!(c.contains("char pkt2") || c.contains("pkt2_1"), "{c}");
    let lines = read(TextFormat::JsonLines, "a.jsonl");
    assert_eq!(lines.lines().count(), 4); // an index line before each

    // What it does to the columns is gone again: filters and the list still work.
    let (found, _, error) = run_filter(&e, "_ws.col.info contains \"HTTP\"");
    assert!(error.is_none() && !found.is_empty());
    drop(e);
    remove(&dir);
}

#[test]
fn objects_and_keys_are_written() {
    let Some((worker, corpus)) = setup() else {
        return;
    };
    let dir = tmp("export-objects");
    let e = open(&worker, &corpus.join("http-brotli.pcapng"), &dir);
    let all = |folder| ExportKind::Objects {
        displayed: false,
        rows: vec![],
        folder,
    };
    let out = dir.join("out");
    std::fs::create_dir(&out).unwrap();
    let why = write(&e, &out, all(true)).unwrap_err();
    assert!(why.contains("listed"), "{why}");
    let t = table(&e, Stats::Objects);
    assert!(!t.rows.is_empty());
    let n = t.rows.len();
    assert_eq!(write(&e, &out, all(true)), Ok(n as u64));
    // Again: the first ones stay.
    assert_eq!(write(&e, &out, all(true)), Ok(n as u64));
    assert_eq!(std::fs::read_dir(&out).unwrap().count(), 2 * n);
    let one = dir.join("one");
    let what = ExportKind::Objects {
        displayed: false,
        rows: vec![0],
        folder: false,
    };
    assert_eq!(write(&e, &one, what), Ok(1));
    let Cell::Whole(size) = t.rows[0].cells[4] else {
        panic!("{:?}", t.rows[0]);
    };
    assert_eq!(std::fs::metadata(&one).unwrap().len(), size);
    let far = ExportKind::Objects {
        displayed: false,
        rows: vec![n as u32 - 1, n as u32, 7000],
        folder: true,
    };
    // Rows that aren't there are passed over.
    assert_eq!(write(&e, &out, far), Ok(1));
    drop(e);

    // A capture with its keys inside: they come out, and go into another file.
    let e = open(&worker, &corpus.join("tls12-dsb.pcapng"), &dir);
    let keys = dir.join("keys.log");
    let n = write(&e, &keys, ExportKind::Keys).unwrap();
    let log = std::fs::read_to_string(&keys).unwrap();
    assert!(n > 0 && log.lines().count() as u64 == n);
    assert!(log.starts_with("CLIENT_RANDOM "), "{log}");
    let with = dir.join("with.pcapng");
    let what = ExportKind::Packets {
        which: Packets::default(),
        format: "pcapng".into(),
        compress: false,
        needed: false,
        keys: true,
    };
    write(&e, &with, what).unwrap();
    let bytes = std::fs::read(&with).unwrap();
    let line = log.lines().next().unwrap().as_bytes();
    assert!(bytes.windows(line.len()).any(|w| w == line));
    drop(e);
    remove(&dir);
}

#[test]
fn an_export_can_be_stopped() {
    let Some((worker, corpus)) = setup() else {
        return;
    };
    let dir = tmp("export-stop");
    // Long enough to be stopped on the way.
    let mut from = vec![corpus.join("http-brotli.pcapng")];
    let big = dir.join("big.pcapng");
    for i in 0..9 {
        let next = dir.join(format!("{i}.pcapng"));
        let twice = [from.last().unwrap().clone(), from.last().unwrap().clone()];
        merge(&worker, &next, &twice, true).unwrap();
        from.push(next);
    }
    std::fs::rename(from.last().unwrap(), &big).unwrap();
    let e = open(&worker, &big, &dir.join("cache"));
    let w = Waker::default();
    let done = Arc::new(Mutex::new(None));
    let (d, wake) = (done.clone(), w.callback());
    let out = dir.join("out.json");
    let export = Export {
        path: out.to_str().unwrap().into(),
        what: text(TextFormat::Json, Packets::default()),
    };
    let req = e.export(export, move |ev| {
        if let StatsEvent::Done { cancelled, .. } = ev {
            *d.lock().unwrap() = Some(cancelled);
            wake();
        }
    });
    e.cancel_filter(req);
    w.wait_until("the end", || done.lock().unwrap().is_some());
    assert_eq!(*done.lock().unwrap(), Some(true));
    let parts = |p: PathBuf| p.to_string_lossy().contains("out.json");
    let left = std::fs::read_dir(&dir).unwrap();
    assert!(!left.map(|f| f.unwrap().path()).any(parts));
    drop(e);
    remove(&dir);
}

#[test]
fn captures_are_merged() {
    let Some((worker, corpus)) = setup() else {
        return;
    };
    let dir = tmp("export-merge");
    let (a, b) = (corpus.join("dhcp.pcap"), corpus.join("http-brotli.pcapng"));
    let out = dir.join("both.pcapng");
    let count = |p: &Path, name: &str| rows(&worker, p, name).len();
    merge(&worker, &out, &[b.clone(), a.clone()], false).unwrap();
    let all = rows(&worker, &out, "merge-1");
    assert_eq!(all.len(), count(&a, "merge-2") + count(&b, "merge-3"));
    assert_eq!(all[0].0, "DHCP"); // the older capture's
    merge(&worker, &out, &[b.clone(), a.clone()], true).unwrap();
    assert_ne!(rows(&worker, &out, "merge-4")[0].0, "DHCP");
    assert!(merge(&worker, &a, &[a.clone(), b.clone()], true).is_err());
    let e = merge(&worker, &out, &[a, dir.join("none.pcap")], false);
    let e = e.unwrap_err().to_string();
    assert!(e.contains("none.pcap"), "{e}");
    remove(&dir);
}
