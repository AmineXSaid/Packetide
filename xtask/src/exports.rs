//! Exports, compared with the files `tshark` writes.

use std::collections::BTreeMap;
use std::io;
use std::path::Path;
use std::sync::mpsc;
use std::time::Duration;

use packetide_engine::{Clock, Engine, Export, ExportKind, Packets, Stats, StatsEvent, TextFormat};

/// The text of larger captures is compared up to here.
const TEXT_PACKETS: u32 = 1500;

fn finish(
    start: impl FnOnce(mpsc::Sender<StatsEvent>),
    what: &str,
) -> io::Result<Result<u64, String>> {
    let (tx, rx) = mpsc::channel();
    start(tx);
    loop {
        let ev = rx.recv_timeout(Duration::from_secs(300));
        match ev.map_err(|e| io::Error::other(format!("{what}: {e}")))? {
            StatsEvent::Done { error: Some(e), .. } => return Ok(Err(e)),
            StatsEvent::Done { matched, .. } => return Ok(Ok(matched)),
            _ => {}
        }
    }
}

fn write(engine: &Engine, path: &Path, what: ExportKind) -> io::Result<Result<u64, String>> {
    let name = format!("writing {}", path.display());
    let path = path.to_string_lossy().into_owned();
    let start = |tx: mpsc::Sender<StatsEvent>| {
        engine.export(Export { path, what }, move |ev| {
            let _ = tx.send(ev);
        });
    };
    finish(start, &name)
}

/// The blocks of a pcapng file, without its header (what wrote it) and its counters, which only
/// a capture in progress has. Interfaces, names and keys come last: tshark writes them once it
/// has read them, the app has read them all.
fn blocks(file: &[u8]) -> Vec<&[u8]> {
    let (mut all, mut last) = (Vec::new(), Vec::new());
    let mut at = 0;
    let word = |at: usize| {
        let w = file.get(at..at + 4)?;
        Some(u32::from_le_bytes(w.try_into().ok()?))
    };
    while let (Some(kind), Some(len)) = (word(at), word(at + 4)) {
        let end = at + (len as usize).max(12);
        let block = &file[at..end.min(file.len())];
        match kind {
            0x0A0D_0D0A | 5 => {}
            // (Processes, as macOS and as Wireshark write them, too.)
            1 | 4 | 10 | 0x8000_0001 | 0x0BAD => last.push(block),
            _ => all.push(block),
        }
        at = end;
    }
    last.sort();
    all.extend(last);
    all
}

fn hex(b: &[u8]) -> String {
    b.iter().take(60).map(|b| format!("{b:02x}")).collect()
}

fn lines(s: &str) -> Vec<&str> {
    let of = s.lines().map(str::trim_end);
    of.filter(|l| {
        !l.is_empty()
            && !l.starts_with("<!-- ")
            && !l.starts_with("<pdml ")
            && !l.starts_with("<psml ")
    })
    .collect()
}

fn difference(what: &str, ours: &str, theirs: &str) -> Option<String> {
    let (ours, theirs) = (lines(ours), lines(theirs));
    if ours == theirs {
        return None;
    }
    let at = (0..ours.len().max(theirs.len())).find(|i| ours.get(*i) != theirs.get(*i))?;
    let cut = |l: Option<&&str>| -> String {
        l.map_or("nothing".into(), |l| l.chars().take(300).collect())
    };
    Some(format!(
        "{what}, line {at}: `{}`, tshark `{}`",
        cut(ours.get(at)),
        cut(theirs.get(at))
    ))
}

/// The files in a folder: what is in each, by its name.
fn files(dir: &Path) -> io::Result<BTreeMap<String, Vec<u8>>> {
    let mut all = BTreeMap::new();
    if dir.is_dir() {
        for f in std::fs::read_dir(dir)? {
            let f = f?;
            let name = f.file_name().to_string_lossy().into_owned();
            all.insert(name, std::fs::read(f.path())?);
        }
    }
    Ok(all)
}

/// The day isn't in the file: Wireshark takes today's, whenever that is.
const DATED_NOW: &str = "canlogger-cl2000.txt";

/// Writes every kind of file. `run` runs tshark with these arguments more; `dir` is empty.
/// Not `same_again`: a packet's details change with every look at it, in Wireshark too.
/// `wine`: the worker is the Windows one, tshark isn't. Wine writes UTC as `-0000`, and a
/// transferred file called `/` is `\` there.
#[allow(clippy::too_many_arguments)]
pub fn check(
    engine: &Engine,
    dir: &Path,
    packets: u64,
    file: &str,
    same_again: bool,
    wine: bool,
    checked: &mut usize,
    run: impl Fn(&[String]) -> io::Result<String>,
) -> io::Result<Vec<String>> {
    let mut bad = Vec::new();
    std::fs::create_dir_all(dir)?;
    if packets == 0 {
        return Ok(bad);
    }
    let args = |a: &[&str]| -> Vec<String> { a.iter().map(|a| a.to_string()).collect() };
    let at = |name: &str| dir.join(name);
    let path = |name: &str| dir.join(name).to_string_lossy().into_owned();

    // The packets themselves.
    let whole = ExportKind::Packets {
        which: Packets::default(),
        format: "pcapng".into(),
        compress: false,
        needed: false,
        keys: false,
    };
    // A capture that pcapng can't have packets of: refused by both.
    let _ = run(&args(&["-F", "pcapng", "-w", &path("theirs.pcapng")]));
    match write(engine, &at("ours.pcapng"), whole)? {
        Ok(n) if n != packets => bad.push(format!("{n} of {packets} packets were written")),
        Ok(_) => {
            let (ours, theirs) = (
                std::fs::read(at("ours.pcapng"))?,
                std::fs::read(at("theirs.pcapng"))?,
            );
            let (ours, mut theirs) = (blocks(&ours), blocks(&theirs));
            // For a format that says what its interfaces are after they were needed, tshark makes
            // one up; its packets are that one's then.
            let interfaces = |b: &[&[u8]]| b.iter().filter(|b| b[0] == 1).count();
            // (One without options counts microseconds, so its packets' times look different.)
            let mut other_clock = file == DATED_NOW;
            if interfaces(&theirs) == interfaces(&ours) + 1 {
                let made_up = |b: &&[u8]| b[0] == 1 && matches!(b.len(), 20 | 32);
                if let Some(i) = theirs.iter().position(made_up) {
                    other_clock |= theirs.remove(i).len() == 20;
                }
            }
            let blank = |b: &[u8]| {
                let mut b = b.to_vec();
                if other_clock && b[0] == 6 {
                    b[12..20].fill(0);
                }
                b
            };
            let ours: Vec<_> = ours.into_iter().map(blank).collect();
            let theirs: Vec<_> = theirs.into_iter().map(blank).collect();
            let differs =
                (0..ours.len().max(theirs.len())).find(|i| ours.get(*i) != theirs.get(*i));
            if let Some(i) = differs {
                bad.push(format!(
                    "packets, block {i} of {} (tshark {}): `{}`, tshark `{}`",
                    ours.len(),
                    theirs.len(),
                    hex(ours.get(i).map_or(&[], |b| b)),
                    hex(theirs.get(i).map_or(&[], |b| b))
                ));
            }
        }
        // tshark's file has nothing either then.
        Err(e) => {
            let theirs = std::fs::read(at("theirs.pcapng")).unwrap_or_default();
            if !blocks(&theirs).is_empty() {
                bad.push(format!("packets: {e}"));
            }
        }
    }
    *checked += 1;

    // Text.
    let first = Packets {
        runs: vec![(1, TEXT_PACKETS)],
        ..Default::default()
    };
    let columns = [
        ("No.", "%m"),
        ("Time", "%t"),
        ("Source", "%s"),
        ("Destination", "%d"),
        ("Protocol", "%p"),
        ("Length", "%L"),
        ("Info", "%i"),
    ];
    let columns: Vec<_> = columns.map(|(t, f)| (t.to_string(), f.to_string())).into();
    let until = format!("frame.number <= {TEXT_PACKETS}");
    for (name, format, details, bytes, how) in [
        ("psml", TextFormat::Psml, false, false, &["-T", "psml"][..]),
        ("pdml", TextFormat::Pdml, false, false, &["-T", "pdml"]),
        ("json", TextFormat::Json, false, false, &["-T", "json"]),
        (
            "json with bytes",
            TextFormat::Json,
            false,
            true,
            &["-T", "json", "-x"],
        ),
        (
            "json lines",
            TextFormat::JsonLines,
            false,
            false,
            &["-T", "ek"],
        ),
        ("text", TextFormat::Plain, true, false, &["-V"]),
        ("bytes", TextFormat::Plain, false, true, &["-x"]),
    ] {
        if name != "psml" && (!same_again || file == DATED_NOW) {
            continue;
        }
        let what = ExportKind::Text {
            which: first.clone(),
            format,
            summary: false,
            details,
            bytes,
            time: Clock::SinceStart,
            columns: columns.clone(),
        };
        if let Err(e) = write(engine, &at("text"), what)? {
            bad.push(format!("{name}: {e}"));
            continue;
        }
        let mut ours = String::from_utf8_lossy(&std::fs::read(at("text"))?).into_owned();
        // `--color`: the coloring rule is a field, as in the app.
        let mut more = args(&["-2", "-Y", &until]);
        if name != "psml" {
            more.push("--color".into());
        }
        more.extend(args(how));
        let mut theirs = run(&more)?;
        if name == "pdml" {
            // Wireshark leaves the colors themselves out, as the app does.
            let lines = theirs.lines().map(|l| match l.starts_with("<packet ") {
                true => "<packet>",
                false => l,
            });
            theirs = lines.collect::<Vec<_>>().join("\n");
        }
        if wine {
            ours = ours.replace("-0000", "+0000");
            theirs = theirs.replace("-0000", "+0000");
        }
        bad.extend(difference(name, &ours, &theirs));
        *checked += 1;
    }

    // Files that were transferred.
    let listed = |tx: mpsc::Sender<StatsEvent>| {
        engine.stats(Stats::Objects, false, move |ev| {
            let _ = tx.send(ev);
        });
    };
    if let Err(e) = finish(listed, "objects")? {
        bad.push(format!("objects: {e}"));
    }
    std::fs::create_dir_all(at("objects"))?;
    let what = ExportKind::Objects {
        displayed: false,
        rows: Vec::new(),
        folder: true,
    };
    if let Err(e) = write(engine, &at("objects"), what)? {
        bad.push(format!("objects: {e}"));
    }
    let mut all = args(&["-2", "-q"]);
    let kinds = [
        "dicom", "ftp-data", "http", "imf", "smb", "tftp", "x509af", "zipfile",
    ];
    for k in kinds {
        all.extend(["--export-objects".into(), format!("{k},{}", path(k))]);
    }
    run(&all)?;
    let ours = files(&at("objects"))?;
    let mut theirs = Vec::new();
    for k in kinds {
        theirs.extend(files(&at(k))?);
    }
    if wine {
        for (n, _) in &mut theirs {
            if n == "%2f" || n.starts_with("%2f(") {
                n.replace_range(..3, "%5c");
            }
        }
    }
    *checked += theirs.len();
    // By what is in them: a name that two have gets a number.
    let mut a: Vec<_> = ours.values().collect();
    let mut b: Vec<_> = theirs.iter().map(|(_, d)| d).collect();
    a.sort();
    b.sort();
    if a != b {
        let names = |n: Vec<&String>| format!("{} ({:?})", n.len(), &n[..n.len().min(8)]);
        bad.push(format!(
            "objects: {}, tshark {}",
            names(ours.keys().collect()),
            names(theirs.iter().map(|t| &t.0).collect())
        ));
    } else if let Some((n, _)) = theirs.iter().find(|(n, _)| !ours.contains_key(n)) {
        bad.push(format!("objects: none is called {n}"));
    }

    // TLS keys.
    let ours = match write(engine, &at("keys"), ExportKind::Keys)? {
        Ok(_) => std::fs::read_to_string(at("keys"))?,
        Err(_) => String::new(),
    };
    run(&args(&[
        "-2",
        "-q",
        "-V",
        "--export-tls-session-keys",
        &path("their keys"),
    ]))?;
    let theirs = std::fs::read_to_string(at("their keys")).unwrap_or_default();
    let sorted = |s: &str| {
        let mut l: Vec<_> = s.lines().map(String::from).collect();
        l.sort();
        l.join("\n")
    };
    bad.extend(difference("TLS keys", &sorted(&ours), &sorted(&theirs)));
    *checked += theirs.lines().count();
    std::fs::remove_dir_all(dir)?;
    Ok(bad)
}
