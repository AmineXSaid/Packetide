//! Differential oracle: Packetide's worker against tshark of the same Wireshark build.
//!
//! * Columns (Source, Destination, Protocol, Info) are compared with tshark's single pass,
//!   which is what Pass 1 is.
//! * Trees and display filters are compared with `tshark -2`: the app asks for them once the
//!   whole file has been seen, as Wireshark's GUI does.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use packetide_engine::{Engine, EngineConfig, FilterCheck, FilterEvent, Pass1State};
use quick_xml::events::{BytesStart, Event};

/// Display filters run on every file. They cover the M0 pruner's soundness cases (negation,
/// `or`, fields that only exist after reassembly) as well as common protocol filters.
const FILTERS: &[&str] = &[
    "tcp",
    "udp && !dns",
    "ip.addr",
    "ipv6",
    "dns",
    "http",
    "tls",
    "frame.len > 100",
    "tcp.analysis.flags",
    "_ws.malformed",
    "_ws.expert.severity >= warning",
    "ip.flags.mf == 1 || ip.frag_offset > 0",
    "tcp.stream == 1",
    "!(tcp || udp)",
    "frame contains 47:45:54",
    "eth.addr == ff:ff:ff:ff:ff:ff",
    "http.request.uri",
    "tls.handshake.type",
    "tcp.reassembled_in",
    "ip.reassembled_in",
    "tcp.analysis.retransmission",
    "dns.qry.name",
    "quic",
    "smb2",
    "frame.time_delta_displayed > 0",
    "tcp.len > 0 && !tcp.analysis",
    "_ws.expert",
    "data",
    "tcp.segments",
    "http2.streamid",
    "ip.src == 10.0.0.0/8",
];

/// Every frame's tree is compared in files up to this size. Bigger files compare the
/// first `TREE_HEAD` frames, `TREE_SPREAD` evenly spaced ones and the last `TREE_TAIL`.
const TREE_ALL: u64 = 5000;
/// A read filter that keeps every frame but makes tshark build a protocol tree in its first
/// pass, as Wireshark's GUI does (its colouring rules need one) and so does the worker. A
/// few dissectors keep different state depending on whether that tree exists
/// (nvme-mi-admin-logpage-windowed.pcapng frame 70).
const FIRST_PASS_TREE: &str = "frame";
const SHOW_HIDDEN: &str = "protocols.display_hidden_proto_items:TRUE";
const TREE_HEAD: u64 = 400;
const TREE_SPREAD: u64 = 64;
const TREE_TAIL: u64 = 16;
const TIMEOUT: Duration = Duration::from_secs(120);

pub struct Options {
    pub corpus: Option<PathBuf>,
    pub worker: Option<PathBuf>,
    pub tshark: Option<PathBuf>,
    pub only: Option<String>,
    pub jobs: Option<usize>,
    pub report: Option<PathBuf>,
    pub tree: bool,
    pub filters: bool,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            corpus: None,
            worker: None,
            tshark: None,
            only: None,
            jobs: None,
            report: None,
            tree: true,
            filters: true,
        }
    }
}

struct Ctx {
    worker: PathBuf,
    tshark: PathBuf,
    scratch: PathBuf,
    tree: bool,
    filters: bool,
}

#[derive(Default)]
struct Outcome {
    /// Not a capture tshark can read: not counted.
    skipped: Option<String>,
    frames: u64,
    trees: usize,
    filters: usize,
    /// (check, first difference)
    failures: Vec<(String, String)>,
}

pub fn run(o: Options) -> io::Result<bool> {
    let env = |k: &str| std::env::var_os(k).map(PathBuf::from);
    let corpus = o
        .corpus
        .or_else(|| env("PACKETIDE_CORPUS"))
        .ok_or_else(|| io::Error::other("no corpus: pass --corpus or set PACKETIDE_CORPUS"))?;
    let worker = o
        .worker
        .or_else(|| env("PACKETIDE_WORKER"))
        .ok_or_else(|| io::Error::other("no worker: pass --worker or set PACKETIDE_WORKER"))?;
    let tshark = o
        .tshark
        .or_else(|| env("PACKETIDE_TSHARK"))
        .or_else(|| {
            let t = worker.with_file_name(if cfg!(windows) {
                "tshark.exe"
            } else {
                "tshark"
            });
            t.is_file().then_some(t)
        })
        .ok_or_else(|| io::Error::other("no tshark: pass --tshark or set PACKETIDE_TSHARK"))?;
    let version = Command::new(&tshark).arg("--version").output()?;
    let version = String::from_utf8_lossy(&version.stdout)
        .lines()
        .next()
        .unwrap_or_default()
        .to_string();
    let target = std::env::var_os("CARGO_TARGET_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("target"));
    let report_path = o
        .report
        .unwrap_or_else(|| target.join("oracle").join("report.md"));
    let scratch = target.join("oracle").join("cache");
    let _ = std::fs::remove_dir_all(&scratch);
    std::fs::create_dir_all(&scratch)?;

    let exclusions = load_exclusions();
    let mut files: Vec<PathBuf> = std::fs::read_dir(&corpus)?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.is_file())
        .filter(|p| {
            o.only.as_ref().is_none_or(|s| {
                p.file_name()
                    .is_some_and(|n| n.to_string_lossy().contains(s.as_str()))
            })
        })
        .collect();
    files.sort();
    let (excluded, files): (Vec<PathBuf>, Vec<PathBuf>) = files
        .into_iter()
        .partition(|p| exclusions.contains_key(&name(p)));

    let ctx = Arc::new(Ctx {
        worker,
        tshark,
        scratch,
        tree: o.tree,
        filters: o.filters,
    });
    let jobs = o
        .jobs
        .unwrap_or_else(|| std::thread::available_parallelism().map_or(2, |n| n.get()))
        .max(1);
    eprintln!(
        "oracle: {} files, {jobs} at a time, against {version}",
        files.len()
    );
    let started = Instant::now();
    let files = Arc::new(files);
    let next = Arc::new(AtomicUsize::new(0));
    let results: Arc<Mutex<BTreeMap<String, Outcome>>> = Arc::default();
    let threads: Vec<_> = (0..jobs)
        .map(|_| {
            let (files, next, results, ctx) =
                (files.clone(), next.clone(), results.clone(), ctx.clone());
            std::thread::spawn(move || {
                loop {
                    let i = next.fetch_add(1, Ordering::Relaxed);
                    let Some(f) = files.get(i) else { break };
                    let t = Instant::now();
                    let out = check_file(&ctx, f, i).unwrap_or_else(|e| Outcome {
                        failures: vec![("run".into(), e.to_string())],
                        ..Default::default()
                    });
                    let status = if out.skipped.is_some() {
                        "skip".to_string()
                    } else if out.failures.is_empty() {
                        "ok".to_string()
                    } else {
                        let kinds: Vec<&str> =
                            out.failures.iter().map(|(k, _)| k.as_str()).collect();
                        format!("FAIL {}", kinds.join(", "))
                    };
                    eprintln!(
                        "{:>6.1}s  {status:<10} {}",
                        t.elapsed().as_secs_f32(),
                        name(f)
                    );
                    results.lock().unwrap().insert(name(f), out);
                }
            })
        })
        .collect();
    for t in threads {
        let _ = t.join();
    }
    let results = std::mem::take(&mut *results.lock().unwrap());

    // Report
    let checked: Vec<_> = results
        .iter()
        .filter(|(_, o)| o.skipped.is_none())
        .collect();
    let failed: Vec<_> = checked
        .iter()
        .filter(|(_, o)| !o.failures.is_empty())
        .collect();
    let frames: u64 = checked.iter().map(|(_, o)| o.frames).sum();
    let trees: usize = checked.iter().map(|(_, o)| o.trees).sum();
    let filters: usize = checked.iter().map(|(_, o)| o.filters).sum();
    let mut r = String::new();
    let _ = writeln!(r, "# Oracle report\n");
    let _ = writeln!(r, "Reference: {version}  ");
    let _ = writeln!(r, "Corpus: `{}`  ", corpus.display());
    let _ = writeln!(r, "Time: {:.0} s\n", started.elapsed().as_secs_f32());
    let _ = writeln!(
        r,
        "| Files checked | Passed | Failed | Frames (columns) | Trees | Filter runs | Not captures | Excluded |\n|---|---|---|---|---|---|---|---|\n| {} | {} | {} | {frames} | {trees} | {filters} | {} | {} |\n",
        checked.len(),
        checked.len() - failed.len(),
        failed.len(),
        results.len() - checked.len(),
        excluded.len()
    );
    if !failed.is_empty() {
        let _ = writeln!(r, "## Differences\n");
        for (f, o) in &failed {
            let _ = writeln!(r, "### {f}\n");
            for (k, d) in &o.failures {
                let _ = writeln!(r, "- **{k}**: {}", d.replace('\n', "  \n  "));
            }
            let _ = writeln!(r);
        }
    }
    if !excluded.is_empty() {
        let _ = writeln!(r, "## Excluded (xtask/oracle-exclusions.txt)\n");
        for p in &excluded {
            let _ = writeln!(r, "- {}: {}", name(p), exclusions[&name(p)]);
        }
        let _ = writeln!(r);
    }
    let _ = writeln!(r, "## Not captures (tshark can't read them)\n");
    for (f, o) in results.iter().filter(|(_, o)| o.skipped.is_some()) {
        let _ = writeln!(r, "- {f}: {}", o.skipped.as_deref().unwrap_or(""));
    }
    if let Some(d) = report_path.parent() {
        std::fs::create_dir_all(d)?;
    }
    std::fs::write(&report_path, &r)?;
    let _ = std::fs::remove_dir_all(&ctx.scratch);
    eprintln!(
        "oracle: {} of {} files match ({frames} frames, {trees} trees, {filters} filter runs); report: {}",
        checked.len() - failed.len(),
        checked.len(),
        report_path.display()
    );
    Ok(failed.is_empty())
}

fn name(p: &Path) -> String {
    p.file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default()
}

/// `xtask/oracle-exclusions.txt`: `file<TAB>reason` per line, `#` comments.
fn load_exclusions() -> BTreeMap<String, String> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("oracle-exclusions.txt");
    std::fs::read_to_string(path)
        .unwrap_or_default()
        .lines()
        .filter(|l| !l.trim().is_empty() && !l.starts_with('#'))
        .filter_map(|l| l.split_once('\t'))
        .map(|(f, why)| (f.trim().to_string(), why.trim().to_string()))
        .collect()
}

fn tshark(ctx: &Ctx, args: &[&str]) -> io::Result<(bool, String, String)> {
    let out = Command::new(&ctx.tshark)
        .args(args)
        .env("WIRESHARK_RUN_FROM_BUILD_DIRECTORY", "1")
        .output()?;
    Ok((
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    ))
}

fn check_file(ctx: &Ctx, file: &Path, idx: usize) -> io::Result<Outcome> {
    let path = file.to_string_lossy().into_owned();
    let mut out = Outcome::default();

    // Columns, single pass.
    let (_, cols_json, err) = tshark(
        ctx,
        &[
            "-r",
            &path,
            "-T",
            "json",
            "-e",
            "_ws.col.def_src",
            "-e",
            "_ws.col.def_dst",
            "-e",
            "_ws.col.protocol",
            "-e",
            "_ws.col.info",
        ],
    )?;
    let theirs: Vec<[String; 4]> = match serde_json::from_str::<serde_json::Value>(&cols_json) {
        Ok(v) => v
            .as_array()
            .map(|a| a.iter().map(json_cols).collect())
            .unwrap_or_default(),
        Err(_) if cols_json.trim().is_empty() => {
            let why = err
                .lines()
                .find(|l| !l.starts_with("Running as user"))
                .unwrap_or("no packets")
                .trim()
                .to_string();
            if why.contains("isn't a capture file")
                || why.contains("unknown file format")
                || why.contains("isn't in a")
                || why.contains("format that tshark understands")
                || why.contains("doesn't exist")
                || why.contains("no packets")
            {
                out.skipped = Some(why);
                return Ok(out);
            }
            Vec::new()
        }
        Err(e) => return Err(io::Error::other(format!("tshark JSON: {e}"))),
    };

    let dir = ctx.scratch.join(idx.to_string());
    let mut cfg = EngineConfig::new(ctx.worker.clone(), file.to_path_buf(), dir.clone());
    // Trees are compared with hidden items shown on both sides: PDML marks hidden fields
    // but not hidden text items, so with them hidden it can't be compared exactly.
    cfg.prefs = vec![SHOW_HIDDEN.into()];
    let engine = Engine::start(cfg, || {})?;
    let t = Instant::now();
    while engine.state() == Pass1State::Running {
        if t.elapsed() > TIMEOUT {
            return Err(io::Error::other("Pass 1 timed out"));
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    let rows = engine.rows();
    let mut ours: Vec<[String; 4]> = Vec::with_capacity(rows as usize);
    let mut b = 0;
    while (ours.len() as u64) < rows {
        let Some(block) = engine.block(b)? else { break };
        for i in 0..block.len() {
            let r = block.row(i).unwrap();
            ours.push([r.src, r.dst, r.protocol, r.info].map(str::to_string));
        }
        b += 1;
    }
    out.frames = ours.len() as u64;
    if let Pass1State::Failed(why) = engine.state()
        && ours.len() != theirs.len()
    {
        out.failures.push(("pass1".into(), why));
    }
    if !engine.quarantined().is_empty() {
        out.failures.push((
            "quarantine".into(),
            format!(
                "worker crashed on frames {:?} (0-based)",
                engine.quarantined()
            ),
        ));
    }
    if let Some(d) = diff_cols(&ours, &theirs) {
        out.failures.push(("columns".into(), d));
    }
    let frames = theirs.len().min(ours.len()) as u64;

    if ctx.tree && frames > 0 {
        let all = frames <= TREE_ALL;
        let sample: Vec<u64> = if all {
            (1..=frames).collect()
        } else {
            let step = frames / TREE_SPREAD;
            let mut v: Vec<u64> = (1..=TREE_HEAD).collect();
            v.extend((1..=TREE_SPREAD).map(|k| (k * step).min(frames)));
            v.extend(frames + 1 - TREE_TAIL..=frames);
            v.sort_unstable();
            v.dedup();
            v
        };
        let filter = if all {
            String::new()
        } else {
            let list = sample
                .iter()
                .map(u64::to_string)
                .collect::<Vec<_>>()
                .join(",");
            format!("frame.number in {{{list}}}")
        };
        let mut args = vec![
            "-2",
            "-R",
            FIRST_PASS_TREE,
            "-o",
            SHOW_HIDDEN,
            "-r",
            &path,
            "-T",
            "pdml",
        ];
        if !all {
            args.extend(["-Y", &filter]);
        }
        let (_, pdml, _) = tshark(ctx, &args)?;
        let packets = parse_pdml(&pdml)?;
        for (frame, theirs) in sample.iter().zip(packets.iter()) {
            out.trees += 1;
            let mut mine = Vec::new();
            our_tree(&engine, frame - 1, 0, None, 0, &mut mine)?;
            mask(&mut mine, !all);
            let mut theirs = theirs.clone();
            mask(&mut theirs, !all);
            if let Some(d) = diff_tree(&mine, &theirs) {
                out.failures.push((format!("tree #{frame}"), d));
                break;
            }
        }
        if packets.len() != sample.len() {
            out.failures.push((
                "tree".into(),
                format!(
                    "tshark printed {} of {} sampled packets",
                    packets.len(),
                    sample.len()
                ),
            ));
        }
    }
    // Filters after trees: every filter run re-dissects the file, and a few dissectors
    // change their state each time they see a frame again (nvme-mi-admin-logpage-
    // windowed.pcapng frame 70). tshark runs each filter in a new process, so trees are
    // compared after Pass 1 plus one visited pass, as `tshark -2` prints them.
    if ctx.filters {
        for f in FILTERS {
            out.filters += 1;
            if let Some(d) = check_filter(ctx, &engine, &path, f)? {
                out.failures.push((format!("filter `{f}`"), d));
            }
        }
    }
    drop(engine);
    let _ = std::fs::remove_dir_all(&dir);
    Ok(out)
}

fn json_cols(pkt: &serde_json::Value) -> [String; 4] {
    let layers = &pkt["_source"]["layers"];
    [
        "_ws.col.def_src",
        "_ws.col.def_dst",
        "_ws.col.protocol",
        "_ws.col.info",
    ]
    .map(|k| match &layers[k] {
        serde_json::Value::Array(a) => a
            .iter()
            .filter_map(|v| v.as_str())
            .collect::<Vec<_>>()
            .join(","),
        serde_json::Value::String(s) => s.clone(),
        _ => String::new(),
    })
}

fn diff_cols(ours: &[[String; 4]], theirs: &[[String; 4]]) -> Option<String> {
    const NAMES: [&str; 4] = ["Source", "Destination", "Protocol", "Info"];
    let mut diffs = 0;
    let mut first = String::new();
    for (i, (a, b)) in ours.iter().zip(theirs).enumerate() {
        for c in 0..4 {
            // tshark's -T fields/json output trims trailing spaces from column text.
            if a[c].trim_end() != b[c].trim_end() {
                if diffs == 0 {
                    first = format!(
                        "frame {} {}: ours `{}`, tshark `{}`",
                        i + 1,
                        NAMES[c],
                        a[c],
                        b[c]
                    );
                }
                diffs += 1;
            }
        }
    }
    if ours.len() != theirs.len() {
        return Some(format!(
            "{} rows, tshark {}{}",
            ours.len(),
            theirs.len(),
            if diffs > 0 {
                format!("; {diffs} cells differ, first {first}")
            } else {
                String::new()
            }
        ));
    }
    (diffs > 0).then(|| format!("{diffs} cells differ; first: {first}"))
}

fn check_filter(ctx: &Ctx, engine: &Engine, path: &str, f: &str) -> io::Result<Option<String>> {
    let (ok, stdout, stderr) = tshark(
        ctx,
        &[
            "-2",
            "-R",
            FIRST_PASS_TREE,
            "-r",
            path,
            "-Y",
            f,
            "-T",
            "fields",
            "-e",
            "frame.number",
        ],
    )?;
    let compile_error = !ok && stdout.trim().is_empty() && stderr.contains("display filter");
    let check = engine.check_filter(f, TIMEOUT)?;
    if compile_error {
        return Ok(match check {
            FilterCheck::Invalid { .. } => None,
            FilterCheck::Ok { .. } => {
                Some("tshark rejects this filter; the worker accepts it".into())
            }
        });
    }
    if let FilterCheck::Invalid { message, .. } = check {
        return Ok(Some(format!("worker rejects it: {message}")));
    }
    let theirs: Vec<u64> = stdout
        .lines()
        .filter_map(|l| l.trim().parse().ok())
        .collect();
    let (tx, rx) = std::sync::mpsc::channel();
    engine.apply_filter(f, 0, move |ev| {
        let _ = tx.send(ev);
    });
    let mut ours = Vec::new();
    loop {
        match rx.recv_timeout(TIMEOUT) {
            Ok(FilterEvent::Matches(m)) => ours.extend(m.into_iter().map(|f| f + 1)),
            Ok(FilterEvent::Done { error: Some(e), .. }) => {
                return Ok(Some(format!("worker error: {e}")));
            }
            Ok(FilterEvent::Done { .. }) => break,
            Err(_) => return Ok(Some("worker timed out".into())),
        }
    }
    if ours == theirs {
        return Ok(None);
    }
    let only_ours: Vec<u64> = ours
        .iter()
        .filter(|x| theirs.binary_search(x).is_err())
        .copied()
        .take(8)
        .collect();
    let only_theirs: Vec<u64> = theirs
        .iter()
        .filter(|x| ours.binary_search(x).is_err())
        .copied()
        .take(8)
        .collect();
    Ok(Some(format!(
        "{} matches, tshark {}; only ours {only_ours:?}, only tshark {only_theirs:?}",
        ours.len(),
        theirs.len()
    )))
}

/// (depth, field name, label, pos, size), depth first.
type Flat = Vec<(usize, String, String, u32, u32)>;

/// `parent_start`: the parent field's offset; PDML prints a child that starts before its
/// parent (a field in another data source) at `parent.start + child.start`.
fn our_tree(
    engine: &Engine,
    frame0: u64,
    parent: u32,
    parent_start: Option<u32>,
    depth: usize,
    out: &mut Flat,
) -> io::Result<()> {
    let t = engine.tree(frame0, 0, parent, TIMEOUT)?;
    for n in t.nodes {
        let label = if n.generated {
            n.label
                .strip_prefix('[')
                .and_then(|l| l.strip_suffix(']'))
                .unwrap_or(&n.label)
                .to_string()
        } else {
            n.label
        };
        // The app shows the matching colouring rule, as Wireshark's GUI does; tshark doesn't.
        if n.abbrev.starts_with("frame.coloring_rule.") {
            continue;
        }
        let pos = match parent_start {
            Some(p) if n.start < p => p + n.start,
            _ => n.start,
        };
        // PDML prints text-only items without a field name.
        let abbrev = if n.abbrev == "text" {
            String::new()
        } else {
            n.abbrev
        };
        out.push((depth, abbrev, label, pos, n.len));
        if n.has_children {
            our_tree(engine, frame0, n.id, Some(n.start), depth + 1, out)?;
        }
    }
    Ok(())
}

/// One flattened tree per `<packet>`, without `geninfo` and hidden fields. PDML wraps a
/// top-level item that isn't a protocol in a nameless `fake-field-wrapper`; that wrapper
/// is not part of the tree and is dropped.
fn parse_pdml(xml: &str) -> io::Result<Vec<Flat>> {
    let mut r = quick_xml::Reader::from_str(xml);
    let mut packets = Vec::new();
    let mut cur: Flat = Vec::new();
    // Per open element: does it count as a tree level?
    let mut open: Vec<bool> = Vec::new();
    // Depth at which a skipped (geninfo/hidden) subtree started.
    let mut skip_from: Option<usize> = None;
    let attr = |e: &BytesStart, k: &str| -> String {
        e.try_get_attribute(k)
            .ok()
            .flatten()
            .and_then(|a| a.unescape_value().ok().map(|v| v.into_owned()))
            .unwrap_or_default()
    };
    loop {
        let ev = r
            .read_event()
            .map_err(|e| io::Error::other(format!("PDML: {e}")))?;
        match ev {
            Event::Start(ref e) | Event::Empty(ref e) => {
                let empty = matches!(ev, Event::Empty(_));
                match e.name().as_ref() {
                    b"packet" => {
                        cur = Vec::new();
                        open.clear();
                        skip_from = None;
                    }
                    b"proto" | b"field" => {
                        let name = attr(e, "name");
                        let depth = open.iter().filter(|l| **l).count();
                        let level = name != "fake-field-wrapper";
                        if level && skip_from.is_none() {
                            if name == "geninfo" || attr(e, "hide") == "yes" {
                                skip_from = Some(depth);
                            } else {
                                let showname = attr(e, "showname");
                                let label = if showname.is_empty() {
                                    attr(e, "show")
                                } else {
                                    showname
                                };
                                let num = |k| attr(e, k).parse().unwrap_or(0);
                                cur.push((depth, name, label, num("pos"), num("size")));
                            }
                        }
                        if !empty {
                            open.push(level);
                        } else if level && skip_from == Some(depth) {
                            skip_from = None;
                        }
                    }
                    _ => {}
                }
            }
            Event::End(ref e) => match e.name().as_ref() {
                b"packet" => packets.push(std::mem::take(&mut cur)),
                b"proto" | b"field" if open.pop() == Some(true) => {
                    let depth = open.iter().filter(|l| **l).count();
                    if skip_from == Some(depth) {
                        skip_from = None;
                    }
                }
                _ => {}
            },
            Event::Eof => break,
            _ => {}
        }
    }
    Ok(packets)
}

/// What PDML can't express the same way:
/// * with a sample, the displayed-frame delta depends on which frames tshark displays;
/// * the Data protocol is printed as `<field name="data" value=…>`, without label or offsets.
fn mask(t: &mut Flat, sampled: bool) {
    for (_, name, label, pos, size) in t.iter_mut() {
        match name.as_str() {
            "frame.time_delta_displayed" if sampled => {
                *label = "Time delta from previous displayed frame".into();
            }
            "data" => {
                label.clear();
                (*pos, *size) = (0, 0);
            }
            _ => {}
        }
    }
}

fn diff_tree(ours: &Flat, theirs: &Flat) -> Option<String> {
    for (i, (a, b)) in ours.iter().zip(theirs).enumerate() {
        if a != b {
            return Some(format!("node {i}: ours {a:?}, tshark {b:?}"));
        }
    }
    (ours.len() != theirs.len()).then(|| {
        let i = ours.len().min(theirs.len());
        format!(
            "{} nodes, tshark {}; next: ours {:?}, tshark {:?}",
            ours.len(),
            theirs.len(),
            ours.get(i),
            theirs.get(i)
        )
    })
}
