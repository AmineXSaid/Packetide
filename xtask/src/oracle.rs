//! Differential oracle: Packetide's worker against tshark 5.0.1.
//!
//! * Columns (Source, Destination, Protocol, Info) are compared with tshark's single pass,
//!   which is what Pass 1 is; No., Time and Length (Pass 0's index) with tshark's
//!   `frame.len` and `frame.time_epoch`.
//! * Trees, packet bytes and display filters are compared with `tshark -2`: the app shows
//!   them once the whole file has been seen, as Wireshark's GUI does. One filter is
//!   applied while Pass 1 is still running, as a user can.
//! * A Pass 1 that stops early must match a tshark error.
//! * Captures with keys in Wireshark's test suite are dissected with those keys.
//! * A synthetic capture of 10,005 frames (several Pass 1 slices, sampled trees) is added.
//!
//! Use a tshark built from unpatched sources (`build.sh --tshark`) so a change the M0
//! patch makes to dissection shows up as a difference.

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
    "_ws.col.info contains \"Len=\"",
    "frame[12:2] == 08:00",
    "len(frame) > 60",
    "upper(_ws.col.protocol) == \"DNS\"",
    "any ip.addr == 192.168.0.1",
    "all tcp.port > 1024",
    "tcp.port in {80, 443, 8080}",
    "ip.ttl in {1..64}",
    "frame.number in {1, 3, 5..9}",
    "tcp.port in {80 443}",
    "eth.src[0] & 1 == 0",
    "tcp.flags.syn == 1 && tcp.flags.ack == 0",
    "udp.length > 100 || icmp",
    "!ip || ip.proto != 6",
    "tls.record.content_type == 23",
    "http.response.code >= 200 and http.response.code < 300",
    "dns.flags.response == 1",
    "frame.time_relative >= 0.5",
    "ip.dsfield.dscp != 0",
    "sip || rtp",
    "frame.len - 14 > 100",
    "tcp.srcport == tcp.dstport",
];

/// Filter applied while Pass 1 is still running: its result must still be `tshark -2`'s.
const FILTER_DURING_PASS1: &str = "tcp.reassembled_in || ip.reassembled_in || tcp.analysis";

/// Captures that Wireshark's test suite dissects with keys (suite_decryption.py,
/// suite_dissection.py): `(file, prefs)`; `{keys}` is the suite's key folder.
const KEYED: &[(&str, &[&str])] = &[
    (
        "dtls12-aes128ccm8.pcap",
        &["dtls.psk:ca19e028a8a372ad2d325f950fcaceed"],
    ),
    (
        "dhe1.pcapng.gz",
        &[
            "tls.keylog_file:{keys}/dhe1_keylog.dat",
            "tls.desegment_ssl_application_data:FALSE",
            "http.tls.port:443",
        ],
    ),
    (
        "tls13-20-chacha20poly1305.pcap",
        &["tls.keylog_file:{keys}/tls13-20-chacha20poly1305.keys"],
    ),
    (
        "tls13-rfc8446.pcap",
        &["tls.keylog_file:{keys}/tls13-rfc8446.keys"],
    ),
    (
        "tls12-chacha20poly1305.pcap",
        &["tls.keylog_file:{keys}/tls12-chacha20poly1305.keys"],
    ),
    (
        "http2-data-reassembly.pcap",
        &["tls.keylog_file:{keys}/http2-data-reassembly.keys"],
    ),
];

/// Bytes are compared for this many of the sampled frames.
const BYTES_FRAMES: usize = 200;
/// Trees fetched again after the filters, to report dissectors that change on re-dissection.
const DRIFT_FRAMES: usize = 32;
const SYNTHETIC: &str = "synthetic-multislice.pcap";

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
    keys: PathBuf,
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
    /// Filter runs where tshark matched at least one frame.
    filters_nonempty: usize,
    /// Frames whose bytes were compared.
    bytes: usize,
    /// No./Time/Length were compared (Pass 0 reads the format).
    timing: bool,
    keyed: bool,
    /// (check, first difference)
    failures: Vec<(String, String)>,
    /// Not failures: dissectors whose tree changed when a frame was dissected again.
    notes: Vec<(String, String)>,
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
    // The worker runs from its own folder: give it absolute paths.
    let scratch = std::fs::canonicalize(&scratch)?;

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
    if o.only
        .as_ref()
        .is_none_or(|s| SYNTHETIC.contains(s.as_str()))
    {
        let p = scratch.join(SYNTHETIC);
        std::fs::write(&p, synthetic_capture(10_000))?;
        files.push(p);
    }
    let (excluded, files): (Vec<PathBuf>, Vec<PathBuf>) = files
        .into_iter()
        .partition(|p| exclusions.contains_key(&name(p)));

    let ctx = Arc::new(Ctx {
        worker,
        tshark,
        keys: corpus.parent().unwrap_or(&corpus).join("keys"),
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
    let nonempty: usize = checked.iter().map(|(_, o)| o.filters_nonempty).sum();
    let bytes: usize = checked.iter().map(|(_, o)| o.bytes).sum();
    let timing = checked.iter().filter(|(_, o)| o.timing).count();
    let keyed = checked.iter().filter(|(_, o)| o.keyed).count();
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
    let _ = writeln!(
        r,
        "Coverage: {nonempty} of {filters} filter runs matched at least one frame in tshark; \
         bytes compared for {bytes} frames; No./Time/Length for {timing} files (the formats \
         Pass 0 reads); {keyed} files dissected with keys.\n"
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
    let noted: Vec<_> = checked
        .iter()
        .filter(|(_, o)| !o.notes.is_empty())
        .collect();
    if !noted.is_empty() {
        let _ = writeln!(
            r,
            "## Re-dissection drift (not failures)\n\nThese trees changed when the frame was \
             dissected again after the filter runs. Wireshark's GUI does the same: the \
             dissector keeps state across visits.\n"
        );
        for (f, o) in &noted {
            for (k, d) in &o.notes {
                let _ = writeln!(r, "- {f} {k}: {}", d.replace('\n', " "));
            }
        }
        let _ = writeln!(r);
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

/// Runs tshark with `prefs` (`-o` each) before `args`: (exit code, stdout, stderr).
fn tshark_code(ctx: &Ctx, prefs: &[String], args: &[&str]) -> io::Result<(i32, String, String)> {
    let out = Command::new(&ctx.tshark)
        .args(prefs.iter().flat_map(|p| ["-o", p.as_str()]))
        .args(args)
        .env("WIRESHARK_RUN_FROM_BUILD_DIRECTORY", "1")
        .output()?;
    Ok((
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    ))
}

fn tshark(ctx: &Ctx, prefs: &[String], args: &[&str]) -> io::Result<(bool, String, String)> {
    tshark_code(ctx, prefs, args).map(|(c, o, e)| (c == 0, o, e))
}

fn check_file(ctx: &Ctx, file: &Path, idx: usize) -> io::Result<Outcome> {
    let path = file.to_string_lossy().into_owned();
    let mut out = Outcome::default();
    let keys = ctx.keys.to_string_lossy().into_owned();
    let keyed: Vec<String> = KEYED
        .iter()
        .find(|(f, _)| *f == name(file))
        .map(|(_, p)| p.iter().map(|p| p.replace("{keys}", &keys)).collect())
        .unwrap_or_default();
    out.keyed = !keyed.is_empty();
    // Trees are compared with hidden items shown on both sides: PDML marks hidden fields
    // but not hidden text items, so with them hidden it can't be compared exactly.
    let mut prefs = keyed;
    prefs.push(SHOW_HIDDEN.into());

    // Columns, single pass.
    let (cols_ok, cols_json, err) = tshark(
        ctx,
        &prefs,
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
            "-e",
            "frame.len",
            "-e",
            "frame.time_epoch",
        ],
    )?;
    let tshark_error = err
        .lines()
        .find(|l| !l.trim().is_empty() && !l.starts_with("Running as user"))
        .map(str::to_string)
        .filter(|_| !cols_ok || err.contains("appears") || err.contains("cut short"));
    let mut timing: Vec<(String, String)> = Vec::new();
    let theirs: Vec<[String; 4]> = match serde_json::from_str::<serde_json::Value>(&cols_json) {
        Ok(v) => v
            .as_array()
            .map(|a| {
                a.iter()
                    .map(|p| {
                        timing.push((
                            json_field(p, "frame.len"),
                            json_field(p, "frame.time_epoch"),
                        ));
                        json_cols(p)
                    })
                    .collect()
            })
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
    cfg.prefs = prefs.clone();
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
    if let Pass1State::Failed(why) = engine.state() {
        if ours.len() != theirs.len() || tshark_error.is_none() {
            out.failures.push((
                "pass1".into(),
                format!(
                    "stopped: {why}; tshark: {}",
                    tshark_error.as_deref().unwrap_or("no error")
                ),
            ));
        }
    } else if let Some(e) = &tshark_error
        && ours.len() == theirs.len()
        && !e.contains("isn't a capture")
    {
        // tshark reported a read error the worker didn't: fine only if no frame is lost.
        let _ = e;
    }
    if let Some(d) = check_timing(ctx, file, &dir, &timing, &mut out) {
        out.failures.push(("no/time/length".into(), d));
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
    let mut tree_seen: Vec<(u64, Flat)> = Vec::new();
    let sampled = frames > TREE_ALL;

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
        let mut args = vec!["-2", "-R", FIRST_PASS_TREE, "-r", &path, "-T", "pdml"];
        if !all {
            args.extend(["-Y", &filter]);
        }
        let (_, pdml, _) = tshark(ctx, &prefs, &args)?;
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
            if tree_seen.len() < DRIFT_FRAMES {
                tree_seen.push((*frame, mine));
            }
        }
        let byte_frames: Vec<u64> = sample.iter().take(BYTES_FRAMES).copied().collect();
        if let Some(d) = check_bytes(ctx, &engine, &prefs, &path, &byte_frames, &mut out)? {
            out.failures.push(("bytes".into(), d));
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
        out.filters += 1;
        let early = filter_during_pass1(ctx, file, &dir.join("early"), &prefs);
        let (_, theirs) = tshark_filter(ctx, &prefs, &path, FILTER_DURING_PASS1)?;
        out.filters_nonempty += usize::from(!theirs.is_empty());
        match early {
            Err(e) => out
                .failures
                .push((format!("filter during Pass 1 `{FILTER_DURING_PASS1}`"), e)),
            Ok(ours) => {
                if let Some(d) = diff_matches(&ours, &theirs) {
                    out.failures
                        .push((format!("filter during Pass 1 `{FILTER_DURING_PASS1}`"), d));
                }
            }
        }
        for f in FILTERS {
            out.filters += 1;
            let (d, nonempty) = check_filter(ctx, &engine, &prefs, &path, f)?;
            out.filters_nonempty += usize::from(nonempty);
            if let Some(d) = d {
                out.failures.push((format!("filter `{f}`"), d));
            }
        }
    }
    // Trees once more, after every filter pass: a difference now is the dissector keeping
    // state across visits, which Wireshark's GUI shows too. Reported, not failed.
    if ctx.tree && !tree_seen.is_empty() {
        for (frame, before) in tree_seen.iter().take(DRIFT_FRAMES) {
            let mut again = Vec::new();
            our_tree(&engine, frame - 1, 0, None, 0, &mut again)?;
            mask(&mut again, sampled);
            if let Some(d) = diff_tree(&again, before) {
                out.notes.push((format!("#{frame}"), d));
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

/// tshark's matches for `f` after both passes; `None` if tshark rejects the filter.
fn tshark_filter(ctx: &Ctx, prefs: &[String], path: &str, f: &str) -> io::Result<(bool, Vec<u64>)> {
    let (code, stdout, _) = tshark_code(
        ctx,
        prefs,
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
    // WS_EXIT_INVALID_FILTER
    let compile_error = code == 4 && stdout.trim().is_empty();
    Ok((
        compile_error,
        stdout
            .lines()
            .filter_map(|l| l.trim().parse().ok())
            .collect(),
    ))
}

/// A filter applied before Pass 1 has read anything, as a user can, in its own session (an
/// extra pass over the file would change what a few dissectors show in later trees).
fn filter_during_pass1(
    ctx: &Ctx,
    file: &Path,
    dir: &Path,
    prefs: &[String],
) -> Result<Vec<u64>, String> {
    let mut cfg = EngineConfig::new(ctx.worker.clone(), file.to_path_buf(), dir.to_path_buf());
    cfg.prefs = prefs.to_vec();
    cfg.start_paused = true;
    let engine = Engine::start(cfg, || {}).map_err(|e| e.to_string())?;
    let (tx, rx) = std::sync::mpsc::channel();
    engine.apply_filter(FILTER_DURING_PASS1, 0, move |ev| {
        let _ = tx.send(ev);
    });
    engine.run_to_end();
    collect_filter(&rx)
}

/// Our matches (1-based), from a filter's event stream.
fn collect_filter(rx: &std::sync::mpsc::Receiver<FilterEvent>) -> Result<Vec<u64>, String> {
    let mut ours = Vec::new();
    loop {
        match rx.recv_timeout(TIMEOUT) {
            Ok(FilterEvent::Matches(m)) => ours.extend(m.into_iter().map(|f| f + 1)),
            Ok(FilterEvent::Done { error: Some(e), .. }) => {
                return Err(format!("worker error: {e}"));
            }
            Ok(FilterEvent::Done { one_pass: true, .. }) => {
                return Err("the worker filtered in one pass".into());
            }
            Ok(FilterEvent::Done { .. }) => return Ok(ours),
            Err(_) => return Err("worker timed out".into()),
        }
    }
}

fn diff_matches(ours: &[u64], theirs: &[u64]) -> Option<String> {
    if ours == theirs {
        return None;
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
    Some(format!(
        "{} matches, tshark {}; only ours {only_ours:?}, only tshark {only_theirs:?}",
        ours.len(),
        theirs.len()
    ))
}

/// (difference, whether tshark matched anything).
fn check_filter(
    ctx: &Ctx,
    engine: &Engine,
    prefs: &[String],
    path: &str,
    f: &str,
) -> io::Result<(Option<String>, bool)> {
    let (compile_error, theirs) = tshark_filter(ctx, prefs, path, f)?;
    let check = engine.check_filter(f, TIMEOUT)?;
    if compile_error {
        return Ok((
            match check {
                FilterCheck::Invalid { .. } => None,
                FilterCheck::Ok { .. } => {
                    Some("tshark rejects this filter; the worker accepts it".into())
                }
            },
            false,
        ));
    }
    if let FilterCheck::Invalid { message, .. } = check {
        return Ok((
            Some(format!("worker rejects it: {message}")),
            !theirs.is_empty(),
        ));
    }
    let (tx, rx) = std::sync::mpsc::channel();
    engine.apply_filter(f, 0, move |ev| {
        let _ = tx.send(ev);
    });
    let d = match collect_filter(&rx) {
        Err(e) => Some(e),
        Ok(ours) => diff_matches(&ours, &theirs),
    };
    Ok((d, !theirs.is_empty()))
}

/// No., Time and Length come from Pass 0's index: compare them with tshark's.
fn check_timing(
    _ctx: &Ctx,
    file: &Path,
    dir: &Path,
    theirs: &[(String, String)],
    out: &mut Outcome,
) -> Option<String> {
    use packetide_core::frames::FrameIndex;
    use packetide_core::pass0;
    let idx_dir = dir.join("pass0");
    let p = pass0::Pass0Progress::default();
    // Pass 0 reads pcap and pcapng; other formats show only what the worker gives.
    let r = pass0::run(file, &idx_dir, &p).ok()?;
    let idx = FrameIndex::open(&r.frames_idx_path).ok()?;
    out.timing = true;
    if r.frames != theirs.len() as u64 {
        return Some(format!("{} frames, tshark {}", r.frames, theirs.len()));
    }
    for (i, (len, time)) in theirs.iter().enumerate() {
        let e = idx.get(i as u64).ok()?;
        let ours_len = e.orig_len.to_string();
        let ours_time = format!("{}.{:09}", e.ts_secs, e.nsecs());
        if ours_len != *len {
            return Some(format!("frame {} length {ours_len}, tshark {len}", i + 1));
        }
        if ours_time != *time {
            return Some(format!("frame {} time {ours_time}, tshark {time}", i + 1));
        }
    }
    None
}

/// Every data source's bytes (frame, reassembled, decrypted) against `tshark -x`.
fn check_bytes(
    ctx: &Ctx,
    engine: &Engine,
    prefs: &[String],
    path: &str,
    frames: &[u64],
    out: &mut Outcome,
) -> io::Result<Option<String>> {
    if frames.is_empty() {
        return Ok(None);
    }
    let list = frames
        .iter()
        .map(u64::to_string)
        .collect::<Vec<_>>()
        .join(",");
    let filter = format!("frame.number in {{{list}}}");
    let (_, text, _) = tshark(
        ctx,
        prefs,
        &["-2", "-R", FIRST_PASS_TREE, "-r", path, "-x", "-Y", &filter],
    )?;
    let theirs = parse_hex_dumps(&text);
    if theirs.len() != frames.len() {
        return Ok(Some(format!(
            "tshark printed {} of {} packets",
            theirs.len(),
            frames.len()
        )));
    }
    for (frame, theirs) in frames.iter().zip(&theirs) {
        out.bytes += 1;
        let ours: Vec<Vec<u8>> = engine
            .bytes(frame - 1, 0, TIMEOUT)?
            .sources
            .into_iter()
            .map(|s| s.data)
            .filter(|d| !d.is_empty())
            .collect();
        let theirs: Vec<&Vec<u8>> = theirs.iter().filter(|d| !d.is_empty()).collect();
        if ours.len() != theirs.len() {
            return Ok(Some(format!(
                "frame {frame}: {} data sources, tshark {}",
                ours.len(),
                theirs.len()
            )));
        }
        for (k, (a, b)) in ours.iter().zip(theirs).enumerate() {
            if a != b {
                let b: &Vec<u8> = b;
                let at = a
                    .iter()
                    .zip(b)
                    .position(|(x, y)| x != y)
                    .unwrap_or(a.len().min(b.len()));
                return Ok(Some(format!(
                    "frame {frame} source {k}: {} bytes, tshark {}; first difference at {at}",
                    a.len(),
                    b.len()
                )));
            }
        }
    }
    Ok(None)
}

/// Splits `tshark -x` output into packets, each a list of data sources' bytes.
fn parse_hex_dumps(text: &str) -> Vec<Vec<Vec<u8>>> {
    let mut packets = Vec::new();
    let mut cur: Vec<Vec<u8>> = Vec::new();
    let mut open = false; // a source is being filled
    for line in text.lines() {
        // Each packet's dump ends with one blank line; a packet with no bytes is only that.
        if line.trim().is_empty() {
            packets.push(std::mem::take(&mut cur));
            open = false;
            continue;
        }
        let off_len = line.find(' ').unwrap_or(0);
        let is_hex = off_len >= 4 && line[..off_len].bytes().all(|c| c.is_ascii_hexdigit());
        if !is_hex {
            // "Reassembled TCP (42 bytes):" starts a new source.
            cur.push(Vec::new());
            open = true;
            continue;
        }
        if !open
            || u64::from_str_radix(&line[..off_len], 16) == Ok(0)
                && cur.last().is_some_and(|c| !c.is_empty())
        {
            cur.push(Vec::new());
            open = true;
        }
        let hex = line.get(off_len + 2..).unwrap_or("");
        let hex = &hex[..hex.len().min(16 * 3 - 1)];
        let src = cur.last_mut().unwrap();
        for tok in hex.split(' ').filter(|t| t.len() == 2) {
            if let Ok(b) = u8::from_str_radix(tok, 16) {
                src.push(b);
            }
        }
    }
    if !cur.is_empty() {
        packets.push(cur);
    }
    packets
}

fn json_field(pkt: &serde_json::Value, k: &str) -> String {
    match &pkt["_source"]["layers"][k] {
        serde_json::Value::Array(a) => a
            .iter()
            .filter_map(|v| v.as_str())
            .collect::<Vec<_>>()
            .join(","),
        serde_json::Value::String(s) => s.clone(),
        _ => String::new(),
    }
}

/// A pcap of one HTTP download over TCP: `segments` 1000-byte segments after the
/// handshake and request (10,005 frames for 10,000), one response reassembled across all
/// of them. Several Pass 1 slices, sampled trees, and a filter whose matches depend on the
/// last frame.
fn synthetic_capture(segments: usize) -> Vec<u8> {
    fn csum(b: &[u8]) -> u16 {
        let mut s: u32 = b
            .chunks(2)
            .map(|c| u32::from(c[0]) << 8 | u32::from(*c.get(1).unwrap_or(&0)))
            .sum();
        while s >> 16 != 0 {
            s = (s >> 16) + (s & 0xffff);
        }
        !(s as u16)
    }
    #[allow(clippy::too_many_arguments)]
    fn pkt(
        src: [u8; 4],
        dst: [u8; 4],
        sp: u16,
        dp: u16,
        seq: u32,
        ack: u32,
        flags: u8,
        payload: &[u8],
    ) -> Vec<u8> {
        let mut tcp = Vec::with_capacity(20 + payload.len());
        tcp.extend(sp.to_be_bytes());
        tcp.extend(dp.to_be_bytes());
        tcp.extend(seq.to_be_bytes());
        tcp.extend(ack.to_be_bytes());
        tcp.extend([5 << 4, flags]);
        tcp.extend(65535u16.to_be_bytes());
        tcp.extend([0, 0, 0, 0]);
        tcp.extend(payload);
        let mut ip = vec![0x45, 0];
        ip.extend(((20 + tcp.len()) as u16).to_be_bytes());
        ip.extend([0, 1, 0, 0, 64, 6, 0, 0]);
        ip.extend(src);
        ip.extend(dst);
        let c = csum(&ip);
        ip[10..12].copy_from_slice(&c.to_be_bytes());
        let mut f = vec![
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0x08, 0x00,
        ];
        f.extend(ip);
        f.extend(tcp);
        f
    }
    let (c, sv, cp, sp) = ([10, 0, 0, 1], [10, 0, 0, 2], 40000u16, 80u16);
    let (mut cs, mut ss) = (1000u32, 5000u32);
    let mut frames = vec![pkt(c, sv, cp, sp, cs, 0, 0x02, b"")];
    cs += 1;
    frames.push(pkt(sv, c, sp, cp, ss, cs, 0x12, b""));
    ss += 1;
    frames.push(pkt(c, sv, cp, sp, cs, ss, 0x10, b""));
    let req = b"GET /big HTTP/1.1\r\nHost: x\r\n\r\n";
    frames.push(pkt(c, sv, cp, sp, cs, ss, 0x18, req));
    cs += req.len() as u32;
    let body = segments * 1000;
    let mut data = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {body}\r\n\r\n"
    )
    .into_bytes();
    data.extend((0..body).map(|i| (i * 7) as u8));
    for chunk in data.chunks(1000) {
        frames.push(pkt(sv, c, sp, cp, ss, cs, 0x10, chunk));
        ss += chunk.len() as u32;
    }
    let mut out = Vec::new();
    for v in [
        0xa1b2c3d4u32.to_le_bytes().as_slice(),
        &2u16.to_le_bytes(),
        &4u16.to_le_bytes(),
    ] {
        out.extend(v);
    }
    for v in [0u32, 0, 65535, 1] {
        out.extend(v.to_le_bytes());
    }
    for (i, f) in frames.iter().enumerate() {
        for v in [
            1_700_000_000 + (i / 1000) as u32,
            (i % 1000) as u32 * 1000,
            f.len() as u32,
            f.len() as u32,
        ] {
            out.extend(v.to_le_bytes());
        }
        out.extend(f);
    }
    out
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
