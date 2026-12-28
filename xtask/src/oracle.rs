//! Differential oracle: Packetide's worker against tshark 5.0.1.
//!
//! * Columns (Source, Destination, Protocol, Info) are compared with tshark's single pass
//!   without protocol trees, which is what Pass 1 is; No., Time and Length (Pass 0's index) with tshark's
//!   `frame.len`, `frame.time_epoch` and Time column.
//! * Trees, packet bytes and display filters are compared with `tshark -2`: the app shows
//!   them once the whole file has been seen, as Wireshark's GUI does. One filter is
//!   applied while Pass 1 is still running, as a user can.
//! * The rows the list shows once the file is known (the same columns, and their color)
//!   are compared for every frame with `tshark -2 --color`.
//! * A Pass 1 that stops early must match a tshark error.
//! * Captures with keys in Wireshark's test suite are dissected with those keys.
//! * Filters with `${field}` references, with a packet selected, are compared with
//!   `tshark --selected-frame`; the frame layer of the packets a filter shows ("time since
//!   the previous displayed packet") with `tshark -2 -Y`.
//! * Damaged captures are generated and must list the packets tshark lists.
//! * A synthetic capture of 10,005 frames (several Pass 1 slices, sampled trees) is added,
//!   and one of car network traffic, which none of Wireshark's captures have.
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

use packetide_engine::{DataSource, Node};
use packetide_engine::{Engine, EngineConfig, FilterCheck, FilterEvent, Pass1State};
use packetide_engine::{FollowEvent, Stream, StreamOf, Which};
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
    "no.such.field == 1",
    "ip.addr == 1.2.3.4 && tcp.port == abc",
    "tcp.port ==",
    "(tcp || udp",
    "ip.src == \"é\" && foo",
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
    "frame.interface_id",
    "frame.interface_id == 0",
    "frame.interface_id != 0",
    "frame.number == 010",
    "frame.number == 0b11 || frame.number == 0x5",
    "frame.len == 4294967296",
    "frame.coloring_rule.name == \"TCP\"",
    "frame.coloring_rule.name == \"HTTP\" || frame.coloring_rule.name == \"UDP\"",
];

/// Filters libwireshark takes but warns about, and what it says.
const WARNINGS: &[(&str, &str)] = &[
    ("bootp", "\"bootp\" is an old name for \"dhcp\""),
    (
        "_ws.expert.severity >= warning",
        "Interpreting the symbol ‹warning› as a Unsigned integer (32 bits) value string. \
         Writing value strings without double quotes is deprecated. \
         Please use ‹\"warning\"› instead",
    ),
];

/// Streams are looked for in the first packets of a file, and this many of a protocol compared.
const FOLLOW_FRAMES: u64 = 60;
const FOLLOW_EACH: usize = 3;

/// Filters about the selected packet: the one in the middle of the file.
const REFERENCES: &[&str] = &[
    "ip.src == ${ip.src}",
    "frame.len == ${frame.len} || tcp.stream == ${tcp.stream}",
];
/// Filters after which the frame layer of the first packets shown is compared.
const DISPLAYED: &[&str] = &["tcp", "udp", "frame.number > 1 && frame.len > 100"];
const DISPLAYED_FRAMES: usize = 20;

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

/// Trees compared in the app's default view (hidden items hidden) against `tshark -V`.
const PLAIN_FRAMES: usize = 100;
/// Packet separator for `tshark -V -S` (no label holds it).
/// Packets whose Info filter is compared with the list.
const OFFERED_FRAMES: usize = 30;

const PACKET_SEP: &str = "--packetide-oracle-packet--";
/// Bytes are compared for this many of the sampled frames.
const BYTES_FRAMES: usize = 2000;
/// Trees fetched again after the filters: dissecting a packet again must change nothing.
const DRIFT_FRAMES: usize = 32;
const SYNTHETIC: &str = "synthetic-multislice.pcap";
const SYNTHETIC_RECORDS: &str = "synthetic-records.pcapng";
/// Car network traffic (DoIP, SOME/IP, MACsec, IPsec...), which Wireshark's captures lack: with
/// its settings, and with SOME/IP's port set.
const AUTOMOTIVE: [&str; 2] = [
    "synthetic-automotive.pcap",
    "synthetic-automotive-someip.pcap",
];
const AUTOMOTIVE_PACKETS: u64 = 4000;

/// Every frame's tree is compared in files up to this size. Bigger files compare the
/// first `TREE_HEAD` frames, `TREE_SPREAD` evenly spaced ones and the last `TREE_TAIL`.
const TREE_ALL: u64 = 9000;
/// A read filter that keeps every frame but makes tshark build a protocol tree in its first
/// pass, as `--color` and `-Y` do anyway: so every comparison is with the same two passes. The
/// worker's first pass has no tree, like the GUI's, which no dissector should let show.
const FIRST_PASS_TREE: &str = "frame";
const COLUMNS: &str = "gui.column.format:\"No.\",\"%m\",\"Time\",\"%t\",\"Source\",\"%s\",\
    \"Destination\",\"%d\",\"Protocol\",\"%p\",\"Length\",\"%L\",\"Info\",\"%i\"";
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
    pub profile: Option<PathBuf>,
    pub jobs: Option<usize>,
    pub report: Option<PathBuf>,
    pub tree: bool,
    pub filters: bool,
    pub exports: bool,
    /// The worker is the Windows one, in Wine; tshark is this system's.
    pub wine: bool,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            corpus: None,
            worker: None,
            tshark: None,
            only: None,
            profile: None,
            jobs: None,
            report: None,
            tree: true,
            filters: true,
            exports: true,
            wine: false,
        }
    }
}

/// tshark's coloring rules: name -> (foreground, background), 8 bits a channel.
type Rules = BTreeMap<String, ([u8; 3], [u8; 3])>;

struct Ctx {
    worker: PathBuf,
    tshark: PathBuf,
    scratch: PathBuf,
    keys: PathBuf,
    tree: bool,
    filters: bool,
    exports: bool,
    wine: bool,
    rules: Rules,
    /// The type of each field.
    types: BTreeMap<String, String>,
    /// Files checked without the protocol index, and why.
    without_index: BTreeMap<String, String>,
    /// Differences (file, text) that come from tshark's first pass having trees.
    first_pass_tree: Vec<(String, String)>,
}

impl Ctx {
    fn indexed(&self, file: &Path) -> bool {
        let name = file.file_name().unwrap_or_default().to_string_lossy();
        !self.without_index.contains_key(&*name)
    }
}

#[derive(Default)]
struct Outcome {
    /// Frames whose final row was compared.
    final_rows: usize,
    /// Not a capture tshark can read: not counted.
    skipped: Option<String>,
    frames: u64,
    trees: usize,
    filters: usize,
    /// Filter runs where tshark matched at least one frame.
    filters_nonempty: usize,
    /// Of those, the per-file filters made from the file's own values: (runs, matched).
    derived: (usize, usize),
    /// Frames whose bytes were compared.
    bytes: usize,
    /// No./Time/Length were compared (Pass 0 reads the format).
    timing: bool,
    keyed: bool,
    /// (check, first difference)
    failures: Vec<(String, String)>,
    /// Previews (trees without the packets before them) compared.
    previews: usize,
    /// Previews that couldn't be: no interface yet, or a format tshark can't cut.
    no_preview: usize,
    /// Values, and filters the app makes for a field, a column or a conversation.
    offered: usize,
    /// Streams followed, and those of them with data.
    followed: (usize, usize),
    /// Rows and points of statistics compared.
    counted: usize,
    /// Exported files compared.
    exported: usize,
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
    // A folder per run: a second oracle run at the same time must not wipe this one's.
    let scratch = target
        .join("oracle")
        .join(format!("cache-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&scratch);
    std::fs::create_dir_all(&scratch)?;
    // The worker runs from its own folder: give it absolute paths.
    let scratch = std::fs::canonicalize(&scratch)?;

    // Both sides read the key tables Wireshark's test suite uses (802.11 passphrases, PSKs
    // and TKs, TLS RSA keys, ESP SAs, IKE, DTLS): a configuration folder of their own.
    let suite_config = corpus.parent().unwrap_or(&corpus).join("config");
    let keys = corpus.parent().unwrap_or(&corpus).join("keys");
    let config = scratch.join("config");
    let decryption_config = write_suite_config(&suite_config, &keys, &config)?;
    if let Some(p) = &o.profile {
        for e in std::fs::read_dir(p)? {
            let e = e?;
            let text = std::fs::read(e.path())?;
            let to = config.join(e.file_name());
            let mut all = std::fs::read(&to).unwrap_or_default();
            all.extend(text);
            std::fs::write(to, all)?;
        }
    }
    // SAFETY: nothing else runs yet; every worker and tshark started from here inherits it.
    unsafe { std::env::set_var("WIRESHARK_CONFIG_DIR", &config) };

    let exclusions = load_list("oracle-exclusions.txt");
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
    if o.only
        .as_ref()
        .is_none_or(|s| SYNTHETIC_RECORDS.contains(s.as_str()))
    {
        let p = scratch.join(SYNTHETIC_RECORDS);
        std::fs::write(&p, synthetic_records())?;
        files.push(p);
    }
    for n in AUTOMOTIVE {
        if o.only.as_ref().is_none_or(|s| n.contains(s.as_str())) {
            let p = scratch.join(n);
            let w = io::BufWriter::new(std::fs::File::create(&p)?);
            crate::automotive::write(w, AUTOMOTIVE_PACKETS)?;
            files.push(p);
        }
    }
    for (n, bytes) in damaged_captures() {
        if o.only.as_ref().is_none_or(|s| n.contains(s.as_str())) {
            let p = scratch.join(n);
            std::fs::write(&p, bytes)?;
            files.push(p);
        }
    }
    let (excluded, files): (Vec<PathBuf>, Vec<PathBuf>) = files
        .into_iter()
        .partition(|p| exclusions.contains_key(&name(p)));
    if files.is_empty() {
        return Err(io::Error::other("no captures to check"));
    }

    let rules = coloring_rules(&tshark)?;
    let fields = Command::new(&tshark).args(["-G", "fields"]).output()?;
    let types = String::from_utf8_lossy(&fields.stdout)
        .lines()
        .filter_map(|l| {
            let mut l = l.split('\t');
            (l.next()? == "F").then_some(())?;
            Some((l.nth(1)?.to_string(), l.next()?.to_string()))
        })
        .collect();
    let ctx = Arc::new(Ctx {
        rules,
        types,
        without_index: load_list("oracle-without-index.txt"),
        first_pass_tree: include_str!("../oracle-first-pass-tree.txt")
            .lines()
            .filter(|l| !l.starts_with('#'))
            .filter_map(|l| l.split_once('\t'))
            .map(|(f, d)| (f.into(), d.into()))
            .collect(),
        worker,
        tshark,
        keys: corpus.parent().unwrap_or(&corpus).join("keys"),
        scratch,
        tree: o.tree,
        filters: o.filters,
        exports: o.exports,
        wine: o.wine,
    });
    let mut failed_first = Vec::new();
    if let Some(d) = check_fields(&ctx)? {
        failed_first.push(d);
    }
    if ctx.filters {
        failed_first.extend(check_warnings(&ctx)?);
    }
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
                    let mut out = check_file(&ctx, f, i).unwrap_or_else(|e| Outcome {
                        failures: vec![("run".into(), e.to_string())],
                        ..Default::default()
                    });
                    let known = |d: &str| {
                        let mut all = ctx.first_pass_tree.iter();
                        all.any(|(file, text)| *file == name(f) && text == d)
                    };
                    out.failures.retain(|(_, d)| !known(d));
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
    let mut results = std::mem::take(&mut *results.lock().unwrap());
    if results.len() != files.len() {
        return Err(io::Error::other(format!(
            "only {} of {} files were checked",
            results.len(),
            files.len()
        )));
    }
    if !failed_first.is_empty() {
        let failures = failed_first.into_iter().map(|d| ("fields".into(), d));
        results.insert(
            "(any file)".into(),
            Outcome {
                failures: failures.collect(),
                ..Default::default()
            },
        );
    }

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
    let final_rows: usize = checked.iter().map(|(_, o)| o.final_rows).sum();
    let previews: usize = checked.iter().map(|(_, o)| o.previews).sum();
    let no_preview: usize = checked.iter().map(|(_, o)| o.no_preview).sum();
    let offered: usize = checked.iter().map(|(_, o)| o.offered).sum();
    let exported: usize = checked.iter().map(|(_, o)| o.exported).sum();
    let counted: usize = checked.iter().map(|(_, o)| o.counted).sum();
    let (followed, with_data) = checked
        .iter()
        .fold((0, 0), |a, (_, o)| (a.0 + o.followed.0, a.1 + o.followed.1));
    let timing = checked.iter().filter(|(_, o)| o.timing).count();
    let (derived_runs, derived_hit) = checked
        .iter()
        .fold((0, 0), |a, (_, o)| (a.0 + o.derived.0, a.1 + o.derived.1));
    let keyed = checked.iter().filter(|(_, o)| o.keyed).count();
    let mut r = String::new();
    let _ = writeln!(r, "# Oracle report\n");
    let _ = writeln!(r, "Reference: {version}  ");
    let _ = writeln!(r, "Corpus: `{}`  ", corpus.display());
    let _ = writeln!(
        r,
        "Decryption: {}  ",
        if decryption_config {
            "the test suite's key tables (802.11, TLS, DTLS, ESP, IKE) for every file"
        } else {
            "test/config not found, no key tables"
        }
    );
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
        "Coverage: {nonempty} of {filters} filter runs matched at least one frame in tshark \
         ({derived_hit} of the {derived_runs} made from each file's own field values); \
         bytes compared for {bytes} frames; final rows (columns and color) for {final_rows} frames; {previews} previews \
         ({no_preview} more could not be); {offered} field values and offered filters; {followed} followed streams ({with_data} with data); {counted} rows and points of statistics; {exported} exported files; No./Time/Length for {timing} files (the formats \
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
    if !excluded.is_empty() {
        let _ = writeln!(r, "## Excluded (xtask/oracle-exclusions.txt)\n");
        for p in &excluded {
            let _ = writeln!(r, "- {}: {}", name(p), exclusions[&name(p)]);
        }
        let _ = writeln!(r);
    }
    if !ctx.without_index.is_empty() {
        let _ = writeln!(
            r,
            "## Checked without the protocol index (xtask/oracle-without-index.txt)\n"
        );
        for (f, why) in &ctx.without_index {
            let _ = writeln!(r, "- {f}: {why}");
        }
        let _ = writeln!(r);
    }
    let _ = writeln!(
        r,
        "## Known differences of tshark's first pass (xtask/oracle-first-pass-tree.txt)\n"
    );
    for (f, d) in &ctx.first_pass_tree {
        let _ = writeln!(r, "- {f}: {d}");
    }
    let _ = writeln!(r, "\n## Not captures (tshark can't read them)\n");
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

/// Writes the test suite's UAT key tables (test/config/*.tmpl, both 802.11 variants
/// merged) into `dir`, as its conftest.py does, and turns 802.11 decryption on. Returns
/// false if the suite's config folder isn't there.
fn write_suite_config(suite: &Path, keys: &Path, dir: &Path) -> io::Result<bool> {
    std::fs::create_dir_all(dir)?;
    std::fs::write(dir.join("preferences"), "wlan.enable_decryption: TRUE\n")?;
    if !suite.is_dir() {
        return Ok(false);
    }
    let key_dir = format!("{}/", keys.display()).replace('\\', "\\x5c");
    let read = |n: &str| std::fs::read_to_string(suite.join(n)).unwrap_or_default();
    for uat in [
        "80211_keys",
        "dtlsdecrypttablefile",
        "esp_sa",
        "ssl_keys",
        "c1222_decryption_table",
        "ikev1_decryption_table",
        "ikev2_decryption_table",
    ] {
        let mut text = read(&format!("{uat}.tmpl"));
        if uat == "80211_keys" {
            text.push('\n');
            text.push_str(&read("80211_keys.user_tk_tmpl"));
        }
        std::fs::write(dir.join(uat), text.replace("TEST_KEYS_DIR", &key_dir))?;
    }
    Ok(true)
}

/// `xtask/<file>`: `capture<TAB>reason` per line, `#` comments. May not exist.
fn load_list(file: &str) -> BTreeMap<String, String> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(file);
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
        // The columns the app shows, whatever columns the profile has.
        .args(["-o", COLUMNS])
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

/// The same for a run that must work: 3 (can't open) and 14 (stopped in the middle) are what
/// the file is like; anything else leaves nothing to compare with.
fn tshark(ctx: &Ctx, prefs: &[String], args: &[&str]) -> io::Result<(bool, String, String)> {
    let (code, out, err) = tshark_code(ctx, prefs, args)?;
    if !matches!(code, 0 | 3 | 14) {
        return Err(io::Error::other(format!(
            "tshark exited with {code}: {} (tshark {})",
            err.trim(),
            args.join(" ")
        )));
    }
    Ok((code == 0, out, err))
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
    if name(file) == AUTOMOTIVE[1] {
        prefs.push(crate::automotive::SOMEIP_PORT.into());
    }
    prefs.push(SHOW_HIDDEN.into());

    // Columns, single pass.
    let (cols_code, cols_json, err) = tshark_code(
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
            "-e",
            "_ws.col.cls_time",
            "-e",
            "frame.protocols",
            "-e",
            "frame.coloring_rule.name",
            "--color",
        ],
    )?;
    let tshark_error = Some(
        err.lines()
            .filter(|l| !l.trim().is_empty() && !l.starts_with("Running as user"))
            .collect::<Vec<_>>()
            .join(" "),
    )
    .filter(|e| cols_code != 0 || e.contains("appears") || e.contains("cut short"));
    // tshark exits 0 (even with no packets), 3 for a file it can't open, or 14 for a read
    // error after some packets; anything else (a crash, a bad option) means there is
    // nothing to compare against.
    if !matches!(cols_code, 0 | 3 | 14) {
        out.failures.push((
            "tshark".into(),
            format!(
                "tshark exited with {cols_code}: {}",
                tshark_error.as_deref().unwrap_or("no message")
            ),
        ));
        return Ok(out);
    }
    let mut timing: Vec<[String; 3]> = Vec::new();
    let mut layers: Vec<[String; 2]> = Vec::new();
    let mut refused = None;
    let mut theirs: Vec<[String; 4]> = match serde_json::from_str::<serde_json::Value>(&cols_json) {
        Ok(v) => v
            .as_array()
            .map(|a| {
                a.iter()
                    .map(|p| {
                        timing.push(
                            ["frame.len", "frame.time_epoch", "_ws.col.cls_time"]
                                .map(|k| json_field(p, k)),
                        );
                        layers.push(
                            ["frame.protocols", "frame.coloring_rule.name"]
                                .map(|k| json_field(p, k)),
                        );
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
            let unreadable = cols_code == 3
                && (why.contains("isn't a capture file")
                    || why.contains("unknown file format")
                    || why.contains("isn't in a")
                    || why.contains("format that tshark understands")
                    || why.contains("doesn't exist"));
            // The app must refuse it too.
            if unreadable {
                refused = Some(why);
            }
            // No packets (an empty capture): compared like any other file, so the app
            // must show no rows either.
            Vec::new()
        }
        Err(e) => return Err(io::Error::other(format!("tshark JSON: {e}"))),
    };

    let mut padded = false;
    if let Some(plain) = plain_cols(ctx, &prefs, &path)?.filter(|p| p.len() == theirs.len()) {
        theirs = plain;
        padded = true;
    }

    let dir = ctx.scratch.join(idx.to_string());
    let mut cfg = EngineConfig::new(ctx.worker.clone(), file.to_path_buf(), dir.clone());
    cfg.prefs = prefs.clone();
    cfg.shortcuts = ctx.indexed(file);
    let indexed = cfg.shortcuts;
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
    // How the read ended: both without an error, or both with the same one.
    let why = match engine.state() {
        Pass1State::Failed(why) => Some(why),
        _ => None,
    };
    if refused.is_some() {
        if rows == 0 && why.is_some() && engine.file_packets() == Some(Err(())) {
            out.skipped = refused;
        } else {
            out.failures.push((
                "open".into(),
                format!("tshark can't: {refused:?}; ours: {rows} rows"),
            ));
        }
        drop(engine);
        let _ = std::fs::remove_dir_all(&dir);
        return Ok(out);
    }
    if !same_read_error(why.as_deref(), tshark_error.as_deref()) {
        out.failures.push((
            "read error".into(),
            format!(
                "ours: {}; tshark: {}",
                why.as_deref().unwrap_or("none"),
                tshark_error.as_deref().unwrap_or("none")
            ),
        ));
    }
    // The Delta column, which `-e` can't name: printed alone, a line for each packet.
    let mut delta = prefs.clone();
    delta.push("gui.column.format:\"Delta\",\"%Gt\"".into());
    let (_, deltas, _) = tshark(ctx, &delta, &["-r", &path])?;
    let deltas: Vec<&str> = deltas.lines().map(str::trim).collect();
    if let Some(d) = check_timing(ctx, &engine, file, &dir, &timing, &deltas, &mut out) {
        out.failures.push(("no/time/length".into(), d));
    }
    // Both refuse the file: nothing more to ask.
    if cols_code == 3 && engine.file_packets() == Some(Err(())) && theirs.is_empty() {
        let _ = std::fs::remove_dir_all(&dir);
        return Ok(out);
    }
    // Pass 1's record is written once the file's hash is known.
    engine.pass0_done();
    if !engine.quarantined().is_empty() {
        out.failures.push((
            "quarantine".into(),
            format!(
                "worker crashed on frames {:?} (0-based)",
                engine.quarantined()
            ),
        ));
    }
    if padded {
        for c in ours.iter_mut().flat_map(|r| &mut r[..3]) {
            *c = c.trim().to_string();
        }
    }
    if let Some(d) = diff_cols(&ours, &theirs) {
        out.failures.push(("columns".into(), d));
    }
    if indexed && let Some(d) = check_marks(&engine)? {
        out.failures.push(("row marks".into(), d));
    }
    if indexed && let Some(d) = check_protocols(ctx, &engine, &prefs, &path, &layers)? {
        out.failures.push(("protocols".into(), d));
    }
    let frames = theirs.len().min(ours.len()) as u64;
    let mut tree_seen: Vec<(u64, Flat)> = Vec::new();
    // Filters made from values this file's fields really have, so they match something.
    let mut derived: Vec<String> = Vec::new();
    let mut plain_sample: Vec<u64> = Vec::new();
    // Their fields, each with whether it is hidden by default.
    let mut hidden: Vec<Vec<(String, bool)>> = Vec::new();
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
        // --color: tshark applies the colouring rules, as the app does, and shows the match.
        let mut args = vec![
            "-2",
            "-R",
            FIRST_PASS_TREE,
            "--color",
            "-r",
            &path,
            "-T",
            "pdml",
        ];
        if !all {
            args.extend(["-Y", &filter]);
        }
        let (_, pdml, _) = tshark(ctx, &prefs, &args)?;
        let packets = parse_pdml_full(&pdml)?;
        derived = derived_filters(&pdml);
        let middle = sample[sample.len() / 2];
        plain_sample = sample.iter().take(PLAIN_FRAMES).copied().collect();
        for (frame, (theirs, more)) in sample.iter().zip(packets.iter()) {
            out.trees += 1;
            let mut mine = Vec::new();
            let mut nodes = Vec::new();
            tree_at(&engine, frame - 1, 0, 0, None, 0, &mut mine, &mut nodes)?;
            mask(&mut mine, !all);
            let mut theirs = theirs.clone();
            mask(&mut theirs, !all);
            if let Some(d) = diff_tree(&mine, &theirs) {
                out.failures.push((format!("tree #{frame}"), d));
                break;
            }
            // PDML doesn't mark hidden text items.
            if hidden.len() < plain_sample.len() {
                let named = nodes.iter().filter(|n| n.abbrev != "text");
                hidden.push(named.map(|n| (n.abbrev.clone(), n.hidden)).collect());
            }
            let sources = engine.bytes(frame - 1, Some(0), TIMEOUT)?.sources;
            if let Some(d) = diff_nodes(&nodes, more, &sources) {
                out.failures.push((format!("fields of #{frame}"), d));
                break;
            }
            if *frame == middle {
                for d in check_offers(ctx, &engine, &prefs, &path, middle, &nodes, more, &mut out)?
                {
                    out.failures.push((format!("offered for #{middle}"), d));
                }
                // Trees dropped by those questions are opened again below.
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
        let (_, theirs) = tshark_filter(ctx, &prefs, &path, FILTER_DURING_PASS1, None)?;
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
        let fixed = FILTERS.len();
        for (i, f) in FILTERS
            .iter()
            .copied()
            .chain(derived.iter().map(String::as_str))
            .enumerate()
        {
            out.filters += 1;
            let (d, nonempty) = check_filter(ctx, &engine, &prefs, &path, f, None)?;
            out.filters_nonempty += usize::from(nonempty);
            if i >= fixed {
                out.derived.0 += 1;
                out.derived.1 += usize::from(nonempty);
            }
            if let Some(d) = d {
                out.failures.push((format!("filter `{f}`"), d));
            }
        }
        for f in REFERENCES.iter().filter(|_| frames > 0) {
            let selected = frames.div_ceil(2);
            out.filters += 1;
            let (d, nonempty) = check_filter(ctx, &engine, &prefs, &path, f, Some(selected))?;
            out.filters_nonempty += usize::from(nonempty);
            if let Some(d) = d {
                out.failures
                    .push((format!("filter `{f}`, frame {selected} selected"), d));
            }
        }
        if frames <= TREE_ALL {
            for f in DISPLAYED {
                if let Some(d) = check_displayed(ctx, &engine, &prefs, &path, f, &mut out)? {
                    out.failures.push((format!("frame layer under `{f}`"), d));
                }
            }
        }
        // As the app does when the filter is cleared: every packet counts as displayed.
        let (tx, rx) = std::sync::mpsc::channel();
        engine.apply_filter("", 0, None, move |ev| {
            let _ = tx.send(ev);
        });
        if let Err(e) = collect_filter(&rx) {
            out.failures.push(("clearing the filter".into(), e));
        }
    }
    // The app's default view, hidden items hidden, against tshark's text tree.
    if ctx.tree && !plain_sample.is_empty() {
        let plain: Vec<String> = prefs
            .iter()
            .filter(|p| *p != SHOW_HIDDEN)
            .cloned()
            .collect();
        if let Some(d) =
            check_plain_trees(ctx, file, &dir.join("plain"), &plain, &path, &plain_sample)?
                .or(check_hidden(ctx, &hidden, &plain, &path, &plain_sample)?)
        {
            out.failures.push(("default view tree".into(), d));
        }
    }
    if ctx.filters {
        for d in check_follow(ctx, &engine, &prefs, &path, &mut out.followed)? {
            out.failures.push(("followed stream".into(), d));
        }
    }
    let run = |args: &[String]| {
        let mut all = vec!["-r", &path];
        all.extend(args.iter().map(String::as_str));
        Ok(tshark(ctx, &prefs, &all)?.1)
    };
    if ctx.filters {
        let times: Vec<Option<i128>> = timing
            .iter()
            .map(|t| t[1].replace('.', "").parse().ok())
            .collect();
        let in_order = times.windows(2).all(|t| t[0].is_some() && t[0] <= t[1]);
        for d in crate::stats::check(&engine, in_order, &mut out.counted, run)? {
            out.failures.push(("statistics".into(), d));
        }
    }
    if ctx.exports {
        let to = dir.join("export");
        for d in crate::exports::check(
            &engine,
            &to,
            frames,
            &name(file),
            ctx.indexed(file),
            ctx.wine,
            &mut out.exported,
            run,
        )? {
            out.failures.push(("export".into(), d));
        }
    }
    for d in check_final_rows(ctx, &engine, &prefs, &path, &mut out.final_rows)? {
        out.failures.push(("final rows".into(), d));
    }
    // Trees once more, after every filter pass: they must not have changed.
    if ctx.tree && !tree_seen.is_empty() {
        for (frame, before) in tree_seen.iter().take(DRIFT_FRAMES) {
            let mut again = Vec::new();
            our_tree(&engine, frame - 1, 0, None, 0, &mut again)?;
            mask(&mut again, sampled);
            if let Some(d) = diff_tree(&again, before) {
                out.failures.push((format!("tree #{frame}, again"), d));
                break;
            }
        }
    }
    let finished = engine.state() == Pass1State::Done;
    drop(engine);
    if finished && let Some(d) = check_reopen(ctx, file, &dir, &prefs, &ours)? {
        out.failures.push(("reopen".into(), d));
    }
    if ctx.filters {
        out.filters += 1;
        if let Some(d) = check_live(ctx, file, &dir.join("live"), &prefs, &path, frames)? {
            out.failures
                .push((format!("live filter `{FILTER_DURING_PASS1}`"), d));
        }
    }
    if ctx.tree && frames > 0 {
        for d in check_previews(ctx, file, &dir, &prefs, &path, frames, &mut out)? {
            out.failures.push(("preview".into(), d));
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
    Ok(out)
}

/// Opening a dissected file again: every row is there at once, from the cache, unchanged.
fn check_reopen(
    ctx: &Ctx,
    file: &Path,
    dir: &Path,
    prefs: &[String],
    before: &[[String; 4]],
) -> io::Result<Option<String>> {
    let mut cfg = EngineConfig::new(ctx.worker.clone(), file.to_path_buf(), dir.to_path_buf());
    cfg.prefs = prefs.to_vec();
    let engine = Engine::start(cfg, || {})?;
    if engine.state() != Pass1State::Done || engine.rows() != before.len() as u64 {
        return Ok(Some(format!(
            "{:?} with {} rows of {}",
            engine.state(),
            engine.rows(),
            before.len()
        )));
    }
    let mut rows = Vec::new();
    let mut b = 0;
    while let Some(block) = engine.block(b)?.filter(|b| !b.is_empty()) {
        for i in 0..block.len() {
            let r = block.row(i).unwrap();
            rows.push([r.src, r.dst, r.protocol, r.info].map(str::to_string));
        }
        b += 1;
    }
    Ok(diff_cols(&rows, before))
}

/// A filter over a capture that is still growing: what it has matched when the capture ends
/// is at least what both of tshark's passes match (reading the packets one at a time, and
/// knowing the whole file), and at most what either does: a packet is checked with those that
/// have come. One that only the first pass matches (a request whose answer came later) may be
/// checked after what made it match has changed.
/// (The app then runs the filter again over the finished file.)
fn check_live(
    ctx: &Ctx,
    file: &Path,
    dir: &Path,
    prefs: &[String],
    path: &str,
    frames: u64,
) -> io::Result<Option<String>> {
    let mut cfg = EngineConfig::new(ctx.worker.clone(), file.to_path_buf(), dir.to_path_buf());
    cfg.prefs = prefs.to_vec();
    cfg.live = true;
    cfg.start_paused = true;
    let engine = Engine::start(cfg, || {})?;
    let (tx, rx) = std::sync::mpsc::channel();
    let at = |step: u64| (frames * step).div_ceil(3);
    engine.advance(at(1));
    engine.apply_filter(FILTER_DURING_PASS1, 0, None, move |ev| {
        let _ = tx.send(ev);
    });
    let mut ours = Vec::new();
    if frames == 0 {
        engine.run_to_end();
    }
    // Three steps, each after the filter has caught up with the one before.
    let mut step = 1;
    loop {
        match rx.recv_timeout(TIMEOUT) {
            Ok(FilterEvent::Matches(m)) => ours.extend(m.into_iter().map(|f| f + 1)),
            Ok(FilterEvent::Progress {
                caught_up: true,
                scanned_to,
            }) => {
                while step <= 3 && scanned_to >= at(step) {
                    step += 1;
                }
                if step > 3 {
                    engine.run_to_end();
                } else {
                    engine.advance(at(step));
                }
            }
            Ok(FilterEvent::Progress { .. }) => {}
            Ok(FilterEvent::Done { error: Some(e), .. }) => return Ok(Some(e)),
            Ok(FilterEvent::Done { .. }) => break,
            Err(_) => return Ok(Some(format!("no answer after {} matches", ours.len()))),
        }
    }
    let args = [
        "-r",
        path,
        "--color",
        "-Y",
        FILTER_DURING_PASS1,
        "-T",
        "fields",
        "-e",
        "_ws.col.number",
    ];
    let (_, text, _) = tshark(ctx, prefs, &args)?;
    let one: Vec<u64> = text.lines().filter_map(|l| l.trim().parse().ok()).collect();
    let (_, two) = tshark_filter(ctx, prefs, path, FILTER_DURING_PASS1, None)?;
    let missing = one.iter().find(|n| !ours.contains(n) && two.contains(n));
    let extra = ours.iter().find(|n| !one.contains(n) && !two.contains(n));
    Ok(match (missing, extra) {
        (None, None) => None,
        (Some(n), _) => Some(format!("frame {n} is missing")),
        (_, Some(n)) => Some(format!("frame {n} matches in neither of tshark's passes")),
    })
}

/// Trees shown before Pass 1 reaches their packets, dissected without the packets before
/// them, against tshark's for a file with only that packet. The "Frame" layer is left out: it
/// counts packets and time from the start of the file.
fn check_previews(
    ctx: &Ctx,
    file: &Path,
    dir: &Path,
    prefs: &[String],
    path: &str,
    frames: u64,
    out: &mut Outcome,
) -> io::Result<Vec<String>> {
    use packetide_core::{cache, frames::FrameIndex};
    let mut failures = Vec::new();
    let o = cache::open_or_scan_in(file, dir, &Default::default(), Some(&ctx.worker))?;
    let idx = FrameIndex::open(&o.result.frames_idx_path)?;
    let mut cfg = EngineConfig::new(ctx.worker.clone(), file.to_path_buf(), dir.join("preview"));
    cfg.prefs = prefs.to_vec();
    cfg.start_paused = true;
    cfg.peek_distance = 0;
    let engine = Engine::start(cfg, || {})?;
    let mut sample = vec![1, frames.div_ceil(2), frames];
    sample.dedup();
    for frame in sample {
        let entry = idx.get(frame - 1)?;
        let one = dir.join("one.pcapng");
        let filter = format!("frame.number == {frame}");
        let _ = std::fs::remove_file(&one);
        // It may fail: some formats can't be written as pcapng.
        tshark_code(
            ctx,
            &[],
            &["-r", path, "-Y", &filter, "-w", &one.to_string_lossy()],
        )?;
        if !one.is_file() {
            out.no_preview += 1;
            continue;
        }
        let args = ["-r", &one.to_string_lossy(), "--color", "-T", "pdml"];
        let (_, pdml, _) = tshark(ctx, prefs, &args)?;
        let Some(mut theirs) = parse_pdml(&pdml)?.into_iter().next() else {
            out.no_preview += 1;
            continue;
        };
        let mut mine = Vec::new();
        let at = entry.block_offset();
        let mut nodes = Vec::new();
        if let Err(e) = tree_at(&engine, frame - 1, at, 0, None, 0, &mut mine, &mut nodes) {
            // The file describes the packet's interface further in: no preview, and it says so.
            if e.kind() != io::ErrorKind::WouldBlock {
                failures.push(format!("frame {frame}: {e}"));
            }
            out.no_preview += 1;
            continue;
        }
        let layers = |t: &mut Flat| {
            // A packet comment can come before the frame layer.
            let frame = t.iter().position(|n| n.1 == "frame").unwrap_or(0);
            let end = t.iter().skip(frame + 1).position(|n| n.0 == 0);
            t.drain(frame..end.map_or(t.len(), |e| frame + 1 + e));
            mask(t, true);
        };
        layers(&mut mine);
        layers(&mut theirs);
        // Lists of fragments name their packets, and there it is the first.
        for (_, _, label, _, _) in &mut theirs {
            *label = label
                .replace("#1(", &format!("#{frame}("))
                .replace("Frame: 1, payload:", &format!("Frame: {frame}, payload:"));
        }
        out.previews += 1;
        if let Some(d) = diff_tree(&mine, &theirs) {
            // Writing it as pcapng loses some of what a format says about a packet (the FCS
            // length of a pcap file): then as a pcap file.
            let one = dir.join("one.pcap");
            let to = one.to_string_lossy();
            tshark_code(
                ctx,
                &[],
                &["-r", path, "-Y", &filter, "-F", "pcap", "-w", &to],
            )?;
            let args = ["-r", &to, "--color", "-T", "pdml"];
            let (_, pdml, _) = tshark(ctx, prefs, &args)?;
            let whole = parse_pdml(&pdml)?.into_iter().next().map(|mut t| {
                layers(&mut t);
                t
            });
            if whole.as_ref() != Some(&mine) {
                failures.push(format!("frame {frame}: {d}"));
            }
        }
    }
    Ok(failures)
}

/// The text columns as Wireshark's packet list first has them: dissected without a protocol
/// tree, which `-e` would make tshark build. A few dissectors write something else then
/// ("Time Exceeded" and not why, in communityid.pcap.gz). None if a column has a tab in it.
fn plain_cols(ctx: &Ctx, prefs: &[String], path: &str) -> io::Result<Option<Vec<[String; 4]>>> {
    let mut prefs = prefs.to_vec();
    // Not Source next to Destination: tshark puts an arrow between those.
    prefs.push(
        "gui.column.format:\"Source\",\"%s\",\"Protocol\",\"%p\",\"Destination\",\"%d\",\"Info\",\"%i\"".into(),
    );
    let (_, text, _) = tshark(ctx, &prefs, &["-r", path, "-T", "tabs"])?;
    Ok(text
        .split_terminator('\n')
        .map(|l| {
            let c: Vec<&str> = l.split('\t').collect();
            let [src, proto, dst, info] = c[..].try_into().ok()?;
            // It pads these to line them up.
            Some([src.trim(), dst.trim(), proto.trim(), info].map(str::to_string))
        })
        .collect())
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

/// The rules in the global `coloring_rules.jsonc` tshark reads.
fn coloring_rules(tshark: &Path) -> io::Result<Rules> {
    let out = Command::new(tshark).args(["-G", "folders"]).output()?;
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    let dir = text
        .lines()
        .find_map(|l| l.strip_prefix("Global configuration:"))
        .ok_or_else(|| io::Error::other("tshark -G folders names no global configuration"))?;
    let text = std::fs::read_to_string(Path::new(dir.trim()).join("coloring_rules.jsonc"))?;
    let json: String = text
        .lines()
        .filter(|l| !l.trim_start().starts_with("//"))
        .collect();
    let list: Vec<BTreeMap<String, serde_json::Value>> =
        serde_json::from_str(&json).map_err(io::Error::other)?;
    let rgb = |v: &serde_json::Value| {
        let n = u32::from_str_radix(v.as_str()?.strip_prefix('#')?, 16).ok()?;
        Some([(n >> 16) as u8, (n >> 8) as u8, n as u8])
    };
    let mut rules = BTreeMap::new();
    for (name, r) in list.into_iter().flatten() {
        let (Some(fg), Some(bg)) = (rgb(&r["foreground"]), rgb(&r["background"])) else {
            return Err(io::Error::other(format!("coloring rule {name}: no colors")));
        };
        rules.insert(name, (fg, bg));
    }
    Ok(rules)
}

/// The colors and severities found along with the index, which the column blocks have: the same
/// as the rows' own, which [`check_final_rows`] compares with tshark's.
fn check_marks(engine: &Engine) -> io::Result<Option<String>> {
    let t = Instant::now();
    while !engine.marked() {
        if t.elapsed() > TIMEOUT {
            return Ok(Some("still missing".into()));
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    let (mut b, mut at) = (0, 0);
    while let Some(block) = engine.block(b)?.filter(|b| !b.is_empty()) {
        let mut i = 0;
        while i < block.len() {
            let rows = match engine.final_rows(at, (block.len() - i) as u32, TIMEOUT)? {
                Some(r) if !r.is_empty() => r,
                _ => return Ok(Some(format!("frame {}: no row", at + 1))),
            };
            for r in rows.iter().take(block.len() - i) {
                let mine = block.row(i).unwrap();
                if let Some(r) = r {
                    let mine = (mine.fg.zip(mine.bg), mine.severity);
                    let row = (r.color.map(|c| (c.fg, c.bg)), r.severity);
                    if mine != row {
                        return Ok(Some(format!("frame {}: {mine:?}, row {row:?}", at + 1)));
                    }
                }
                i += 1;
                at += 1;
            }
        }
        b += 1;
    }
    Ok((at != engine.rows()).then(|| format!("{at} rows of {}", engine.rows())))
}

/// Every row as the list shows it with the whole file known, against tshark's second pass:
/// the first difference in the columns and in the color.
fn check_final_rows(
    ctx: &Ctx,
    engine: &Engine,
    prefs: &[String],
    path: &str,
    compared: &mut usize,
) -> io::Result<Vec<String>> {
    let (_, json, _) = tshark(
        ctx,
        prefs,
        &[
            "-2",
            "-R",
            FIRST_PASS_TREE,
            "--color",
            "-r",
            path,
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
            "frame.coloring_rule.name",
            "-e",
            "tcp.stream",
            "-e",
            "udp.stream",
            "-e",
            "frame.protocols",
        ],
    )?;
    let packets: Vec<serde_json::Value> = if json.trim().is_empty() {
        Vec::new()
    } else {
        serde_json::from_str(&json).map_err(io::Error::other)?
    };
    let mut ours = Vec::new();
    while (ours.len() as u64) < engine.rows() {
        match engine.final_rows(ours.len() as u64, 4096, TIMEOUT)? {
            Some(r) if !r.is_empty() => ours.extend(r),
            _ => break,
        }
    }
    let mut out = Vec::new();
    if let Some(i) = ours.iter().position(Option::is_none) {
        out.push(format!("frame {} wasn't dissected again", i + 1));
    }
    let ours: Vec<_> = ours.into_iter().map(Option::unwrap_or_default).collect();
    // The filter for an Info cell finds the text the cell shows. (Text that a filter escapes
    // is left out.)
    let plain = |c: char| (' '..='~').contains(&c) && c != '"' && c != '\\';
    for (i, r) in ours.iter().enumerate().take(OFFERED_FRAMES) {
        if r.info.is_empty() || !r.info.chars().all(plain) {
            continue;
        }
        let filter = &engine.about(i as u64, Some(0), TIMEOUT)?.columns[3];
        if *filter != format!("_ws.col.info == \"{}\"", r.info) {
            out.push(format!(
                "frame {}: Info `{}`, its filter `{filter}`",
                i + 1,
                r.info
            ));
            break;
        }
    }
    let mine: Vec<[String; 4]> = ours
        .iter()
        .map(|r| [&r.src, &r.dst, &r.protocol, &r.info].map(String::clone))
        .collect();
    let theirs: Vec<[String; 4]> = packets.iter().map(json_cols).collect();
    out.extend(diff_cols(&mine, &theirs));
    *compared = ours.len();
    let rules: Vec<String> = packets
        .iter()
        .map(|p| json_field(p, "frame.coloring_rule.name"))
        .collect();
    out.extend(diff_colors(
        ctx,
        ours.iter().map(|r| r.color.map(|c| (c.fg, c.bg))),
        rules.iter().map(String::as_str),
    ));
    // The line in the No. column joins the packets of a conversation: those of a TCP or UDP
    // stream, unless a packet only quotes one (ICMP) or a protocol inside it has its own.
    let mut stream_of = BTreeMap::new();
    let mut conversation_of = BTreeMap::new();
    for (i, (r, p)) in ours.iter().zip(&packets).enumerate() {
        let (tcp, udp) = (json_field(p, "tcp.stream"), json_field(p, "udp.stream"));
        let stream = match (tcp.parse::<u32>(), udp.parse::<u32>()) {
            (Ok(n), Err(_)) if udp.is_empty() => ("tcp", n),
            (Err(_), Ok(n)) if tcp.is_empty() => ("udp", n),
            _ => continue,
        };
        let layers = json_field(p, "frame.protocols");
        let layers: Vec<&str> = layers.split(':').collect();
        let at = layers.iter().position(|l| *l == stream.0);
        if at.is_none_or(|at| at + 2 < layers.len()) || layers.iter().any(|l| l.contains("icmp")) {
            continue;
        }
        let c = r.conversation;
        if *stream_of.entry(c).or_insert(stream) != stream
            || *conversation_of.entry(stream).or_insert(c) != c
        {
            out.push(format!(
                "frame {}: conversation {c}, tshark {} stream {}",
                i + 1,
                stream.0,
                stream.1
            ));
            break;
        }
    }
    let severities = ours.iter().map(|r| r.severity).collect::<Vec<_>>();
    let theirs = tshark_severity(ctx, prefs, path)?;
    out.extend(diff_severity(&severities, &theirs));
    Ok(out)
}

/// Rows' colors against the rule tshark names for each packet.
fn diff_colors<'a>(
    ctx: &Ctx,
    ours: impl Iterator<Item = Option<([u16; 3], [u16; 3])>>,
    theirs: impl Iterator<Item = &'a str>,
) -> Option<String> {
    let hi = |c: [u16; 3]| c.map(|v| (v >> 8) as u8);
    let mut diffs = 0;
    let mut first = None;
    for (i, (a, rule)) in ours.zip(theirs).enumerate() {
        let want = ctx.rules.get(rule).copied();
        if want.is_none() && !rule.is_empty() {
            return Some(format!("frame {}: unknown rule `{rule}`", i + 1));
        }
        if a.map(|(fg, bg)| (hi(fg), hi(bg))) != want {
            diffs += 1;
            first.get_or_insert_with(|| format!("frame {}: ours {a:?}, tshark `{rule}`", i + 1));
        }
    }
    first.map(|f| format!("{diffs} rows' colors differ; first: {f}"))
}

/// The protocols kept for each packet, which decide what a filter has to look at: at least
/// those tshark lists for it.
fn check_protocols(
    ctx: &Ctx,
    engine: &Engine,
    prefs: &[String],
    path: &str,
    layers: &[[String; 2]],
) -> io::Result<Option<String>> {
    let t = Instant::now();
    while engine.indexing().is_some() {
        if t.elapsed() > TIMEOUT {
            return Err(io::Error::other("the protocol index timed out"));
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    let kept = packetide_core::protos::ProtosReader::open(&engine.session_dir());
    let mut theirs: BTreeMap<&str, Vec<u64>> = BTreeMap::new();
    for (i, l) in layers.iter().enumerate() {
        for p in l[0].split(':').filter(|p| !p.is_empty()) {
            let frames = theirs.entry(p).or_default();
            if frames.last() != Some(&(i as u64)) {
                frames.push(i as u64);
            }
        }
    }
    let known: std::collections::BTreeSet<String> = engine.protocols().into_iter().collect();
    for (p, frames) in theirs {
        // Not a protocol: a name a dissector gave one of its layers.
        if !known.contains(p) {
            continue;
        }
        let ours = kept.frames_with(p)?;
        let mut missing = frames
            .iter()
            .filter(|f| ours.binary_search(f).is_err())
            .peekable();
        if missing.peek().is_none() {
            continue;
        }
        // A dissector that was called and added nothing: no filter finds it in tshark either.
        let (_, matches) = tshark_filter(ctx, prefs, path, p, None)?;
        if let Some(f) = missing.find(|f| matches.contains(&(*f + 1))) {
            return Ok(Some(format!("frame {} has {p} in tshark", f + 1)));
        }
    }
    Ok(None)
}

/// What the tree says about each field besides its text: the bytes it takes in its data
/// source, and the severity of the expert items in it.
fn diff_nodes(ours: &[Node], theirs: &[More], sources: &[DataSource]) -> Option<String> {
    for (i, (a, b)) in ours.iter().zip(theirs).enumerate() {
        if a.severity != b.severity {
            return Some(format!(
                "node {i} `{}`: severity {}, tshark {}",
                a.label, a.severity, b.severity
            ));
        }
        if b.bytes.is_empty() {
            continue;
        }
        let source = usize::try_from(a.data_source)
            .ok()
            .and_then(|s| sources.get(s));
        let Some(source) = source else {
            return Some(format!("node {i} `{}`: no data source", a.label));
        };
        let from = (a.start as usize).min(source.data.len());
        let to = (from + a.len as usize).min(source.data.len());
        if !source.data[from..to].starts_with(&b.bytes) {
            return Some(format!(
                "node {i} `{}`: other bytes in source {} ({})",
                a.label, a.data_source, source.name
            ));
        }
    }
    None
}

/// Which items are hidden by default, in the trees that show them.
fn check_hidden(
    ctx: &Ctx,
    ours: &[Vec<(String, bool)>],
    plain: &[String],
    path: &str,
    frames: &[u64],
) -> io::Result<Option<String>> {
    let list: Vec<String> = frames.iter().map(u64::to_string).collect();
    let filter = format!("frame.number in {{{}}}", list.join(","));
    let mut args = vec!["-2", "-R", FIRST_PASS_TREE, "--color", "-r", path];
    args.extend(["-T", "pdml", "-Y", &filter]);
    let (_, pdml, _) = tshark(ctx, plain, &args)?;
    let theirs = pdml_hidden(&pdml)?;
    for ((frame, theirs), ours) in frames.iter().zip(theirs).zip(ours) {
        if let Some(i) = (0..ours.len().max(theirs.len())).find(|&i| ours.get(i) != theirs.get(i)) {
            return Ok(Some(format!(
                "frame {frame} field {i}, hidden: ours {:?}, tshark {:?}",
                ours.get(i),
                theirs.get(i)
            )));
        }
    }
    Ok(None)
}

/// What the app offers for a packet: the values it copies, the filters it makes from a field,
/// a column or a conversation, and the packets its fields refer to.
#[allow(clippy::too_many_arguments)]
fn check_offers(
    ctx: &Ctx,
    engine: &Engine,
    prefs: &[String],
    path: &str,
    frame: u64,
    nodes: &[Node],
    more: &[More],
    out: &mut Outcome,
) -> io::Result<Vec<String>> {
    const VALUES: usize = 12;
    let type_of = |n: &Node| ctx.types.get(&n.abbrev).map_or("", String::as_str);
    let mut failures = Vec::new();
    let mut filters: Vec<(String, String)> = Vec::new();
    // Fields the packet has once: tshark prints every value of a field on one line.
    let mut times: BTreeMap<&str, usize> = BTreeMap::new();
    for n in nodes {
        *times.entry(&n.abbrev).or_default() += 1;
    }
    let once: Vec<&Node> = nodes
        .iter()
        .filter(|n| times[n.abbrev.as_str()] == 1)
        // tshark prints 1 for one that has no value, the app its text.
        .filter(|n| type_of(n) != "FT_NONE")
        // It is about the packets displayed, and here tshark displays one.
        .filter(|n| n.abbrev != "frame.time_delta_displayed")
        .filter(|n| n.abbrev.contains('.') && !n.abbrev.starts_with(['_', '.']))
        .collect();
    let picked: Vec<&Node> = once
        .iter()
        .step_by(once.len().div_ceil(VALUES).max(1))
        .copied()
        .collect();
    let mut args = vec!["-2", "-R", FIRST_PASS_TREE, "--color", "-r", path];
    let this = format!("frame.number == {frame}");
    args.extend(["-Y", &this, "-T", "json"]);
    for n in &picked {
        args.extend(["-e", &n.abbrev]);
    }
    let theirs: serde_json::Value = if picked.is_empty() {
        serde_json::Value::Null
    } else {
        serde_json::from_str(&tshark(ctx, prefs, &args)?.1).map_err(io::Error::other)?
    };
    for n in &picked {
        out.offered += 1;
        let ours = match engine.value(frame - 1, Some(0), n.id, TIMEOUT) {
            Ok(v) => v,
            Err(e) => {
                failures.push(format!("value of {}: {e}", n.abbrev));
                continue;
            }
        };
        let theirs = json_field(&theirs[0], &n.abbrev);
        if ours.value != theirs {
            failures.push(format!(
                "{}: value `{}`, tshark `{theirs}`",
                n.abbrev, ours.value
            ));
        }
        if !ours.filter.is_empty() && filters.len() < 3 {
            filters.push((n.abbrev.clone(), ours.filter));
        }
    }
    let about = engine.about(frame - 1, Some(0), TIMEOUT)?;
    // Fields that are packet numbers, in the tree's order.
    let theirs: Vec<u32> = nodes
        .iter()
        .zip(more)
        .filter(|(n, _)| type_of(n) == "FT_FRAMENUM")
        .filter_map(|(_, m)| m.show.parse().ok())
        .collect();
    let ours: Vec<u32> = about.related.iter().map(|r| r.0).collect();
    out.offered += 1;
    if ours != theirs {
        failures.push(format!("related packets {ours:?}, tshark {theirs:?}"));
    }
    let columns = ["Source", "Destination", "Protocol", "Info"];
    filters.extend(columns.map(String::from).into_iter().zip(about.columns));
    filters.extend(about.conversations);
    for (what, f) in filters.into_iter().filter(|(_, f)| !f.is_empty()) {
        out.offered += 1;
        let (rejected, matches) = tshark_filter(ctx, prefs, path, &f, None)?;
        if let Some(r) = rejected {
            failures.push(format!("{what}: tshark rejects `{f}`: {}", r.message));
        } else if !matches.contains(&frame) {
            failures.push(format!("{what}: `{f}` doesn't match the packet in tshark"));
        }
    }
    Ok(failures)
}

/// An engine for a question that isn't about a file.
fn any_engine(ctx: &Ctx) -> io::Result<Engine> {
    let file = ctx.scratch.join("any.pcapng");
    std::fs::write(&file, synthetic_records())?;
    let dir = ctx.scratch.join("any");
    Engine::start(EngineConfig::new(ctx.worker.clone(), file, dir), || {})
}

/// Every protocol and field the filter bar suggests, with its type, against `tshark -G fields`.
fn check_fields(ctx: &Ctx) -> io::Result<Option<String>> {
    let (_, text, _) = tshark(ctx, &[], &["-G", "fields"])?;
    // Protocols that are off by default: neither suggested nor dissected.
    let (_, protocols, _) = tshark(ctx, &[], &["-G", "protocols"])?;
    let off: std::collections::BTreeSet<&str> = protocols
        .lines()
        .map(|l| l.split('\t').collect::<Vec<_>>())
        .filter(|l| l.get(3) == Some(&"F"))
        .filter_map(|l| l.get(2).copied())
        .collect();
    let mut theirs: Vec<[&str; 3]> = text
        .lines()
        .filter_map(|l| match l.split('\t').collect::<Vec<_>>()[..] {
            ["P", _, abbrev, ..] | ["F", _, _, _, abbrev, ..] if off.contains(abbrev) => None,
            ["P", name, abbrev, ..] => Some([abbrev, name, "Protocol"]),
            ["F", name, abbrev, kind, ..] => Some([abbrev, name, kind]),
            _ => None,
        })
        .collect();
    theirs.sort_unstable();
    let engine = any_engine(ctx)?;
    let fields = engine.fields(TIMEOUT)?;
    let mut ours: Vec<[&str; 3]> = fields
        .iter()
        .map(|f| [f.abbrev.as_str(), &f.name, &f.type_name])
        .collect();
    ours.sort_unstable();
    // One entry for each field of a name: a second of the same name isn't suggested again.
    theirs.dedup_by(|a, b| a[0] == b[0]);
    ours.dedup_by(|a, b| a[0] == b[0]);
    // A limit in a name is the C library's macro, with parentheses of its own or not: the
    // worker may be the Windows one.
    let plain =
        |f: Option<&[&str; 3]>| f.map(|f| f.map(|s| s.replace("((", "(").replace("))", ")")));
    let differ =
        (0..ours.len().max(theirs.len())).find(|&i| plain(ours.get(i)) != plain(theirs.get(i)));
    Ok(differ.map(|i| {
        format!(
            "{} fields, tshark {}; first difference: ours {:?}, tshark {:?}",
            ours.len(),
            theirs.len(),
            ours.get(i),
            theirs.get(i)
        )
    }))
}

/// tshark never prints a filter's warnings: they are what libwireshark's source says.
fn check_warnings(ctx: &Ctx) -> io::Result<Vec<String>> {
    let engine = any_engine(ctx)?;
    let mut out = Vec::new();
    let quiet = FILTERS.iter().map(|f| (*f, None));
    let quiet = quiet.filter(|(f, _)| WARNINGS.iter().all(|(w, _)| w != f));
    for (f, want) in quiet.chain(WARNINGS.iter().map(|(f, w)| (*f, Some(*w)))) {
        if let FilterCheck::Ok { warning } = engine.check_filter(f, TIMEOUT)?
            && warning.as_deref() != want
        {
            out.push(format!("filter `{f}`: warning {warning:?}, not {want:?}"));
        }
    }
    Ok(out)
}

/// The highest severity of each packet's expert items, as rows keep it (`PI_SEVERITY >> 20`).
/// Asked for alone: with a field of the frame layer in the list, that layer's items count too.
fn tshark_severity(ctx: &Ctx, prefs: &[String], path: &str) -> io::Result<Vec<u8>> {
    let mut args = vec!["-2", "-R", FIRST_PASS_TREE, "-r", path, "-T", "fields"];
    args.extend(["-e", "_ws.expert.severity", "-e", "_ws.col.number"]);
    let (_, text, _) = tshark(ctx, prefs, &args)?;
    let of = |l: &str| {
        let all = l.split('\t').next().unwrap_or_default();
        let all = all.split(',').filter_map(|v| v.parse::<u32>().ok());
        all.max().map_or(0, |v| (v >> 20) as u8)
    };
    Ok(text.lines().map(of).collect())
}

fn diff_severity(ours: &[u8], theirs: &[u8]) -> Option<String> {
    if ours.len() != theirs.len() {
        return Some(format!(
            "{} severities, tshark {}",
            ours.len(),
            theirs.len()
        ));
    }
    let i = ours.iter().zip(theirs).position(|(a, b)| a != b)?;
    Some(format!(
        "frame {}: severity {}, tshark {}",
        i + 1,
        ours[i],
        theirs[i]
    ))
}

/// tshark's matches for `f` after both passes, or why it rejects the filter.
fn tshark_filter(
    ctx: &Ctx,
    prefs: &[String],
    path: &str,
    f: &str,
    selected: Option<u64>,
) -> io::Result<(Option<Rejection>, Vec<u64>)> {
    let mut args = vec!["-2", "-R", FIRST_PASS_TREE, "-r", path, "-Y", f];
    let selected = selected.map(|n| n.to_string());
    if let Some(n) = &selected {
        args.extend(["--selected-frame", n]);
    }
    // tshark applies the coloring rules, which these fields show, only with --color.
    if f.contains("coloring_rule") {
        args.push("--color");
    }
    // Not frame.number: asking for a field of the frame layer makes tshark build that layer,
    // and then filters match expert items in it that they don't without.
    args.extend(["-T", "fields", "-e", "_ws.col.number"]);
    let (code, stdout, stderr) = tshark_code(ctx, prefs, &args)?;
    if !matches!(code, 0 | 3 | 4 | 14) {
        return Err(io::Error::other(format!(
            "tshark exited with {code} for `{f}`: {}",
            stderr.trim()
        )));
    }
    // WS_EXIT_INVALID_FILTER
    let rejected = (code == 4 && stdout.trim().is_empty()).then(|| Rejection::parse(&stderr, f));
    Ok((
        rejected,
        stdout
            .lines()
            .filter_map(|l| l.trim().parse().ok())
            .collect(),
    ))
}

/// Why tshark refuses a filter, and which characters of it (start, end) it underlines.
#[derive(Debug, PartialEq)]
struct Rejection {
    message: String,
    span: Option<(usize, usize)>,
}

impl Rejection {
    /// tshark prints the message, the filter indented by four, and `^~~` under the error.
    fn parse(stderr: &str, filter: &str) -> Self {
        let mut lines = stderr
            .lines()
            .filter(|l| !l.starts_with("Running as user"))
            .skip_while(|l| l.trim().is_empty());
        let first = lines.next().unwrap_or_default();
        let message = first.strip_prefix("tshark: ").unwrap_or(first).to_string();
        let marks = lines
            .skip_while(|l| l.strip_prefix("    ") != Some(filter))
            .nth(1);
        Self {
            message,
            span: marks.and_then(|m| {
                let start = m.find('^')?;
                Some((start.checked_sub(4)?, m.trim_end().len() - 4))
            }),
        }
    }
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
    engine.apply_filter(FILTER_DURING_PASS1, 0, None, move |ev| {
        let _ = tx.send(ev);
    });
    engine.run_to_end();
    collect_filter(&rx)
}

/// Whether the worker and tshark give the same reason for stopping to read a file.
fn same_read_error(ours: Option<&str>, theirs: Option<&str>) -> bool {
    match (ours, theirs) {
        (None, None) => true,
        (Some(a), Some(b)) => {
            // tshark: `tshark: The file "PATH" appears to be damaged or corrupt. (pcap: …)`;
            // the worker: `reading frame 5 failed: The file appears to be …: pcap: …`.
            let b = match b.split('"').collect::<Vec<_>>()[..] {
                [_, _, ref rest @ ..] => rest.join("\""),
                _ => b.to_string(),
            };
            let reason = b
                .split_once(" (")
                .and_then(|(_, d)| d.trim_end().strip_suffix(')'));
            match reason {
                Some(reason) => a.ends_with(reason),
                None => {
                    b.contains("cut short") && a.ends_with("Less data was read than was expected")
                }
            }
        }
        _ => false,
    }
}

/// Our matches (1-based), from a filter's event stream.
fn collect_filter(rx: &std::sync::mpsc::Receiver<FilterEvent>) -> Result<Vec<u64>, String> {
    let mut ours = Vec::new();
    loop {
        match rx.recv_timeout(TIMEOUT) {
            Ok(FilterEvent::Matches(m)) => ours.extend(m.into_iter().map(|f| f + 1)),
            Ok(FilterEvent::Progress { .. }) => {}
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
    selected: Option<u64>,
) -> io::Result<(Option<String>, bool)> {
    let (rejected, theirs) = tshark_filter(ctx, prefs, path, f, selected)?;
    let check = engine.check_filter(f, TIMEOUT)?;
    if let Some(theirs) = rejected {
        let d = match check {
            FilterCheck::Ok { .. } => {
                Some("tshark rejects this filter; the worker accepts it".into())
            }
            FilterCheck::Invalid { message, span } => {
                let ours = Rejection { message, span };
                (ours != theirs).then(|| format!("rejected with {ours:?}, by tshark {theirs:?}"))
            }
        };
        return Ok((d, false));
    }
    if let FilterCheck::Invalid { message, .. } = check {
        return Ok((
            Some(format!("worker rejects it: {message}")),
            !theirs.is_empty(),
        ));
    }
    let (tx, rx) = std::sync::mpsc::channel();
    engine.apply_filter(f, 0, selected.map(|n| n - 1), move |ev| {
        let _ = tx.send(ev);
    });
    let d = match collect_filter(&rx) {
        Err(e) => Some(e),
        Ok(ours) => diff_matches(&ours, &theirs),
    };
    Ok((d, !theirs.is_empty()))
}

/// Follows the streams the first packets are in, a few of each protocol, and compares them with
/// `tshark -z follow`.
fn check_follow(
    ctx: &Ctx,
    engine: &Engine,
    prefs: &[String],
    path: &str,
    counts: &mut (usize, usize),
) -> io::Result<Vec<String>> {
    let mut streams: Vec<(u64, StreamOf)> = Vec::new();
    for frame in 0..engine.dissected().min(FOLLOW_FRAMES) {
        for s in engine.about(frame, None, TIMEOUT)?.streams {
            let same = streams.iter().filter(|(_, o)| o.protocol == s.protocol);
            if same.clone().count() < FOLLOW_EACH && !same.clone().any(|(_, o)| *o == s) {
                streams.push((frame, s));
            }
        }
    }
    let mut out = Vec::new();
    for (frame, s) in streams {
        let (tx, rx) = std::sync::mpsc::channel();
        engine.follow(&s.protocol, Which::Of(frame), move |ev| {
            let _ = tx.send(ev);
        });
        let (mut stream, mut ours) = (Stream::default(), String::new());
        let error = loop {
            match rx.recv_timeout(TIMEOUT).map_err(io::Error::other)? {
                FollowEvent::Stream(s) => stream = s,
                FollowEvent::Data(parts) => {
                    for p in parts {
                        ours.push_str(if p.from_server { "\t" } else { "" });
                        ours.extend(p.data.iter().map(|b| format!("{b:02x}")));
                        ours.push('\n');
                    }
                }
                FollowEvent::Progress { .. } => {}
                FollowEvent::Done { error, .. } => break error,
            }
        };
        let what = format!("{} of #{}", s.protocol, frame + 1);
        if let Some(e) = error {
            out.push(format!("{what}: {e}"));
            continue;
        }
        if stream.filter != s.filter {
            out.push(format!("{what}: {} is not {}", stream.filter, s.filter));
        }
        counts.0 += 1;
        counts.1 += !ours.is_empty() as usize;
        // tshark can't follow a SIP call.
        if s.protocol == "sip" {
            continue;
        }
        let sub = stream.sub_stream.map_or(String::new(), |n| format!(",{n}"));
        let arg = format!("follow,{},raw,{}{sub}", s.protocol, stream.number);
        let (_, text, _) = tshark(ctx, prefs, &["-2", "-r", path, "-q", "-z", &arg])?;
        let mut lines = text.lines().skip_while(|l| !l.starts_with("Filter: "));
        // It selects by number; the app does so by the packet, which can say more.
        lines.next();
        for (n, end) in [(0, &stream.client), (1, &stream.server)] {
            let theirs = lines.next().unwrap_or_default();
            // With no data there are no addresses: tshark writes ":0" then.
            if !ours.is_empty() && !stream_end_is(theirs, n, end) {
                out.push(format!("{what}: node {n} is {end}, tshark: {theirs}"));
            }
        }
        let theirs: String = lines
            .take_while(|l| !l.starts_with("====="))
            .flat_map(|l| [l, "\n"])
            .collect();
        if ours != theirs {
            let at = ours.lines().zip(theirs.lines()).position(|(a, b)| a != b);
            out.push(format!(
                "{what}: {} parts, tshark {}; first difference at {at:?}",
                ours.lines().count(),
                theirs.lines().count()
            ));
        }
    }
    Ok(out)
}

fn stream_end_is(line: &str, n: u32, end: &str) -> bool {
    let theirs = line.strip_prefix(&format!("Node {n}: ")).unwrap_or(line);
    theirs == end || theirs.strip_suffix(":0") == Some(end)
}

/// Applies `f` and compares the "Frame" layer of the first packets it shows, which says how
/// long after the previous displayed packet each one came.
fn check_displayed(
    ctx: &Ctx,
    engine: &Engine,
    prefs: &[String],
    path: &str,
    f: &str,
    out: &mut Outcome,
) -> io::Result<Option<String>> {
    let (tx, rx) = std::sync::mpsc::channel();
    engine.apply_filter(f, 0, None, move |ev| {
        let _ = tx.send(ev);
    });
    let shown = match collect_filter(&rx) {
        Ok(m) => m,
        Err(e) => return Ok(Some(e)),
    };
    let args = [
        "-2",
        "-R",
        FIRST_PASS_TREE,
        "--color",
        "-r",
        path,
        "-T",
        "pdml",
        "-Y",
        f,
    ];
    let (_, pdml, _) = tshark(ctx, prefs, &args)?;
    let frame_layer = |t: Flat| -> Flat {
        let end = t.iter().skip(1).position(|n| n.0 == 0);
        t[..end.map_or(t.len(), |e| e + 1)].to_vec()
    };
    let theirs = parse_pdml(&pdml)?;
    if theirs.len() != shown.len() {
        return Ok(Some(format!(
            "{} packets shown, tshark {}",
            shown.len(),
            theirs.len()
        )));
    }
    for (frame, theirs) in shown.iter().zip(theirs).take(DISPLAYED_FRAMES) {
        out.trees += 1;
        let mut mine = Vec::new();
        our_tree(engine, frame - 1, 0, None, 0, &mut mine)?;
        if let Some(d) = diff_tree(&frame_layer(mine), &frame_layer(theirs)) {
            return Ok(Some(format!("frame {frame}: {d}")));
        }
    }
    Ok(None)
}

/// Captures with one thing wrong each.
fn damaged_captures() -> Vec<(&'static str, Vec<u8>)> {
    let good = synthetic_capture(6);
    let with = |more: &[u8]| [&good[..], more].concat();
    let record = |len: u32| {
        let mut r = Vec::new();
        for v in [1_700_000_100, 0, len, len] {
            r.extend(v.to_le_bytes());
        }
        r.resize(16 + len as usize, 0);
        r
    };
    let ng = synthetic_records();
    // Where each pcapng block starts.
    let mut blocks = Vec::new();
    let mut at = 0;
    while at < ng.len() {
        blocks.push(at);
        at += u32::from_le_bytes(ng[at + 4..at + 8].try_into().unwrap()) as usize;
    }
    let last = blocks[blocks.len() - 1];
    let mut trailer = ng.clone();
    *trailer.last_mut().unwrap() = 1;
    let mut iface = ng.clone();
    iface[last + 8] = 77;
    let mut length = ng.clone();
    length[last + 4] = 9;
    let mut caplen = ng.clone();
    caplen[last + 20..last + 24].copy_from_slice(&5000u32.to_le_bytes());
    // One bad block in the middle of good ones.
    let block = |kind: u32, body: &[u8]| {
        let len = 12 + body.len() as u32;
        let len = len.to_le_bytes();
        [&kind.to_le_bytes()[..], &len, body, &len].concat()
    };
    let u16s = |v: &[u16]| v.iter().flat_map(|v| v.to_le_bytes()).collect::<Vec<u8>>();
    let insert = |b: Vec<u8>| [&ng[..last], &b, &ng[last..]].concat();
    // The last packet, with options.
    let option = |code: u16, len: u16, body: &[u8]| {
        let old = &ng[last..];
        let body = [&old[8..old.len() - 4], &u16s(&[code, len]), body].concat();
        [&ng[..last], &block(6, &body), &ng[last..]].concat()
    };
    let mut version = good.clone();
    version[6..8].copy_from_slice(&3u16.to_le_bytes());
    let mut micros = good.clone();
    micros[28..32].copy_from_slice(&1_500_000u32.to_le_bytes());
    let mut section = ng.clone();
    section[14] = 1;
    // Two if_tsresol: libwiretap goes by the first.
    let idb = |link: u16, options: &[u8]| {
        let head = [&u16s(&[link, 0])[..], &0u32.to_le_bytes()].concat();
        [&ng[..blocks[1]], &block(1, &[&head[..], options].concat())].concat()
    };
    let packet = &ng[blocks[3]..blocks[4]];
    let resolution = [
        &u16s(&[9, 1])[..],
        &[6, 0, 0, 0],
        &u16s(&[9, 1]),
        &[9, 0, 0, 0],
    ]
    .concat();
    let resolution = [&idb(1, &resolution)[..], packet].concat();
    // ERF: its own clock, 100 s after the block's, and its own length.
    let erf = {
        let mut r = 0x8000_0000u32.to_le_bytes().to_vec();
        r.extend(1_700_000_100u32.to_le_bytes());
        r.extend([2, 4, 0, 18 + 44, 0, 0, 0, 60, 0, 0]);
        r.extend([0x02; 12]);
        r.extend([0x88, 0xb5]);
        r.resize(18 + 44, 0);
        r
    };
    let erf_pcap = {
        let mut f = good[..24].to_vec();
        f[20] = 197;
        for v in [1_700_000_000, 0, erf.len() as u32, erf.len() as u32] {
            f.extend(v.to_le_bytes());
        }
        f.extend(&erf);
        f
    };
    let erf_ng = {
        let us = 1_700_000_000_000_000u64;
        let mut b = Vec::new();
        for v in [
            0,
            (us >> 32) as u32,
            us as u32,
            erf.len() as u32,
            erf.len() as u32,
        ] {
            b.extend(v.to_le_bytes());
        }
        b.extend(&erf);
        b.resize(b.len().next_multiple_of(4), 0);
        [idb(197, &[]), block(6, &b)].concat()
    };
    vec![
        ("damaged-flags.pcapng", option(2, 2, &[0; 4])),
        ("damaged-hash.pcapng", option(3, 0, &[])),
        ("damaged-queue.pcapng", option(6, 8, &[0; 8])),
        ("damaged-option.pcapng", option(1, 400, b"abcd")),
        (
            "damaged-names.pcapng",
            insert(block(
                4,
                &[&u16s(&[1, 60])[..], &[10, 0, 0, 1], b"host"].concat(),
            )),
        ),
        (
            "damaged-secrets.pcapng",
            insert(block(
                10,
                &[
                    &0x544c_534bu32.to_le_bytes()[..],
                    &9999u32.to_le_bytes(),
                    b"CLIENT..",
                ]
                .concat(),
            )),
        ),
        ("damaged-statistics.pcapng", insert(block(5, &[0; 4]))),
        ("damaged-section.pcapng", section),
        ("odd-version.pcap", version),
        ("odd-microseconds.pcap", micros),
        ("odd-resolution.pcapng", resolution),
        ("erf.pcap", erf_pcap),
        ("erf.pcapng", erf_ng),
        ("damaged-garbage.pcap", with(&[0xff; 100])),
        ("damaged-cut.pcap", good[..good.len() - 7].to_vec()),
        ("damaged-twice.pcap", with(&good)),
        ("damaged-zeros.pcap", with(&[0; 8192])),
        ("damaged-huge.pcap", with(&record(300_000))),
        ("damaged-largest.pcap", with(&record(262_144))),
        ("damaged-trailer.pcapng", trailer),
        ("damaged-interface.pcapng", iface),
        ("damaged-length.pcapng", length),
        ("damaged-caplen.pcapng", caplen),
        ("damaged-cut.pcapng", ng[..ng.len() - 9].to_vec()),
    ]
}

/// No., Time, Delta and Length come from Pass 0's index: compare them with tshark's.
fn check_timing(
    ctx: &Ctx,
    engine: &Engine,
    file: &Path,
    dir: &Path,
    theirs: &[[String; 3]],
    deltas: &[&str],
    out: &mut Outcome,
) -> Option<String> {
    use packetide_core::{
        cache, frames::FrameIndex, pass0, pcapng::FrameIndexEntry, reltime::RelTime,
    };
    // Opened exactly as the app opens it (Pass 0 through its cache, decompressing first if
    // need be), and twice: the second open must reuse the index and agree.
    let p = pass0::Pass0Progress::default();
    let worker = Some(ctx.worker.as_path());
    let opened = cache::open_or_scan_in(file, dir, &p, worker).and_then(|o| {
        // As the app does once the dissection has read the whole file.
        match engine.file_packets() {
            Some(n) if n != Ok(o.result.frames) => {
                drop(o);
                cache::reindex(file, dir, &Default::default(), &ctx.worker)
            }
            _ => Ok(o),
        }
    });
    let r = match opened {
        Ok(o) => o.result,
        // tshark read no packet either (it reported a read error): both refuse the file.
        Err(_) if theirs.is_empty() => return None,
        Err(e) => return Some(format!("the app can't open it: {e}")),
    };
    match cache::open_or_scan_in(file, dir, &pass0::Pass0Progress::default(), worker) {
        Ok(o) if o.reused && o.result.frames == r.frames => {}
        Ok(o) => {
            return Some(format!(
                "reopen: reused {}, {} frames (first open {})",
                o.reused, o.result.frames, r.frames
            ));
        }
        Err(e) => return Some(format!("reopen failed: {e}")),
    }
    let idx = match FrameIndex::open(&r.frames_idx_path) {
        Ok(i) => i,
        Err(e) => return Some(format!("frames.idx: {e}")),
    };
    out.timing = true;
    if r.frames != theirs.len() as u64 {
        return Some(format!("{} frames, tshark {}", r.frames, theirs.len()));
    }
    let bytes = match packetide_core::positional_io::PositionalReader::open(&r.capture_path) {
        Ok(b) => b,
        Err(e) => return Some(format!("packet bytes: {e}")),
    };
    if deltas.len() != theirs.len() {
        return Some(format!(
            "tshark printed {} deltas for {} packets",
            deltas.len(),
            theirs.len()
        ));
    }
    let mut first = None;
    let mut before = None;
    for (i, [len, time, shown]) in theirs.iter().enumerate() {
        let e = match idx.get(i as u64) {
            Ok(e) => e,
            Err(err) => return Some(format!("frames.idx entry {}: {err}", i + 1)),
        };
        // The bytes the app's Bytes pane reads for a packet must be readable in full (a
        // format only libwiretap reads gets them from the worker, checked below).
        if !e.is_non_packet() && r.format != packetide_core::pcapng::CaptureFormat::Unknown {
            let mut buf = vec![0u8; e.cap_len as usize];
            match bytes.read_at(e.packet_offset(), &mut buf) {
                Ok(n) if n == buf.len() => {}
                Ok(n) => return Some(format!("frame {} bytes: read {n} of {}", i + 1, buf.len())),
                Err(err) => return Some(format!("frame {} bytes: {err}", i + 1)),
            }
        }
        let ours_len = e.orig_len.to_string();
        // A record with no time of its own (a MIME file, say) shows none.
        let ours_time = if e.has_ts() || !time.is_empty() {
            format!("{}.{:09}", e.ts_secs, e.nsecs())
        } else {
            String::new()
        };
        if ours_len != *len {
            return Some(format!("frame {} length {ours_len}, tshark {len}", i + 1));
        }
        // A fraction of a second or more: tshark's text for it is garbled.
        if ours_time != *time && !time.contains('(') {
            return Some(format!("frame {} time {ours_time}, tshark {time}", i + 1));
        }
        let digits = e.time_digits(&r.sections).unwrap_or(6);
        // tshark counts from what its buffer held for a packet without a time.
        let timed = e.has_ts() && before.is_none_or(|b: FrameIndexEntry| b.has_ts());
        let ours_delta = before
            .replace(e)
            .and_then(|b| RelTime::since(&b, &e, digits))
            .map_or(String::new(), |t| t.to_string());
        if ours_delta != deltas[i] && !deltas[i].contains('(') && timed {
            return Some(format!(
                "frame {} Delta column {ours_delta:?}, tshark {:?}",
                i + 1,
                deltas[i]
            ));
        }
        // The Time column as the app shows it. For a record without a time (the app shows
        // "-") tshark prints what its buffer held before.
        if !e.has_ts() {
            continue;
        }
        let ours_shown = {
            let first = *first.get_or_insert((e.ts_secs, e.nsecs()));
            RelTime::between(first, &e, digits).to_string()
        };
        if ours_shown != *shown && !shown.contains('(') {
            return Some(format!(
                "frame {} Time column {ours_shown}, tshark {shown}",
                i + 1
            ));
        }
    }
    None
}

/// Every data source's name and bytes (frame, reassembled, decrypted) against `tshark -x`.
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
        let ours: Vec<(String, Vec<u8>)> = engine
            .bytes(frame - 1, Some(0), TIMEOUT)?
            .sources
            .into_iter()
            .map(|s| (s.name, s.data))
            .filter(|(_, d)| !d.is_empty())
            .collect();
        let theirs: Vec<_> = theirs.iter().filter(|(_, d)| !d.is_empty()).collect();
        if ours.len() != theirs.len() {
            return Ok(Some(format!(
                "frame {frame}: {} data sources, tshark {}",
                ours.len(),
                theirs.len()
            )));
        }
        for (k, ((name, a), (header, b))) in ours.iter().zip(theirs).enumerate() {
            // tshark names them only where there are several.
            if !header.is_empty()
                && *header
                    != format!(
                        "{name} ({} byte{}):",
                        a.len(),
                        if a.len() == 1 { "" } else { "s" }
                    )
            {
                return Ok(Some(format!(
                    "frame {frame} source {k}: named `{name}`, tshark `{header}`"
                )));
            }
            if a != b {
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

/// Splits `tshark -x` output into packets, each a list of data sources' headers and bytes.
fn parse_hex_dumps(text: &str) -> Vec<Vec<(String, Vec<u8>)>> {
    let mut packets = Vec::new();
    let mut cur: Vec<(String, Vec<u8>)> = Vec::new();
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
            cur.push((line.to_string(), Vec::new()));
            open = true;
            continue;
        }
        if !open
            || u64::from_str_radix(&line[..off_len], 16) == Ok(0)
                && cur.last().is_some_and(|c| !c.1.is_empty())
        {
            cur.push(Default::default());
            open = true;
        }
        let hex = line.get(off_len + 2..).unwrap_or("");
        let hex = &hex[..hex.len().min(16 * 3 - 1)];
        let src = &mut cur.last_mut().unwrap().1;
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

/// A pcapng mixing packets with the records libwiretap also numbers as frames: a systemd
/// journal entry and Sysdig events (own timestamps), custom blocks (none), a Wireshark
/// process-information block (not a frame), and a Bluetooth H4 interface whose 4-byte
/// pseudo-header Wireshark strips.
fn synthetic_records() -> Vec<u8> {
    fn block(out: &mut Vec<u8>, kind: u32, body: &[u8]) {
        let pad = (4 - body.len() % 4) % 4;
        let len = (12 + body.len() + pad) as u32;
        out.extend(kind.to_le_bytes());
        out.extend(len.to_le_bytes());
        out.extend(body);
        out.extend(std::iter::repeat_n(0u8, pad));
        out.extend(len.to_le_bytes());
    }
    fn epb(out: &mut Vec<u8>, iface: u32, us: u64, data: &[u8]) {
        let mut b = Vec::new();
        b.extend(iface.to_le_bytes());
        b.extend(((us >> 32) as u32).to_le_bytes());
        b.extend((us as u32).to_le_bytes());
        b.extend((data.len() as u32).to_le_bytes());
        b.extend((data.len() as u32).to_le_bytes());
        b.extend(data);
        block(out, 6, &b);
    }
    fn sysdig(out: &mut Vec<u8>, kind: u32, ns: u64, data: &[u8]) {
        let (flags, nparams) = (matches!(kind, 0x208 | 0x217), matches!(kind, 0x216 | 0x217));
        let mut b = Vec::new();
        b.extend(1u16.to_le_bytes()); // cpu
        if flags {
            b.extend(0u32.to_le_bytes());
        }
        b.extend(ns.to_le_bytes());
        b.extend(4242u64.to_le_bytes()); // thread
        let hdr = 22 + if nparams { 4 } else { 0 };
        b.extend(((hdr + data.len()) as u32).to_le_bytes());
        b.extend(1u16.to_le_bytes()); // event type
        if nparams {
            b.extend(0u32.to_le_bytes());
        }
        b.extend(data);
        block(out, kind, &b);
    }
    let mut out = Vec::new();
    let mut shb = Vec::new();
    shb.extend(0x1A2B_3C4Du32.to_le_bytes());
    shb.extend(1u16.to_le_bytes());
    shb.extend(0u16.to_le_bytes());
    shb.extend((-1i64).to_le_bytes());
    block(&mut out, 0x0A0D_0D0A, &shb);
    for linktype in [1u16, 201] {
        let mut idb = Vec::new();
        idb.extend(linktype.to_le_bytes());
        idb.extend(0u16.to_le_bytes());
        idb.extend(65535u32.to_le_bytes());
        block(&mut out, 1, &idb);
    }
    let base = 1_700_000_000_000_000u64;
    let eth: Vec<u8> = [
        &[0xff; 6][..],
        &[0x00, 0x11, 0x22, 0x33, 0x44, 0x55],
        &[0x08, 0x06],
        &[0x00, 0x01, 0x08, 0x00, 0x06, 0x04, 0x00, 0x01],
        &[0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 10, 0, 0, 1],
        &[0; 6],
        &[10, 0, 0, 2],
    ]
    .concat();
    epb(&mut out, 0, base, &eth);
    let entry =
        b"__REALTIME_TIMESTAMP=1700000002123456\nMESSAGE=hello from the journal\nPRIORITY=6\n";
    block(&mut out, 9, entry);
    let mut cb = 32473u32.to_le_bytes().to_vec(); // example PEN (RFC 5612)
    cb.extend(b"opaque custom data");
    block(&mut out, 0x0BAD, &cb);
    let mut pib = 32622u32.to_le_bytes().to_vec();
    pib.extend(3u32.to_le_bytes()); // process information: kept by libwiretap
    pib.extend(8u32.to_le_bytes());
    pib.extend([0u8; 8]);
    block(&mut out, 0x0BAD, &pib);
    // H4 with direction pseudo-header: HCI command Reset.
    epb(
        &mut out,
        1,
        base + 3_000_000,
        &[0, 0, 0, 0, 0x01, 0x03, 0x0c, 0x00],
    );
    sysdig(&mut out, 0x204, 1_700_000_004_000_000_001, &[1, 2, 3, 4, 5]);
    sysdig(&mut out, 0x217, 1_700_000_005_000_000_002, &[9; 7]);
    let mut nc = 32473u32.to_le_bytes().to_vec();
    nc.extend(b"do not copy");
    block(&mut out, 0x4000_0BAD, &nc);
    epb(&mut out, 0, base + 6_000_000, &eth);
    out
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

/// Filters built from the fields in `pdml`: for each of up to `DERIVED_PROTOCOLS`
/// protocols, its first field's value (`name == value`), a range on it when it's a
/// number, and the protocol itself, negated for one in three. They match frames by
/// construction, so they test the filter engine where the fixed list matches nothing.
/// Then a few compounds of the first two protocols' values: `!a`, `a && b`, `a || !b`,
/// which mostly match too, and test negation and logic on real values.
fn derived_filters(pdml: &str) -> Vec<String> {
    const DERIVED_PROTOCOLS: usize = 8;
    let mut r = quick_xml::Reader::from_str(pdml);
    let mut seen = std::collections::BTreeSet::new();
    let mut out = Vec::new();
    let mut values: Vec<String> = Vec::new();
    loop {
        let e = match r.read_event() {
            Ok(Event::Start(e)) | Ok(Event::Empty(e)) if e.name().as_ref() == b"field" => e,
            Ok(Event::Eof) | Err(_) => break,
            _ => continue,
        };
        let attr = |k: &str| -> String {
            e.try_get_attribute(k)
                .ok()
                .flatten()
                .and_then(|a| a.unescape_value().ok().map(|v| v.into_owned()))
                .unwrap_or_default()
        };
        let name = attr("name");
        let show = attr("show");
        let proto = name.split('.').next().unwrap_or("").to_string();
        if !name.contains('.')
            || name.starts_with("_ws.")
            || proto == "frame"
            || show.is_empty()
            || show.len() > 64
            || show.contains(['\n', '\r'])
            || seen.contains(&proto)
        {
            continue;
        }
        seen.insert(proto.clone());
        let number = show.parse::<u64>().ok().or_else(|| {
            show.strip_prefix("0x")
                .and_then(|h| u64::from_str_radix(h, 16).ok())
        });
        let address = show.len() > 2
            && show
                .chars()
                .all(|c| c.is_ascii_hexdigit() || c == ':' || c == '.')
            && show.contains([':', '.']);
        let value = if number.is_some() || address {
            show.clone()
        } else {
            format!("\"{}\"", show.replace('\\', "\\\\").replace('"', "\\\""))
        };
        out.push(format!("{name} == {value}"));
        values.push(format!("{name} == {value}"));
        if let Some(n) = number {
            out.push(format!(
                "{name} >= {} && {name} <= {}",
                n.saturating_sub(1),
                n + 1
            ));
        }
        out.push(if seen.len() % 3 == 0 {
            format!("!{proto}")
        } else {
            proto
        });
        if seen.len() >= DERIVED_PROTOCOLS {
            break;
        }
    }
    if let [a, b, ..] = values.as_slice() {
        out.push(format!("!({a})"));
        out.push(format!("({a}) && ({b})"));
        out.push(format!("({a}) || !({b})"));
    }
    out
}

/// Trees as the app shows them by default (hidden items hidden), in a session of their own,
/// against `tshark -V`, which prints the same view: (depth, label) per line.
fn check_plain_trees(
    ctx: &Ctx,
    file: &Path,
    dir: &Path,
    prefs: &[String],
    path: &str,
    frames: &[u64],
) -> io::Result<Option<String>> {
    let mut cfg = EngineConfig::new(ctx.worker.clone(), file.to_path_buf(), dir.to_path_buf());
    cfg.prefs = prefs.to_vec();
    cfg.shortcuts = ctx.indexed(file);
    let engine = Engine::start(cfg, || {})?;
    let t = Instant::now();
    while engine.state() == Pass1State::Running {
        if t.elapsed() > TIMEOUT {
            return Err(io::Error::other("Pass 1 timed out"));
        }
        std::thread::sleep(Duration::from_millis(5));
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
        &[
            "-2",
            "-R",
            FIRST_PASS_TREE,
            "--color",
            "-r",
            path,
            "-V",
            "-S",
            PACKET_SEP,
            "-Y",
            &filter,
        ],
    )?;
    // Per packet: the tree lines. Under each `Data` item tshark prints a blank line and a
    // hex dump (epan/print.c), which the app shows in its Bytes pane instead.
    let hex_dump = |l: &str| {
        l.split_once("  ")
            .is_some_and(|(off, _)| off.len() >= 4 && off.chars().all(|c| c.is_ascii_hexdigit()))
    };
    let theirs: Vec<Vec<String>> = text
        .split(&format!("{PACKET_SEP}\n"))
        .map(|p| {
            p.lines()
                .filter(|l| !l.is_empty() && !hex_dump(l))
                .map(str::to_string)
                .collect::<Vec<_>>()
        })
        .filter(|p| !p.is_empty())
        .collect();
    if theirs.len() != frames.len() {
        return Ok(Some(format!(
            "tshark printed {} of {} packets",
            theirs.len(),
            frames.len()
        )));
    }
    for (frame, theirs) in frames.iter().zip(&theirs) {
        let mut mine = Vec::new();
        text_tree(&engine, frame - 1, 0, 0, &mut mine)?;
        if let Some(i) = (0..mine.len().max(theirs.len())).find(|&i| mine.get(i) != theirs.get(i)) {
            return Ok(Some(format!(
                "frame {frame} line {}: ours {:?}, tshark {:?}",
                i + 1,
                mine.get(i),
                theirs.get(i)
            )));
        }
    }
    Ok(None)
}

/// Every node's line, depth first, as `tshark -V` prints it (4 spaces a level).
fn text_tree(
    engine: &Engine,
    frame0: u64,
    parent: u32,
    depth: usize,
    out: &mut Vec<String>,
) -> io::Result<()> {
    for n in engine.tree(frame0, Some(0), parent, TIMEOUT)?.nodes {
        out.push(format!("{}{}", "    ".repeat(depth), n.label));
        if n.has_children {
            text_tree(engine, frame0, n.id, depth + 1, out)?;
        }
    }
    Ok(())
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
    let nodes = &mut Vec::new();
    tree_at(engine, frame0, 0, parent, parent_start, depth, out, nodes)
}

/// The same for a packet Pass 1 may not have reached, `at` its offset in the file, with the
/// nodes as the worker sent them.
#[allow(clippy::too_many_arguments)]
fn tree_at(
    engine: &Engine,
    frame0: u64,
    at: u64,
    parent: u32,
    parent_start: Option<u32>,
    depth: usize,
    out: &mut Flat,
    nodes: &mut Vec<Node>,
) -> io::Result<()> {
    let t = engine.tree(frame0, Some(at), parent, TIMEOUT)?;
    for n in t.nodes {
        nodes.push(n.clone());
        let label = if n.generated {
            n.label
                .strip_prefix('[')
                .and_then(|l| l.strip_suffix(']'))
                .unwrap_or(&n.label)
                .to_string()
        } else {
            n.label
        };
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
            tree_at(
                engine,
                frame0,
                at,
                n.id,
                Some(n.start),
                depth + 1,
                out,
                nodes,
            )?;
        }
    }
    Ok(())
}

/// What PDML says about an item besides [`Flat`].
#[derive(Clone, Debug, Default)]
struct More {
    /// Its bytes in its data source; empty for none.
    bytes: Vec<u8>,
    /// Its value as a filter shows it.
    show: String,
    /// The highest of the expert items in it.
    severity: u8,
}

fn parse_pdml(xml: &str) -> io::Result<Vec<Flat>> {
    Ok(parse_pdml_full(xml)?.into_iter().map(|p| p.0).collect())
}

/// Every named item of each packet in tree order, and whether it is hidden.
fn pdml_hidden(xml: &str) -> io::Result<Vec<Vec<(String, bool)>>> {
    let mut r = quick_xml::Reader::from_str(xml);
    let mut out: Vec<Vec<(String, bool)>> = Vec::new();
    // tshark's own summary of the packet, before its tree.
    let mut geninfo = false;
    loop {
        match r.read_event().map_err(io::Error::other)? {
            Event::Start(e) | Event::Empty(e) => match e.name().as_ref() {
                b"packet" => out.push(Vec::new()),
                b"proto" | b"field" => {
                    let attr = |k: &str| {
                        let a = e.try_get_attribute(k).ok().flatten();
                        a.and_then(|a| a.unescape_value().ok().map(|v| v.into_owned()))
                            .unwrap_or_default()
                    };
                    let name = attr("name");
                    geninfo |= name == "geninfo";
                    if !name.is_empty()
                        && name != "fake-field-wrapper"
                        && !geninfo
                        && let Some(p) = out.last_mut()
                    {
                        p.push((name, attr("hide") == "yes"));
                    }
                }
                _ => {}
            },
            Event::End(e) if e.name().as_ref() == b"proto" => geninfo = false,
            Event::Eof => return Ok(out),
            _ => {}
        }
    }
}

/// One flattened tree per `<packet>`, without `geninfo` and hidden fields. PDML wraps a
/// top-level item that isn't a protocol in a nameless `fake-field-wrapper`; that wrapper
/// is not part of the tree and is dropped.
fn parse_pdml_full(xml: &str) -> io::Result<Vec<(Flat, Vec<More>)>> {
    let mut r = quick_xml::Reader::from_str(xml);
    let mut packets = Vec::new();
    let mut cur: Flat = Vec::new();
    let mut more: Vec<More> = Vec::new();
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
                        more = Vec::new();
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
                                // A bit field's `value` is the number, not its bytes.
                                let raw = match attr(e, "unmaskedvalue") {
                                    v if v.is_empty() => attr(e, "value"),
                                    v => v,
                                };
                                let show = attr(e, "show");
                                let severity: u32 = match name.as_str() {
                                    "_ws.expert.severity" => show.parse().unwrap_or(0),
                                    _ => 0,
                                };
                                let severity = (severity >> 20) as u8;
                                // It is said of the items it is in.
                                let mut d = depth;
                                for (n, m) in cur.iter().zip(&mut more).rev() {
                                    if severity > 0 && n.0 < d {
                                        d = n.0;
                                        // The expert item itself doesn't carry it.
                                        if n.1 == "_ws.expert" {
                                            continue;
                                        }
                                        m.severity = m.severity.max(severity);
                                    }
                                }
                                more.push(More {
                                    bytes: unhex(&raw),
                                    show,
                                    severity: 0,
                                });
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
                b"packet" => packets.push((std::mem::take(&mut cur), std::mem::take(&mut more))),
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

/// The bytes PDML prints in hexadecimal; none for a remark in their place.
fn unhex(s: &str) -> Vec<u8> {
    let digits = s.bytes().all(|c| c.is_ascii_hexdigit()) && s.len().is_multiple_of(2);
    let bytes = (0..if digits { s.len() } else { 0 }).step_by(2);
    bytes
        .filter_map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
        .collect()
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
