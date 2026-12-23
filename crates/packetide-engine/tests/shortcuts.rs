//! Filters skip packets that can't match: by the protocol index, by a byte search, by what
//! earlier filters matched. None of that may ever lose a match, so random filters run with and
//! without the shortcuts (without them every packet is dissected as `tshark -2 -Y` does, which
//! `xtask oracle` checks) and must match the same packets.
//!
//! `PACKETIDE_FUZZ_CASES` (filters per capture) and `PACKETIDE_FUZZ_ALL=1` (every capture of the
//! corpus rather than a few) make it look harder.
mod common;
use common::*;
use packetide_engine::*;
use proptest::prelude::*;
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

const T: Duration = Duration::from_secs(20);

/// None: libwiretap can't read the file.
fn try_open(worker: &Path, cap: &Path, dir: &Path, shortcuts: bool) -> Option<Engine> {
    let w = Waker::default();
    let mut cfg = EngineConfig::new(worker.into(), cap.into(), dir.into());
    cfg.shortcuts = shortcuts;
    let e = Engine::start(cfg, w.callback()).unwrap();
    w.wait_until("pass 1", || e.state() != Pass1State::Running);
    if e.state() != Pass1State::Done && e.rows() == 0 {
        return None;
    }
    w.wait_until("the session", || e.session_done());
    w.wait_until("the protocol index", || e.indexing().is_none());
    Some(e)
}

fn open(worker: &Path, cap: &Path, dir: &Path) -> Engine {
    try_open(worker, cap, dir, true).unwrap()
}

/// Things to say about packets, from what is in them.
fn atoms(e: &Engine) -> Vec<String> {
    let mut out: Vec<String> = [
        "frame",
        "tcp",
        "udp",
        "ip",
        "ipv6",
        "eth",
        "dns",
        "http",
        "tls",
        "data",
        "dtls",
        "quic",
        "_ws.malformed",
        "_ws.short",
        "_ws.expert",
        "tcp.analysis.flags",
        "tcp.reassembled_in",
        "tcp.segments",
        "ip.reassembled_in",
        "http.host",
        "_ws.expert.severity >= \"Warning\"",
        "tcp.port > 0",
        "ip.addr != 1.2.3.4",
        "eth.addr[0:3] == 00:00:00",
        "_ws.col.info contains \"a\"",
        "_ws.col.protocol == \"TCP\"",
        "frame.time_delta_displayed > 0.01",
        "frame.len > 100",
        "frame.coloring_rule.name",
        "frame.protocols contains \"tcp\"",
        "tcp.stream eq 0",
        "all tcp.port > 1000",
        "count(ip.addr) == 0",
        "max(tcp.len, udp.length) > 50",
        "lower(http.host) != \"x\"",
        "len(tcp.payload) > 10",
        "tcp.seq + 1 > 5",
        "tcp.len & 1",
        "tcp.port in {80, 443, 1..99}",
        "tcp.port not in {80, 443}",
        "@ip.src == 00:00:00:00",
        "frame matches \"[0-9]{2}\"",
        "http.request or http.response",
        "abs(tcp.len) >= 0",
        "string(ip.src) matches \"1$\"",
    ]
    .map(String::from)
    .into();
    let types: std::collections::HashMap<_, _> = e
        .fields(T)
        .unwrap()
        .iter()
        .map(|f| (f.abbrev.clone(), f.type_name.clone()))
        .collect();
    let rows = e.rows();
    let mut seen = std::collections::HashSet::new();
    let pick = |i: u64| (i * rows.max(1)) / 6;
    for frame in (0..6).map(pick).filter(|&f| f < rows) {
        if let Ok(b) = e.bytes(frame, Some(0), T)
            && let Some(d) = b.sources.first().map(|s| &s.data).filter(|d| d.len() > 8)
        {
            for at in [0, d.len() / 3, d.len() - 5] {
                let hex: Vec<_> = d[at..at + 4].iter().map(|b| format!("{b:02x}")).collect();
                out.push(format!("frame contains {}", hex.join(":")));
            }
        }
        let mut open = vec![0];
        let mut left = 60;
        while let Some(parent) = open.pop() {
            let Ok(t) = e.tree(frame, Some(0), parent, T) else {
                break;
            };
            for n in t.nodes {
                if n.has_children {
                    open.push(n.id);
                }
                if left == 0 || n.abbrev.is_empty() || !seen.insert(n.abbrev.clone()) {
                    continue;
                }
                left -= 1;
                let (f, ty) = (&n.abbrev, types.get(&n.abbrev).map_or("", |t| &t[..]));
                out.push(f.clone());
                out.push(format!("count({f}) < 2"));
                if let Ok(v) = e.value(frame, Some(0), n.id, T)
                    && let Some((_, v)) = v.filter.split_once(" == ")
                {
                    for op in ["==", "!=", "~=", "===", "!==", "<=", ">"] {
                        out.push(format!("{f} {op} {v}"));
                    }
                    out.push(format!("{f} not in {{{v}}}"));
                    out.push(format!("any {f} != {v}"));
                }
                if ty.contains("STRING") {
                    out.push(format!("lower({f}) contains \"e\""));
                    out.push(format!("upper({f}) != \"E\""));
                    out.push(format!("len({f}) > 3"));
                } else if ty.contains("integer") {
                    out.push(format!("{f} & 1"));
                    out.push(format!("hex({f}) contains \"1\""));
                    out.push(format!("dec({f}) != \"1\""));
                    out.push(format!("double({f}) >= 1"));
                    out.push(format!("max({f}, 1) > 1"));
                }
            }
        }
    }
    out
}

#[derive(Clone, Debug)]
enum Expr {
    Atom(prop::sample::Index),
    Not(Box<Expr>),
    Two(&'static str, Box<Expr>, Box<Expr>),
}

fn exprs() -> impl Strategy<Value = Expr> {
    any::<prop::sample::Index>()
        .prop_map(Expr::Atom)
        .prop_recursive(3, 8, 2, |e| {
            prop_oneof![
                1 => e.clone().prop_map(|a| Expr::Not(a.into())),
                5 => (prop::sample::select(vec!["and", "&&", "or", "||", "xor"]), e.clone(), e)
                    .prop_map(|(op, a, b)| Expr::Two(op, a.into(), b.into())),
            ]
        })
}

fn text(e: &Expr, atoms: &[String]) -> String {
    match e {
        Expr::Atom(i) => i.get(atoms).clone(),
        Expr::Not(a) => format!("!({})", text(a, atoms)),
        Expr::Two(op, a, b) => format!("({}) {op} ({})", text(a, atoms), text(b, atoms)),
    }
}

fn fuzz(worker: &Path, cap: &Path, cases: u32) -> Result<(), String> {
    let name = cap.file_name().unwrap().to_string_lossy().into_owned();
    let dir = tmp(&format!("fuzz-{name}"));
    let open = |name, shortcuts| try_open(worker, cap, &dir.join(name), shortcuts);
    let mut result = Ok(());
    if let (Some(fast), Some(slow)) = (open("fast", true), open("slow", false)) {
        let atoms = atoms(&slow);
        let cfg = Config {
            cases,
            failure_persistence: None,
            ..Config::default()
        };
        let mut seed = [0u8; 32];
        let n = name.len().min(32);
        seed[..n].copy_from_slice(&name.as_bytes()[..n]);
        let mut runner =
            TestRunner::new_with_rng(cfg, TestRng::from_seed(RngAlgorithm::ChaCha, &seed));
        result = runner
            .run(&(exprs(), exprs()), |(a, b)| {
                // The second narrows the first down: its result can be used for it.
                let a = text(&a, &atoms);
                for f in [&a, &format!("({a}) && {}", text(&b, &atoms)), &a] {
                    let (want, got) = (run_filter(&slow, f), run_filter(&fast, f));
                    prop_assert_eq!(want, got, "`{}`", f);
                }
                Ok(())
            })
            .map_err(|e| format!("{name}: {e}"));
    }
    remove(&dir);
    result
}

#[test]
fn shortcuts_never_change_what_a_filter_matches() {
    let Some((worker, corpus)) = setup() else {
        return;
    };
    let cases = std::env::var("PACKETIDE_FUZZ_CASES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(24);
    let mut caps: Vec<PathBuf> = if std::env::var_os("PACKETIDE_FUZZ_ALL").is_some() {
        std::fs::read_dir(&corpus)
            .unwrap()
            .map(|f| f.unwrap().path())
            .filter(|p| p.is_file())
            .collect()
    } else {
        [
            "http-ooo.pcap",
            "dhcp.pcap",
            "tls13-rfc8446.pcap",
            "dns-mdns.pcap",
            "http2-data-reassembly.pcap",
        ]
        .iter()
        .map(|f| corpus.join(f))
        .filter(|p| p.is_file())
        .collect()
    };
    caps.sort();
    assert!(caps.len() >= 4);
    let next = std::sync::atomic::AtomicUsize::new(0);
    let failures: Vec<String> = std::thread::scope(|s| {
        let run = || {
            let mut bad = Vec::new();
            while let Some(c) = caps.get(next.fetch_add(1, std::sync::atomic::Ordering::Relaxed)) {
                bad.extend(fuzz(&worker, c, cases).err());
            }
            bad
        };
        let jobs: Vec<_> = (0..2).map(|_| s.spawn(run)).collect();
        jobs.into_iter().flat_map(|j| j.join().unwrap()).collect()
    });
    assert!(failures.is_empty(), "{}", failures.join("\n\n"));
}

#[test]
fn the_protocol_index_is_kept_for_the_next_session() {
    let Some((worker, corpus)) = setup() else {
        return;
    };
    let cap = corpus.join("http-ooo.pcap");
    let dir = tmp("index-kept");
    index(&cap, &dir);
    let e = open(&worker, &cap, &dir);
    let r = packetide_core::protos::ProtosReader::open(&e.session_dir());
    // Too many packets is fine, too few never. (`tshark -2 -Y http`: 4 7 10 11 14.)
    let http = r.frames_with("http").unwrap();
    assert!([3, 6, 9, 10, 13].iter().all(|f| http.contains(f)));
    assert!((http.len() as u64) < e.rows());
    assert_eq!(r.frames_with("tcp").unwrap().len() as u64, e.rows());
    drop(e);
    let e = open(&worker, &cap, &dir);
    assert_eq!(run_filter(&e, "http").0, [3, 6, 9, 10, 13]);
    drop(e);

    // Used, not made again. (With a handful of packets the worker can be done before it gets
    // the saved index, so this takes more.)
    let cap = repeated(&corpus.join("dhcp.pcap"), 5_000, &dir.join("big.pcap"));
    let dir2 = dir.join("big");
    index(&cap, &dir2);
    let e = open(&worker, &cap, &dir2);
    let file = packetide_core::protos::paths(&e.session_dir()).0;
    let written = || std::fs::metadata(&file).unwrap().modified().unwrap();
    let before = written();
    drop(e);
    let e = open(&worker, &cap, &dir2);
    assert_eq!(run_filter(&e, "dhcp").0.len() as u64, e.rows());
    assert_eq!(written(), before);
    drop(e);
    remove(&dir);
}

/// The packets of the pcap file `from`, `more` times over again, in the file `to`.
fn repeated(from: &Path, more: usize, to: &Path) -> PathBuf {
    let mut cap = std::fs::read(from).unwrap();
    let packets = cap[24..].to_vec();
    for _ in 0..more {
        cap.extend_from_slice(&packets);
    }
    std::fs::write(to, cap).unwrap();
    to.into()
}

#[test]
fn a_filter_is_cancelled_at_once() {
    let Some((worker, corpus)) = setup() else {
        return;
    };
    // The same packets over and over: enough for a filter to take a while.
    let dir = tmp("cancel");
    let path = repeated(&corpus.join("dhcp.pcap"), 20_000, &dir.join("big.pcap"));
    let w = Waker::default();
    let e = Engine::start(EngineConfig::new(worker, path, dir.clone()), w.callback()).unwrap();
    w.wait_until("the session", || e.session_done());
    let (tx, rx) = std::sync::mpsc::channel();
    let t = Instant::now();
    let id = e.apply_filter("dhcp.type == 1 && frame.len > 1", 0, None, move |ev| {
        let _ = tx.send((Instant::now(), ev));
    });
    let first = loop {
        let (at, ev) = rx.recv_timeout(T).unwrap();
        if matches!(ev, FilterEvent::Matches(_)) {
            break at;
        }
    };
    assert!(first - t < Duration::from_millis(500), "{:?}", first - t);
    let t = Instant::now();
    e.cancel_filter(id);
    let done = loop {
        if let (at, FilterEvent::Done { cancelled, .. }) = rx.recv_timeout(T).unwrap() {
            assert!(cancelled);
            break at;
        }
    };
    // 5 ms by itself (see filter_big.rs); other tests share the machine here.
    assert!(done - t < Duration::from_millis(100), "{:?}", done - t);
    drop(e);
    remove(&dir);
}

#[test]
fn a_result_about_the_displayed_list_narrows_nothing_down() {
    let Some((worker, corpus)) = setup() else {
        return;
    };
    let cap = corpus.join("dns-mdns.pcap");
    let dir = tmp("displayed");
    let fast = open(&worker, &cap, &dir.join("fast"));
    let slow = try_open(&worker, &cap, &dir.join("slow"), false).unwrap();
    // "Since the previous displayed packet" is another packet once more is asked for.
    let one = "!(frame.time_delta_displayed > 1)";
    let two = format!("{one} && dns.count.answers > 0");
    let (a, b) = (run_filter(&fast, one).0, run_filter(&fast, &two).0);
    assert!(b.iter().any(|f| !a.contains(f)), "a pair that shows it");
    assert_eq!(run_filter(&slow, &two).0, b);
    drop((fast, slow));
    remove(&dir);
}

/// Frame 2 is a pcapng custom block, which shows the interface of the packet read before it.
#[test]
fn skipping_packets_doesnt_change_the_next_one() {
    let Some((worker, corpus)) = setup() else {
        return;
    };
    let dir = tmp("inherited");
    let cap = corpus.join("process_info_wireshark_cb.pcapng");
    let e = open(&worker, &cap, &dir);
    let a = "ip.proto == 17 xor frame.interface_name";
    assert_eq!(run_filter(&e, a).0, [1]);
    // Only frame 2 is looked at.
    assert_eq!(run_filter(&e, &format!("({a}) && !(udp.port == 1)")).0, [1]);
    drop(e);
    remove(&dir);
}
