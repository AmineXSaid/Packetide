//! Things Wireshark does that are easy to get subtly wrong: damaged files, filters over a
//! growing capture, `${field}` references, what "displayed" means under a filter.
mod common;
use common::*;
use packetide_core::{cache, pass0::Pass0Progress};
use packetide_engine::*;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

const T: Duration = Duration::from_secs(20);

/// `n` small Ethernet packets in a little-endian pcap.
fn pcap(n: u32) -> Vec<u8> {
    let mut b = vec![0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0];
    for v in [0, 0, 262_144, 1] {
        b.extend(u32::to_le_bytes(v));
    }
    for i in 0..n {
        for v in [1_700_000_000 + i, 5, 60, 60] {
            b.extend(v.to_le_bytes());
        }
        b.extend([[0x02; 12].as_slice(), &[0x88, 0xb5], &[0; 46]].concat());
    }
    b
}

fn dissect(worker: &Path, cap: &Path, dir: &Path) -> Engine {
    let w = Waker::default();
    let e = Engine::start(
        EngineConfig::new(worker.into(), cap.into(), dir.into()),
        w.callback(),
    )
    .unwrap();
    w.wait_until("pass 1", || e.state() != Pass1State::Running);
    e
}

/// The label of `abbrev` in the tree of `frame`'s first root ("Frame N").
fn frame_field(e: &Engine, frame: u64, abbrev: &str) -> String {
    let roots = e.tree(frame, None, 0, T).unwrap().nodes;
    let kids = e.tree(frame, None, roots[0].id, T).unwrap().nodes;
    let n = kids.iter().find(|n| n.abbrev == abbrev);
    n.map(|n| n.label.clone()).unwrap_or_default()
}

#[test]
fn a_damaged_file_lists_what_the_dissection_has() {
    let Some((worker, _)) = setup() else { return };
    let dir = tmp("damaged");
    let good = pcap(10);
    let mut huge = good.clone();
    for v in [1_700_000_000, 5, 300_000, 300_000] {
        huge.extend(u32::to_le_bytes(v));
    }
    huge.resize(huge.len() + 300_000, 0);
    for (name, bytes, frames) in [
        ("garbage.pcap", [&good[..], &[0xff; 64]].concat(), 10),
        // The second header reads as one empty packet, then an impossible length.
        ("twice.pcap", [&good[..], &good[..]].concat(), 11),
        ("huge.pcap", huge, 10),
        ("zeros.pcap", [&good[..], &[0; 8192]].concat(), 522),
    ] {
        let cap = dir.join(name);
        std::fs::write(&cap, bytes).unwrap();
        let at = dir.join(format!("{name}.cache"));
        // Without the worker, then with it: it decides, and its word is kept.
        let p = Pass0Progress::default();
        let alone = cache::open_or_scan_in(&cap, &at, &p, None).unwrap();
        assert_eq!(alone.result.frames, frames, "{name}");
        let damaged = alone.result.damage.is_some();
        drop(alone);
        for reused in [!damaged, true] {
            let p = Pass0Progress::default();
            let o = cache::open_or_scan_in(&cap, &at, &p, Some(&worker)).unwrap();
            assert_eq!((o.result.frames, o.reused), (frames, reused), "{name}");
            assert_eq!(o.result.damage.is_some(), damaged, "{name}");
        }
        let e = dissect(&worker, &cap, &at);
        assert_eq!(e.rows(), frames, "{name}");
        assert_eq!(run_filter(&e, "frame").0.len() as u64, frames, "{name}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_filter_does_not_depend_on_the_one_before() {
    let Some((worker, _)) = setup() else { return };
    let dir = tmp("before");
    // A time with 1.5 million microseconds: an expert item in the frame layer, which
    // libwireshark builds only for filters on the frame's fields.
    let mut b = pcap(3);
    b[28..32].copy_from_slice(&1_500_000u32.to_le_bytes());
    let cap = dir.join("a.pcap");
    std::fs::write(&cap, b).unwrap();
    let e = dissect(&worker, &cap, &dir.join("c"));
    for before in ["eth", "frame.time_delta_displayed > 0", "tcp.port == 1"] {
        run_filter(&e, before);
        assert_eq!(run_filter(&e, "_ws.expert").0, [], "after `{before}`");
        run_filter(&e, before);
        let both = run_filter(&e, "_ws.expert || frame.number == 9").0;
        assert_eq!(both, [0], "after `{before}`");
    }
    drop(e);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn another_count_than_pass_0s_lists_the_dissections() {
    let Some((worker, _)) = setup() else { return };
    let dir = tmp("reindex");
    // Stands for damage only libwiretap notices: an index of a longer file.
    let cap = dir.join("a.pcap");
    std::fs::write(&cap, pcap(5)).unwrap();
    let at = dir.join("c");
    let first = cache::open_or_scan_in(&cap, &at, &Pass0Progress::default(), None).unwrap();
    let e = dissect(&worker, &cap, &at);
    assert_eq!(e.file_packets(), Some(Ok(5)));
    let p = Pass0Progress::default();
    let again = cache::reindex(&cap, &at, &p, &worker).unwrap();
    assert_eq!((again.result.frames, again.reused), (5, false));
    assert_eq!(again.result.blake3, first.result.blake3);
    assert_ne!(again.result.frames_idx_path, first.result.frames_idx_path);
    drop((e, first, again));
    // One that libwiretap refuses.
    std::fs::write(&cap, [0; 64]).unwrap();
    let e = dissect(&worker, &cap, &dir.join("d"));
    assert_eq!(e.file_packets(), Some(Err(())));
    let no = cache::reindex(&cap, &at, &p, &worker)
        .map(|_| ())
        .unwrap_err();
    assert_eq!(no.kind(), std::io::ErrorKind::InvalidData);
    drop(e);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn an_interrupted_first_pass_goes_on_where_it_stopped() {
    let Some((worker, _)) = setup() else { return };
    let dir = tmp("resume");
    let cap = dir.join("a.pcap");
    std::fs::write(&cap, pcap(80_000)).unwrap();
    let mut cfg = EngineConfig::new(worker, cap.clone(), dir.join("c"));
    cfg.start_paused = true;
    let w = Waker::default();
    let e = Engine::start(cfg.clone(), w.callback()).unwrap();
    e.advance(70_000);
    w.wait_until("70000 rows", || e.rows() >= 70_000);
    // Pass 0 ends after Pass 1 began, as it does when a new file is opened.
    index(&cap, &dir.join("c"));
    e.pass0_done();
    drop(e);
    let e = Engine::start(cfg, w.callback()).unwrap();
    // As far as the last full chunk of the protocol index.
    assert!(e.rows() >= 65_536, "{} rows were kept", e.rows());
    e.run_to_end();
    w.wait_until("pass 1", || e.state() == Pass1State::Done);
    assert_eq!(e.rows(), 80_000);
    drop(e);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn field_references_read_the_selected_packet() {
    let Some((worker, corpus)) = setup() else {
        return;
    };
    let dir = tmp("refs");
    let e = dissect(&worker, &corpus.join("dhcp.pcap"), &dir);
    let f = "ip.src == ${ip.src}";
    assert_eq!(run_filter_at(&e, f, Some(0)).0, [0, 2]);
    assert_eq!(run_filter_at(&e, f, Some(1)).0, [1, 3]);
    assert_eq!(run_filter_at(&e, f, None).0, Vec::<u64>::new());
    drop(e);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn displayed_times_follow_the_filter() {
    let Some((worker, corpus)) = setup() else {
        return;
    };
    let dir = tmp("displayed");
    let e = dissect(&worker, &corpus.join("dhcp.pcap"), &dir);
    let shown = || frame_field(&e, 2, "frame.time_delta_displayed");
    let all = shown();
    assert!(all.contains("69.736"), "{all}");
    // `tshark -2 -V -Y "ip.src == 0.0.0.0"`.
    assert_eq!(run_filter(&e, "ip.src == 0.0.0.0").0, [0, 2]);
    assert!(shown().contains("70.031"), "{}", shown());
    // One that fails, or is stopped, changes nothing.
    assert!(run_filter(&e, "no.such.field").2.is_some());
    assert!(shown().contains("70.031"), "{}", shown());
    run_filter(&e, "");
    assert_eq!(shown(), all);
    drop(e);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_filter_follows_a_live_capture() {
    let Some((worker, corpus)) = setup() else {
        return;
    };
    let dir = tmp("follow");
    let mut cfg = EngineConfig::new(worker, corpus.join("dhcp.pcap"), dir.clone());
    cfg.live = true;
    cfg.start_paused = true;
    let w = Waker::default();
    let e = Engine::start(cfg, w.callback()).unwrap();
    #[derive(Default, Debug, Clone, PartialEq)]
    struct Got {
        matches: Vec<u64>,
        caught_up_at: u64,
        one_pass: Option<bool>,
    }
    let got = Arc::new(Mutex::new(Got::default()));
    let (g, wk) = (got.clone(), w.callback());
    let now = || got.lock().unwrap().clone();
    e.advance(2);
    e.apply_filter("ip.src == 0.0.0.0", 0, None, move |ev| {
        {
            let mut g = g.lock().unwrap();
            match ev {
                FilterEvent::Matches(m) => g.matches.extend(m),
                FilterEvent::Progress {
                    scanned_to,
                    caught_up: true,
                } => g.caught_up_at = scanned_to,
                FilterEvent::Progress { .. } => {}
                FilterEvent::Done { one_pass, .. } => g.one_pass = Some(one_pass),
            }
        }
        wk();
    });
    w.wait_until("2 packets", || now().caught_up_at == 2);
    assert_eq!((now().matches, now().one_pass), (vec![0], None));
    e.advance(3);
    w.wait_until("the third", || now().caught_up_at == 3);
    assert_eq!((now().matches, now().one_pass), (vec![0, 2], None));
    e.run_to_end();
    w.wait_until("the end", || now().one_pass.is_some());
    w.wait_until("colors", || e.marked());
    let block = e.block(0).unwrap().unwrap();
    assert!((0..block.len()).all(|i| block.row(i).unwrap().bg.is_some()));
    // It says that it saw the packets one at a time, so that it is run again.
    assert_eq!((now().matches, now().one_pass), (vec![0, 2], Some(true)));
    drop(e);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_packet_knows_its_conversation_and_related_packets() {
    let Some((worker, corpus)) = setup() else {
        return;
    };
    let dir = tmp("about");
    let e = dissect(&worker, &corpus.join("dhcp.pcap"), &dir.join("a"));
    let a = e.about(1, None, T).unwrap();
    assert_eq!((a.first, a.last), (2, 4), "{a:?}");
    assert_ne!(a.conversation, 0);
    assert_eq!(a.columns[0], "ip.src == 192.168.0.1");
    assert_eq!(a.columns[2], "_ws.col.protocol == \"DHCP\"");
    // Every filter it offers finds the packet.
    let offered = a.conversations.iter().map(|(_, f)| f);
    for f in offered.chain(&a.columns).filter(|f| !f.is_empty()) {
        assert!(run_filter(&e, f).0.contains(&1), "{f}");
    }
    assert!(a.conversations.iter().any(|(n, _)| n == "UDP"), "{a:?}");
    let rows = e.final_rows(0, 4, T).unwrap().unwrap();
    let in_it = rows
        .iter()
        .flatten()
        .map(|r| r.conversation == a.conversation);
    assert_eq!(in_it.collect::<Vec<_>>(), [false, true, false, true]);
    // A field gives the filter that selects it.
    let roots = e.tree(1, None, 0, T).unwrap().nodes;
    let ip = roots.iter().find(|n| n.abbrev == "ip").unwrap();
    let kids = e.tree(1, None, ip.id, T).unwrap().nodes;
    let ttl = kids.iter().find(|n| n.abbrev == "ip.ttl").unwrap();
    let v = e.value(1, None, ttl.id, T).unwrap();
    assert_eq!(v.filter, format!("ip.ttl == {}", v.value));
    drop(e);
    // A request and its response name each other.
    let e = dissect(&worker, &corpus.join("dns+icmp.pcapng.gz"), &dir.join("b"));
    let about = |f| e.about(f, None, T).unwrap();
    assert_eq!(about(1).related, [(3, Relation::Response)]);
    assert_eq!(about(2).related, [(2, Relation::Request)]);
    assert_eq!(about(3).related, [(5, Relation::Response)]);
    for f in 0..3 {
        assert_eq!((about(f).first, about(f).last), (1, 3));
    }
    drop(e);
    let _ = std::fs::remove_dir_all(&dir);
}
