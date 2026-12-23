//! Drives a real `packetide-worker --serve`. Needs PACKETIDE_WORKER to point at the
//! worker and PACKETIDE_CORPUS at Wireshark's test/captures folder.

use packetide_ipc::*;
use std::io::BufReader;
use std::process::{Command, Stdio};

/// Fails without PACKETIDE_WORKER and PACKETIDE_CORPUS, unless PACKETIDE_SKIP_WORKER_TESTS
/// is set.
fn setup() -> Option<(std::path::PathBuf, std::path::PathBuf)> {
    let w = std::env::var_os("PACKETIDE_WORKER").map(std::path::PathBuf::from);
    let c = std::env::var_os("PACKETIDE_CORPUS").map(std::path::PathBuf::from);
    match (w, c) {
        (Some(w), Some(c)) => Some((w, c)),
        _ if std::env::var_os("PACKETIDE_SKIP_WORKER_TESTS").is_some() => None,
        _ => panic!(
            "set PACKETIDE_WORKER and PACKETIDE_CORPUS, or PACKETIDE_SKIP_WORKER_TESTS=1 to \
             leave this test out"
        ),
    }
}

#[test]
fn serve_dissects_answers_and_filters() {
    let Some((worker, corpus)) = setup() else {
        eprintln!("skipped");
        return;
    };
    let cap = corpus.join("dhcp.pcap");
    let mut child = Command::new(&worker)
        .arg("--serve")
        .arg(&cap)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut tx = child.stdin.take().unwrap();
    let mut rx = BufReader::new(child.stdout.take().unwrap());

    let Some(Message::Hello {
        ipc_version,
        protos,
        ..
    }) = Message::read_from(&mut rx).unwrap()
    else {
        panic!("no hello")
    };
    assert_eq!(ipc_version, IPC_VERSION);
    assert!(protos.iter().any(|p| p == "dhcp"));

    Request::Advance(u32::MAX).write_to(&mut tx).unwrap();
    let mut rows = Vec::new();
    loop {
        match Message::read_from(&mut rx).unwrap().unwrap() {
            Message::Slice { first, rows: r } => {
                assert_eq!(first as usize, rows.len() + 1);
                rows.extend(r);
            }
            Message::Pass1Done { frames } => {
                assert_eq!(frames as usize, rows.len());
                break;
            }
            m => panic!("unexpected {m:?}"),
        }
    }
    assert_eq!(rows.len(), 4);
    assert_eq!(rows[0].protocol, "DHCP");
    assert!(rows[0].info.contains("DHCP Discover"), "{}", rows[0].info);
    assert_eq!(rows[0].src, "0.0.0.0");
    let dhcp = protos.iter().position(|p| p == "dhcp").unwrap() as u16;
    // With nothing else to do it says how the packets look and which protocols they have.
    match Message::read_from(&mut rx).unwrap().unwrap() {
        Message::Marks { first: 1, runs } => {
            assert_eq!(runs.iter().map(|r| r.frames).sum::<u32>(), 4);
            assert!(runs[0].color.is_some(), "default coloring rules apply");
        }
        m => panic!("unexpected {m:?}"),
    }
    match Message::read_from(&mut rx).unwrap().unwrap() {
        Message::Protos(p) => {
            assert_eq!((p.first, p.frames), (1, 4));
            assert!(p.sets.contains(&(dhcp, vec![0b1111])), "{p:?}");
        }
        m => panic!("unexpected {m:?}"),
    }

    Request::Tree {
        req: 1,
        frame: 1,
        file_off: 0,
        parent: 0,
        parent_abbrev: String::new(),
    }
    .write_to(&mut tx)
    .unwrap();
    let Some(Message::Tree { req: 1, nodes, .. }) = Message::read_from(&mut rx).unwrap() else {
        panic!()
    };
    let names: Vec<_> = nodes.iter().map(|n| n.abbrev.as_str()).collect();
    assert_eq!(names, ["frame", "eth", "ip", "udp", "dhcp"]);
    assert!(
        nodes[0].label.starts_with("Frame 1: "),
        "{}",
        nodes[0].label
    );
    let ip = &nodes[2];
    assert!(ip.has_children && ip.data_source == 0 && ip.start == 14 && ip.len == 20);

    Request::Tree {
        req: 2,
        frame: 1,
        file_off: 0,
        parent: ip.id,
        parent_abbrev: "ip".into(),
    }
    .write_to(&mut tx)
    .unwrap();
    let Some(Message::Tree {
        req: 2,
        nodes: kids,
        ..
    }) = Message::read_from(&mut rx).unwrap()
    else {
        panic!()
    };
    assert!(
        kids.iter()
            .any(|n| n.abbrev == "ip.src" && n.label == "Source Address: 0.0.0.0"),
        "{kids:#?}"
    );

    // An id that names another field now (a renumbered tree) is refused, not answered.
    Request::Tree {
        req: 20,
        frame: 1,
        file_off: 0,
        parent: ip.id,
        parent_abbrev: "udp".into(),
    }
    .write_to(&mut tx)
    .unwrap();
    let m = Message::read_from(&mut rx).unwrap();
    assert!(
        matches!(&m, Some(Message::Error { req: 20, message, .. }) if message.contains("tree changed")),
        "{m:?}"
    );

    Request::Bytes {
        req: 3,
        frame: 1,
        file_off: 0,
    }
    .write_to(&mut tx)
    .unwrap();
    let Some(Message::Bytes {
        req: 3, sources, ..
    }) = Message::read_from(&mut rx).unwrap()
    else {
        panic!()
    };
    assert_eq!(sources[0].name, "Packet");
    assert_eq!(sources[0].data.len(), 314);

    Request::CheckFilter {
        req: 4,
        expr: "dhcp.option.type == ".into(),
    }
    .write_to(&mut tx)
    .unwrap();
    let Some(Message::FilterCheck {
        req: 4,
        ok: false,
        message,
        ..
    }) = Message::read_from(&mut rx).unwrap()
    else {
        panic!()
    };
    assert!(!message.is_empty());

    Request::ApplyFilter {
        req: 5,
        from: 1,
        selected: 0,
        expr: "dhcp.option.dhcp == 3".into(),
    }
    .write_to(&mut tx)
    .unwrap();
    let mut matches = Vec::new();
    loop {
        match Message::read_from(&mut rx).unwrap().unwrap() {
            Message::FilterMatches { req: 5, frames, .. } => matches.extend(frames),
            Message::FilterDone {
                req: 5,
                scanned_to,
                matched,
                cancelled,
                error,
                ..
            } => {
                assert_eq!(
                    (scanned_to, matched, cancelled, error.as_str()),
                    (4, matches.len() as u32, false, "")
                );
                break;
            }
            m => panic!("unexpected {m:?}"),
        }
    }
    assert_eq!(matches, [3], "DHCP Request is frame 3");

    Request::Fields { req: 6 }.write_to(&mut tx).unwrap();
    let Some(Message::Fields { req: 6, fields }) = Message::read_from(&mut rx).unwrap() else {
        panic!()
    };
    assert!(fields.len() > 100_000, "{}", fields.len());
    assert!(
        fields
            .iter()
            .any(|f| f.abbrev == "tcp.port" && f.kind == FieldKind::Field)
    );

    Request::Quit.write_to(&mut tx).unwrap();
    assert!(child.wait().unwrap().success());
}
