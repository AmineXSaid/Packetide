//! DoIP and SOME/IP sessions, of a made-up drive in which it is known what goes wrong.
mod common;
use common::*;
use packetide_engine::sessions::*;
use packetide_engine::*;
use std::path::Path;
use std::sync::{Arc, Mutex};

#[path = "../../packetide-core/examples/gen_automotive/traffic.rs"]
mod traffic;

fn sessions(e: &Engine) -> Sessions {
    let w = Waker::default();
    let got = Arc::new(Mutex::new(None));
    let (g2, wk) = (got.clone(), w.callback());
    e.sessions(move |ev| {
        if let SessionsEvent::Done {
            sessions, error, ..
        } = ev
        {
            *g2.lock().unwrap() = Some((sessions, error));
            wk();
        }
    });
    w.wait_until("the sessions", || got.lock().unwrap().is_some());
    let (sessions, error) = got.lock().unwrap().take().unwrap();
    assert_eq!(error, None);
    *sessions.expect("sessions")
}

fn count(e: &Engine, filter: &str) -> u64 {
    let w = Waker::default();
    let got = Arc::new(Mutex::new(None));
    let (g2, wk) = (got.clone(), w.callback());
    e.apply_filter(filter, 0, None, move |ev| {
        if let FilterEvent::Done { matched, error, .. } = ev {
            *g2.lock().unwrap() = Some((matched, error));
            wk();
        }
    });
    w.wait_until("the filter", || got.lock().unwrap().is_some());
    let (matched, error) = got.lock().unwrap().take().unwrap();
    assert_eq!(error, None, "{filter}");
    matched
}

fn open(worker: &Path, cap: &Path, dir: &Path) -> Engine {
    let w = Waker::default();
    let mut cfg = EngineConfig::new(worker.into(), cap.into(), dir.into());
    cfg.prefs = vec![traffic::SOMEIP_PORT.into()];
    let e = Engine::start(cfg, w.callback()).unwrap();
    w.wait_until("the session", || e.session_done());
    e
}

#[test]
fn a_drive_is_read_as_it_was() {
    let Some((worker, _)) = setup() else {
        return;
    };
    let dir = tmp("sessions-drive");
    let cap = dir.join("drive.pcap");
    traffic::write_drive(std::fs::File::create(&cap).unwrap()).unwrap();
    let e = open(&worker, &cap, &dir);
    let s = sessions(&e);
    let ms = |t: i64| (t - s.first) as f64 / 1e6;

    // ---- the testers
    assert_eq!(s.testers.len(), 2);
    let t = &s.testers[0];
    let who = (
        t.address,
        t.host.as_str(),
        t.gateway,
        t.gateway_host.as_str(),
    );
    assert_eq!(
        who,
        (0x0E80, "192.168.69.30", Some(0x1010), "192.168.69.10")
    );
    assert_eq!((t.total, t.refused, t.unanswered), (139, 1, 1));
    assert_eq!((t.problems(), t.left_out), (2, 0));
    let ecus: Vec<_> = t.ecus.iter().map(|e| (e.address, e.requests)).collect();
    assert_eq!(ecus, [(0x1010, 2), (0x1011, 134), (0x1020, 2), (0xE400, 1)]);
    let rows: Vec<_> = t
        .requests
        .iter()
        .map(|r| {
            (
                r.ask.text.as_str(),
                r.outcome,
                r.answer.text.clone() + &r.answer.data,
            )
        })
        .collect();
    let ok = Outcome::Accepted;
    let expected = [
        ("Session control, extended", ok, "Accepted"),
        ("Read VIN", ok, "TESTVIN0000000001"),
        ("Security access, ask for seed", ok, "9C 41 07 E2"),
        ("Security access, send key", Outcome::Refused(0x35), ""),
        ("Security access, ask for seed", ok, "1B D0 55 3A"),
        ("Security access, send key", ok, "Unlocked"),
        ("Start routine, erase memory", ok, "Done"),
        ("Request download, 512 kB", ok, "Accepted"),
        ("Transfer data, 128 blocks", ok, "Accepted"),
        ("Clear trouble codes", Outcome::Unanswered, ""),
        ("Read trouble codes", ok, "2 stored:U0100-00, U01FF-00"),
        ("Tester present", Outcome::Silent, ""),
    ];
    let expected = expected.map(|(a, o, b)| (a, o, b.to_string()));
    assert_eq!(rows, expected);
    let erase = &t.requests[6];
    assert_eq!(erase.waits, 3);
    assert!((5409.0..5411.0).contains(&(erase.took as f64 / 1e6)));
    assert_eq!(t.slowest, erase.took);
    let transfer = &t.requests[8];
    assert_eq!((transfer.blocks, transfer.bytes), (128, 512 << 10));
    let c = &t.connections[0];
    let a = c.activation.as_ref().unwrap();
    assert!(a.accepted() && (4.0..4.2).contains(&((a.answer.unwrap().0 - a.at) as f64 / 1e6)));

    // The one that was turned away has been let in since.
    let t = &s.testers[1];
    assert_eq!((t.address, t.total, t.problems()), (0x0E81, 9, 0));

    // ---- the services
    let ids: Vec<_> = s.services.iter().map(|x| x.id).collect();
    assert_eq!(ids, [0x1234, 0x1301, 0x1410, 0x2002, 0x20F1]);
    let speed = &s.services[0];
    assert_eq!((speed.lost, speed.problems()), (7, 7));
    assert_eq!(speed.offers.len(), 1);
    let o = &speed.offers[0];
    assert_eq!(o.endpoints, ["192.168.69.10:30501"]);
    assert_eq!(
        (o.version, o.ending, o.to),
        ((1, 0), Ending::CaptureEnd, s.last)
    );
    assert!(
        speed
            .subscribers
            .iter()
            .eq(["192.168.69.31", "192.168.69.32"])
    );
    let lines: Vec<_> = speed
        .lines
        .iter()
        .map(|l| (l.method, l.client.as_str(), l.messages, l.lost))
        .collect();
    assert_eq!(
        lines,
        [
            (0x8001, "192.168.69.31", 5913, Some(7)),
            (0x8001, "192.168.69.32", 5920, Some(0)),
            (0x8002, "192.168.69.31", 6, Some(0)),
        ]
    );
    let l = &speed.lines[0];
    assert!((9.99..10.01).contains(&(l.every.unwrap() as f64 / 1e6)));
    let (gap, since, _) = l.longest.unwrap();
    assert!((79.8..80.2).contains(&(gap as f64 / 1e6)));
    assert!(
        (8109.9..8110.2).contains(&(ms(since) + 310.0)),
        "{}",
        ms(since)
    );
    assert_eq!(l.marks.len(), 1);
    assert_eq!(l.marks[0].what, Trouble::Lost(7));
    assert_eq!(speed.lines[2].every, None);

    let doors = &s.services[1];
    assert_eq!((doors.messages, doors.unanswered, doors.errors), (9, 1, 1));
    let l = &doors.lines[0];
    assert_eq!((l.kind, l.lost), (LineKind::Method, None));
    let what: Vec<_> = l.marks.iter().map(|m| m.what).collect();
    assert_eq!(what, [Trouble::Unanswered, Trouble::Error(4)]);

    let climate = &s.services[2];
    let ends: Vec<_> = climate.offers.iter().map(|o| o.ending).collect();
    assert_eq!(ends, [Ending::Stopped, Ending::CaptureEnd]);
    assert_eq!(climate.lost, 0);
    let unknown = &s.services[4];
    assert!(unknown.never_offered() && unknown.searches.len() == 6);
    let restarts: Vec<_> = s.restarts.iter().map(|r| r.host.as_str()).collect();
    assert_eq!(restarts, ["192.168.69.11"]);

    // ---- the filters find the packets
    let t = &s.testers[0];
    assert!(count(&e, &t.filter()) > 3 * t.total);
    // The request, the gateway's word and four answers.
    assert_eq!(count(&e, &t.request_filter(erase)), 6);
    assert_eq!(count(&e, &speed.line_filter(&speed.lines[0])), 5913);
    assert_eq!(count(&e, &doors.line_filter(&doors.lines[0])), 17);
    assert!(count(&e, &speed.filter()) > 11_839);
    assert!(count(&e, &t.connection_filter(&t.connections[0])) > 139);
    // Offered every two seconds but for the stop, and the word that it stops.
    assert_eq!(count(&e, &climate.discovery_filter(false)), 28);
    assert_eq!(count(&e, &unknown.discovery_filter(true)), 6);
    assert_eq!(count(&e, &s.restarts[0].filter()), 33);
}

/// The speed measurements' traffic, whose numbers one sender counts for all: nothing can be
/// said about losses, and nothing is.
#[test]
fn what_isnt_known_isnt_said() {
    let Some((worker, _)) = setup() else {
        return;
    };
    let dir = tmp("sessions-mix");
    let cap = dir.join("mix.pcap");
    traffic::write(std::fs::File::create(&cap).unwrap(), 20_000).unwrap();
    let e = open(&worker, &cap, &dir);
    let s = sessions(&e);
    assert_eq!(s.testers.len(), 4);
    for t in &s.testers {
        assert!(t.total > 20 && t.unanswered == 0, "{t:?}");
        // Asking for a seed too early is all that is refused.
        let refused = t.requests.iter().filter(|r| r.outcome.is_problem());
        assert!(refused.clone().count() as u64 == t.refused);
        assert!(refused.clone().all(|r| r.outcome == Outcome::Refused(0x37)));
        assert_eq!(count(&e, &t.request_filter(&t.requests[0])) % 3, 0);
    }
    assert_eq!(s.services.len(), 28);
    assert_eq!(
        s.services
            .iter()
            .map(|x| x.lost + x.unanswered)
            .sum::<u64>(),
        0
    );
    // Service 0x1005's long event comes in segments, and each counts once.
    let long = s.services[5].lines.iter().find(|l| l.method == 0x8010);
    let segments = count(&e, "someip.methodid == 0x8010");
    assert_eq!(long.unwrap().messages * 3, segments);
}

/// Without a port for SOME/IP, Wireshark doesn't know it; DoIP it does.
#[test]
fn another_capture_has_none() {
    let Some((worker, corpus)) = setup() else {
        return;
    };
    let dir = tmp("sessions-none");
    let e = open(&worker, &corpus.join("http-brotli.pcapng"), &dir);
    let s = sessions(&e);
    assert!(s.testers.is_empty() && s.services.is_empty() && s.restarts.is_empty());
}
