//! The M3 filter gates, `#[ignore]`d: on a 6 GB capture of 12 million packets, filters on
//! protocols few packets have finish within 100 ms, filters that must look at every packet show
//! their first matches within 100 ms and stop within 5 ms.
//!
//! ```text
//! cargo run --release -p packetide-core --example gen_traffic -- big.pcap 12000000
//! PACKETIDE_BIG_CAPTURE=big.pcap PACKETIDE_WORKER=... \
//!   cargo test --release -p packetide-engine --test filter_big -- --ignored --nocapture
//! ```
use packetide_engine::*;
use std::path::PathBuf;
use std::sync::mpsc;
use std::time::{Duration, Instant};

const T: Duration = Duration::from_secs(1800);

struct Run {
    first: Option<Duration>,
    done: Duration,
    matched: u64,
}

/// Applies `expr`; with `cancel`, takes it back that long after its first match and returns the
/// time it took to stop as `done`.
fn run(e: &Engine, expr: &str, cancel: Option<Duration>) -> Run {
    let (tx, rx) = mpsc::channel();
    let mut t = Instant::now();
    let id = e.apply_filter(expr, 0, None, move |ev| {
        let _ = tx.send((Instant::now(), ev));
    });
    let mut first = None;
    loop {
        match rx.recv_timeout(T).unwrap() {
            (at, FilterEvent::Matches(m)) if first.is_none() && !m.is_empty() => {
                first = Some(at - t);
                if let Some(after) = cancel {
                    std::thread::sleep(after);
                    t = Instant::now();
                    e.cancel_filter(id);
                }
            }
            (
                at,
                FilterEvent::Done {
                    matched,
                    error,
                    cancelled,
                    ..
                },
            ) => {
                assert_eq!(error, None);
                assert_eq!(cancelled, cancel.is_some(), "{expr}");
                return Run {
                    first,
                    done: at - t,
                    matched,
                };
            }
            _ => {}
        }
    }
}

#[test]
#[ignore = "needs PACKETIDE_BIG_CAPTURE (see gen_traffic) and minutes of dissection"]
fn filters_on_a_big_capture() {
    let var = |v| PathBuf::from(std::env::var_os(v).unwrap_or_else(|| panic!("set {v}")));
    let (worker, cap) = (var("PACKETIDE_WORKER"), var("PACKETIDE_BIG_CAPTURE"));
    let dir = std::env::temp_dir().join(format!("pi-filter-big-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let t = Instant::now();
    let e = Engine::start(EngineConfig::new(worker, cap, dir.clone()), || {}).unwrap();
    while !e.session_done() {
        assert_eq!(e.state(), Pass1State::Running);
        std::thread::sleep(Duration::from_millis(20));
    }
    let frames = e.rows();
    println!("analysis: {frames} packets in {:?}", t.elapsed());

    let ms = |d: Duration| d.as_secs_f64() * 1000.0;
    let broad = |when: &str| {
        for expr in ["tcp.len > 1000", "frame contains a5:a5:a5"] {
            let r = run(&e, expr, Some(Duration::from_millis(300)));
            let first = r.first.unwrap();
            println!(
                "{when}: `{expr}`: first match {:.1} ms, stopped in {:.2} ms",
                ms(first),
                ms(r.done)
            );
            assert!(first < Duration::from_millis(100), "{expr}: {first:?}");
            assert!(r.done < Duration::from_millis(5), "{expr}: {:?}", r.done);
        }
    };
    // Nothing is indexed yet: filters start all the same.
    broad("before the index");
    let t = Instant::now();
    while e.indexing().is_some() {
        std::thread::sleep(Duration::from_millis(20));
    }
    println!("protocol index: {:?}", t.elapsed());
    broad("after the index");

    let mut slow = Vec::new();
    for expr in [
        "dns",
        "http",
        "http.request.uri contains \"7/\"",
        "dns.qry.name == \"www.example.com\" && ip.src == 10.0.1.1",
        "lower(http.host) contains \"example\" or icmp",
        "sip",
    ] {
        let a = run(&e, expr, None);
        let b = run(&e, &format!("({expr}) && frame.len > 60"), None);
        let c = run(&e, expr, None);
        println!(
            "`{expr}`: {} matches in {:.1} ms; narrowed down in {:.1} ms; again in {:.1} ms",
            a.matched,
            ms(a.done),
            ms(b.done),
            ms(c.done)
        );
        // Each match is a packet to dissect, which Wireshark takes 15 to 30 µs for.
        let limit = Duration::from_millis(100).max(Duration::from_micros(50) * a.matched as u32);
        for r in [&a, &b, &c] {
            if r.done >= limit || r.first.is_some_and(|t| t >= Duration::from_millis(100)) {
                slow.push(format!("{expr}: first {:?}, done {:?}", r.first, r.done));
            }
        }
    }
    let r = run(&e, "frame contains \"GET /item/\"", None);
    println!(
        "`frame contains \"GET /item/\"`: {} matches in {:.2} s",
        r.matched,
        r.done.as_secs_f64()
    );
    drop(e);
    let _ = std::fs::remove_dir_all(&dir);
    assert!(slow.is_empty(), "{slow:#?}");
}
