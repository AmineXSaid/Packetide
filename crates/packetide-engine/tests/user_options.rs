//! Preferences, Decode As and custom columns, against tshark with the same ones.
mod common;
use common::*;
use packetide_engine::*;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

const T: Duration = Duration::from_secs(20);

fn open(worker: &Path, cap: &Path, dir: &Path, options: &[Opt]) -> Engine {
    let w = Waker::default();
    let mut cfg = EngineConfig::new(worker.into(), cap.into(), dir.into());
    cfg.options = options.to_vec();
    let e = Engine::start(cfg, w.callback()).unwrap();
    w.wait_until("the session", || e.session_done());
    e
}

fn pref(name: &str, value: impl std::fmt::Display) -> Opt {
    Opt::Pref(format!("{name}:{value}"))
}

fn protocols(e: &Engine) -> Vec<String> {
    let rows = e.final_rows(0, e.rows() as u32, T).unwrap().unwrap();
    rows.into_iter().map(|r| r.unwrap().protocol).collect()
}

/// The columns as tshark prints them, a line for each packet.
fn tshark(cap: &Path, options: &[&str]) -> Option<Vec<String>> {
    let Some(t) = std::env::var_os("PACKETIDE_TSHARK").map(PathBuf::from) else {
        return skip("PACKETIDE_TSHARK isn't set");
    };
    let out = Command::new(t)
        .args(["-2", "-r"])
        .arg(cap)
        .args(options)
        .output()
        .unwrap();
    assert!(out.status.success());
    let text = String::from_utf8(out.stdout).unwrap();
    Some(text.lines().map(str::to_string).collect())
}

fn find<'a>(p: &'a Prefs, name: &str) -> &'a Pref {
    let mut all = p.modules.iter().flat_map(|m| &m.prefs);
    all.find(|p| p.name == name).expect(name)
}

#[test]
fn preferences_say_their_values_and_which_options_cant_be() {
    let Some((worker, _)) = setup() else { return };
    let p = preferences(&worker, &[]).unwrap();
    assert_eq!(p.refused, []);
    let log = find(&p, "tls.keylog_file");
    assert_eq!((log.kind, &log.value[..]), (PrefKind::File, ""));
    assert!(!p.modules.iter().any(|m| m.name == "gui"));

    let options = [
        pref("tls.keylog_file", "/k"),
        pref("no.such", 1),
        Opt::DecodeAs("tcp.port==8888,http".into()),
        Opt::DecodeAs("tcp.port==8888,nonsense".into()),
        pref("tcp.default_window_scaling", "3"),
        pref("tcp.duplicate_detect_window_usec", "many"),
        pref(
            "uat:esp_sa",
            r#""IPv4","1.2.3.4","*","0x1","NULL","","NULL","","32-bit","0""#,
        ),
    ];
    let p = preferences(&worker, &options).unwrap();
    let refused: Vec<u32> = p.refused.iter().map(|r| r.0).collect();
    assert_eq!(refused, [1, 3, 5], "{:?}", p.refused);
    assert!(p.refused[1].1.contains("nonsense"), "{:?}", p.refused);
    assert_eq!(find(&p, "tls.keylog_file").value, "/k");
    let scaling = find(&p, "tcp.default_window_scaling");
    assert_eq!(
        (&scaling.value[..], &scaling.default[..]),
        ("3", "not-known")
    );
    let sa = find(&p, "uat:esp_sa");
    assert_eq!(sa.kind, PrefKind::Table);
    assert_eq!(sa.columns[1].title, "Src IP");
    assert!(
        sa.columns[4]
            .choices
            .iter()
            .any(|c| c.value.contains("AES-GCM"))
    );
    assert_eq!(sa.rows.len(), 1);
    assert_eq!(sa.rows[0][1], "1.2.3.4");
}

#[test]
fn a_key_log_decrypts_and_changing_options_starts_over() {
    let Some((worker, corpus)) = setup() else {
        return;
    };
    let cap = corpus.join("tls13-rfc8446.pcap");
    let dir = tmp("options-tls");
    let e = open(&worker, &cap, &dir, &[]);
    assert!(!protocols(&e).iter().any(|p| p == "HTTP"));
    drop(e);
    let keys = corpus.join("../keys/tls13-rfc8446.keys");
    let log = pref("tls.keylog_file", keys.display());
    let e = open(&worker, &cap, &dir, &[log]);
    let seen = protocols(&e);
    drop(e);
    remove(&dir);
    assert_eq!(seen.iter().filter(|p| *p == "HTTP").count(), 6, "{seen:?}");
}

#[test]
fn a_table_of_keys_decrypts() {
    let Some((worker, corpus)) = setup() else {
        return;
    };
    let dir = tmp("options-esp");
    let row = |from, to, spi, key, auth| {
        pref(
            "uat:esp_sa",
            format!(
                r#""IPv4","{from}","{to}","{spi}","AES-CBC [RFC3602]","{key}","HMAC-SHA-1-96 [RFC2404]","{auth}","32-bit","0""#
            ),
        )
    };
    let options = [
        pref("esp.enable_encryption_decode", "TRUE"),
        row(
            "192.168.0.1",
            "192.168.0.100",
            "0x070883c2",
            "0x5de1a4c2c72662c9fda7a7c78cd25623",
            "0x51c9213c18232f8f26c70c4dee6e0e6d56e31e8a",
        ),
        row(
            "192.168.0.100",
            "192.168.0.1",
            "0xc254fe64",
            "0x88e1dad7140af03b8d4f3d734d21be4b",
            "0x3e00d517c1220d4b7d2950fcc02edd4b6023d278",
        ),
    ];
    let e = open(
        &worker,
        &corpus.join("esp-bug-12671.pcapng.gz"),
        &dir,
        &options,
    );
    let seen = protocols(&e);
    let notices = e.take_notices();
    drop(e);
    remove(&dir);
    assert!(seen.iter().any(|p| p == "ICMP"), "{seen:?} {notices:?}");
}

#[test]
fn an_option_that_cant_be_is_said_without_its_value() {
    let Some((worker, corpus)) = setup() else {
        return;
    };
    let dir = tmp("options-bad");
    let options = [pref("tls.no_such", "secret"), pref("uat:no_such", "secret")];
    let e = open(&worker, &corpus.join("dhcp.pcap"), &dir, &options);
    let notices = e.take_notices().join("\n");
    let rows = e.rows();
    drop(e);
    remove(&dir);
    assert_eq!(rows, 4);
    assert!(notices.contains("tls.no_such isn't used"), "{notices}");
    assert!(notices.contains("uat:no_such isn't used"), "{notices}");
    assert!(!notices.contains("secret"), "{notices}");
}

#[test]
fn decode_as_offers_what_the_packet_has_and_applies() {
    let Some((worker, corpus)) = setup() else {
        return;
    };
    let cap = corpus.join("dhcp.pcap");
    let dir = tmp("options-decode");
    let e = open(&worker, &cap, &dir, &[]);
    let tables = e.decode_as(0, None, T).unwrap();
    let udp = tables.iter().find(|t| t.table == "udp.port").unwrap();
    let values: Vec<&str> = udp.values.iter().map(|v| &v.value[..]).collect();
    assert_eq!(values, ["68", "67"]);
    assert_eq!(udp.values[1].now, "dhcp");
    assert!(udp.values[0].label.contains("source"), "{:?}", udp.values);
    assert!(udp.choices.iter().any(|c| c.value == "tftp"));
    assert!(!tables.iter().any(|t| t.table == "tcp.port"));
    drop(e);

    let rules = ["udp.port==67,tftp", "udp.port==68,tftp"];
    let options = rules.map(|r| Opt::DecodeAs(r.into()));
    let e = open(&worker, &cap, &dir, &options);
    let seen = protocols(&e);
    drop(e);
    remove(&dir);
    assert_eq!(seen, ["TFTP"; 4]);
}

#[test]
fn custom_columns_say_what_tsharks_do() {
    let Some((worker, corpus)) = setup() else {
        return;
    };
    let columns = [
        "tcp.srcport || udp.srcport",
        "ip.addr",
        "tcp.len + 1",
        "tcp.flags",
        "http.host",
        "dhcp.option.type or dns.qry.name",
        "tcp.flags.syn",
        "frame.time_delta",
        "eth.src",
        "count(ip.addr)",
        "http.request.method && ip",
        "tcp.payload",
        "udp",
        "no.such.field",
    ];
    let format: Vec<String> = (columns.iter().enumerate())
        .map(|(i, c)| format!("\"c{i}\",\"%Cus:{c}:0:R\""))
        .collect();
    let format = format!("gui.column.format:{}", format.join(","));
    for name in [
        "http.pcap",
        "dhcp.pcap",
        "dns+icmp.pcapng.gz",
        "http-ooo.pcap",
    ] {
        let cap = corpus.join(name);
        let Some(lines) = tshark(&cap, &["-T", "tabs", "-o", &format]) else {
            return;
        };
        let dir = tmp("options-columns");
        let e = open(&worker, &cap, &dir, &[]);
        let frames: Vec<u64> = (0..e.rows()).collect();
        let columns = columns.map(String::from);
        let rows = e.cells(&frames, &columns, T).unwrap().unwrap();
        // Every filter finds its packet.
        let filters = e.cell_filters(0, &columns, T).unwrap().unwrap();
        for (f, text) in filters.iter().zip(&rows[0]) {
            assert!(!f.is_empty() || text.is_empty(), "{name}: {filters:?}");
            assert!(f.is_empty() || run_filter(&e, f).0.contains(&0), "{f}");
        }
        // Any packets, in any order.
        let some = e
            .cells(&[e.rows() - 1, 0], &columns[..2], T)
            .unwrap()
            .unwrap();
        drop(e);
        remove(&dir);
        assert_eq!(some, [&rows[rows.len() - 1][..2], &rows[0][..2]]);
        let ours: Vec<String> = rows.iter().map(|r| r.join("\t")).collect();
        assert_eq!(ours.len(), lines.len(), "{name}");
        for (o, t) in ours.iter().zip(&lines) {
            let fields =
                |s: &str| -> Vec<String> { s.split('\t').map(|f| f.trim().into()).collect() };
            assert_eq!(fields(o), fields(t), "{name}");
        }
    }
}
