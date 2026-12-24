//! The background pass takes shortcuts with the coloring rules (which rules it can skip for a
//! packet). With a user's own rules it must still find what the rows show, which are colored
//! without them. Its own test binary: it sets WIRESHARK_CONFIG_DIR for the workers it starts.
mod common;
use common::*;
use packetide_engine::*;
use std::collections::BTreeSet;
use std::time::Duration;

/// Filters that a shortcut could get wrong: "not", "or", "xor", columns, the packet's bytes,
/// functions, layers, expert items, and fields a protocol only registers when it is asked for.
const RULES: &[(&str, bool)] = &[
    ("tcp", false),
    ("diameter.Origin-Host contains \"a\"", true),
    ("radius.User_Name", true),
    ("icmp.type == 3 && !dns", true),
    ("_ws.col.info contains \"PUT\"", true),
    ("_ws.expert.severity == warning && tcp", true),
    ("http.request.method ^^ http.host", true),
    ("count(dns.a) > 1", true),
    (
        "frame contains \"local\" && !(dns.flags.response == 1)",
        true,
    ),
    ("len(udp.payload) > 60 && ip.addr#1", true),
    ("dns.flags.response == 1 || sctp.chunk_type == 0", true),
    ("ip.ttl < 5 && !pim && !ospf", true),
    ("!(tcp || udp || sctp)", true),
    ("tcp.flags.syn == 1", true),
    ("eth[0] & 1", true),
    ("udp", true),
];

#[test]
fn the_index_finds_the_color_that_the_row_has() {
    let Some((worker, corpus)) = setup() else {
        return;
    };
    let root = tmp("own-rules");
    let profile = root.join("profile");
    std::fs::create_dir_all(&profile).unwrap();
    let rules: Vec<String> = RULES
        .iter()
        .enumerate()
        .map(|(i, (filter, enabled))| {
            let filter = filter.replace('"', "\\\"");
            format!(
                "{{\"rule {i}\": {{\"filter\": \"{filter}\", \"foreground\": \"#000000\", \
                 \"background\": \"#0000{:02x}\", \"enabled\": {enabled}}}}}",
                i + 1
            )
        })
        .collect();
    let text = format!("[\n{}\n]\n", rules.join(",\n"));
    std::fs::write(profile.join("coloring_rules.jsonc"), text).unwrap();
    // SAFETY: the only test in this binary; no worker is running.
    unsafe { std::env::set_var("WIRESHARK_CONFIG_DIR", &profile) };

    let mut used = BTreeSet::new();
    for name in [
        "http-ooo.pcap",
        "dns+icmp.pcapng.gz",
        "dns-mdns.pcap",
        "dns-ooo.pcap",
        "netperfmeter.pcapng.gz",
    ] {
        let w = Waker::default();
        let c = EngineConfig::new(worker.clone(), corpus.join(name), root.join("cache"));
        let e = Engine::start(c, w.callback()).unwrap();
        w.wait_until("pass 1", || e.state() != Pass1State::Running);
        assert_eq!(e.state(), Pass1State::Done, "{name}");
        w.wait_until("colors", || e.marked());
        assert_eq!(e.take_notices(), Vec::<String>::new(), "{name}");
        let (mut block, mut at) = (0, 0u64);
        let mut of_rule = vec![Vec::new(); RULES.len()];
        while let Some(b) = e.block(block).unwrap().filter(|b| !b.is_empty()) {
            let mut i = 0;
            while i < b.len() {
                let want = (b.len() - i) as u32;
                let rows = e
                    .final_rows(at, want, Duration::from_secs(20))
                    .unwrap()
                    .unwrap();
                assert!(!rows.is_empty(), "{name}: frame {}", at + 1);
                for row in rows.into_iter().take(b.len() - i) {
                    let row = row.unwrap();
                    let mine = b.row(i).unwrap();
                    let color = row.color.map(|c| (c.fg, c.bg));
                    assert_eq!(
                        (mine.fg.zip(mine.bg), mine.severity),
                        (color, row.severity),
                        "{name}: frame {}",
                        at + 1
                    );
                    if let Some((_, bg)) = color {
                        of_rule[(bg[2] & 0xff) as usize - 1].push(at);
                    }
                    i += 1;
                    at += 1;
                }
            }
            block += 1;
        }
        assert_eq!(at, e.rows(), "{name}");
        // A filter on the rule, and the packet's details, name the same one.
        for (i, frames) in of_rule.iter().enumerate().filter(|(_, f)| !f.is_empty()) {
            used.insert(i);
            let filter = format!("frame.coloring_rule.name == \"rule {i}\"");
            assert_eq!(run_filter(&e, &filter).0, *frames, "{name}: {filter}");
            let wait = Duration::from_secs(20);
            let roots = e.tree(frames[0], Some(0), 0, wait).unwrap().nodes;
            let frame = roots.iter().find(|n| n.abbrev == "frame").unwrap();
            let items = e.tree(frames[0], Some(0), frame.id, wait).unwrap().nodes;
            assert!(
                items.iter().any(|n| {
                    n.abbrev == "frame.coloring_rule.name"
                        && n.label.contains(&format!("rule {i}]"))
                }),
                "{name}: frame {}: rule {i}",
                frames[0] + 1
            );
        }
    }
    assert!(!used.contains(&0), "the disabled rule colors nothing");
    assert!(used.contains(&4), "the rule about a column does");
    assert!(used.len() >= 6, "the captures use many rules: {used:?}");
    remove(&root);
}
