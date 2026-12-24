//! A Wireshark profile with trouble in it costs the user a warning, not the dissection. Its own
//! test binary: it sets WIRESHARK_CONFIG_DIR for the workers it starts.
mod common;
use common::*;
use packetide_engine::*;
use std::time::Duration;

#[test]
fn trouble_in_the_profile_is_only_a_warning() {
    let Some((worker, corpus)) = setup() else {
        return;
    };
    let cap = corpus.join("http-ooo.pcap");
    let root = tmp("bad-profile");
    let open = |name: &str, file: Option<(&str, &str)>| {
        let profile = root.join(name);
        std::fs::create_dir_all(&profile).unwrap();
        if let Some((file, text)) = file {
            std::fs::write(profile.join(file), text).unwrap();
        }
        // SAFETY: the only test in this binary; no worker is running.
        unsafe { std::env::set_var("WIRESHARK_CONFIG_DIR", &profile) };
        let w = Waker::default();
        let cache = root.join(format!("{name}-cache"));
        let c = EngineConfig::new(worker.clone(), cap.clone(), cache);
        let e = Engine::start(c, w.callback()).unwrap();
        w.wait_until("pass 1", || e.state() != Pass1State::Running);
        assert_eq!(e.state(), Pass1State::Done, "{name}");
        // The rows compared below have them.
        w.wait_until("colors", || e.marked());
        assert!(e.quarantined().is_empty(), "{name}");
        let notices = e.take_notices();
        assert!(e.take_notices().is_empty(), "each is given once");
        (e, notices)
    };
    let (e, none) = open("empty", None);
    assert_eq!(none, Vec::<String>::new());
    let rows = all_rows(&e);
    assert_eq!(rows.len(), 16);
    drop(e);

    // What Wireshark 2.0 and older wrote as their default rule.
    let old = "@Checksum Errors@eth.fcs_bad==1 || ip.checksum_bad==1@[0,0,0][65535,24383,24383]\n";
    for (name, file, text, says) in [
        ("old-rule", "colorfilters", old, "eth.fcs_bad"),
        ("rsa-key", "rsa_keys", "\"/nowhere/a.pem\",\"\"\n", "a.pem"),
        ("wlan", "80211_keys", "\"wep\",\"not hex\"\n", "WEP and WPA"),
    ] {
        let (e, notices) = open(name, Some((file, text)));
        assert_eq!(all_rows(&e).len(), 16, "{name}");
        assert!(
            notices.iter().any(|n| n.contains(says)),
            "{name}: {notices:?}"
        );
    }

    // Other columns than Wireshark's default ones: ours are filled all the same.
    let columns = "gui.column.format: \"No.\", \"%m\", \"Host\", \"%Cus:http.host:0:R\", \
                   \"From\", \"%us\"\ngui.column.hide: 4\n";
    let (e, notices) = open("columns", Some(("preferences", columns)));
    assert_eq!(notices, Vec::<String>::new());
    assert_eq!(all_rows(&e), rows);
    let about = e.about(0, None, Duration::from_secs(20)).unwrap();
    assert!(
        about.columns.iter().all(|c| !c.is_empty()),
        "{:?}",
        about.columns
    );
    drop(e);
    let _ = std::fs::remove_dir_all(&root);
}
