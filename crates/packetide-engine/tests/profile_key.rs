//! The Wireshark profile is part of the cache key. Its own test binary: it sets
//! WIRESHARK_CONFIG_DIR for the workers it starts.
mod common;
use common::*;
use packetide_engine::*;

#[test]
fn editing_the_profile_invalidates_the_cache() {
    let Some((worker, corpus)) = setup() else {
        return;
    };
    let dir = tmp("profile");
    let profile = dir.join("profile");
    std::fs::create_dir_all(&profile).unwrap();
    // SAFETY: the only test in this binary; set before any worker starts.
    unsafe { std::env::set_var("WIRESHARK_CONFIG_DIR", &profile) };
    let cap = corpus.join("http-ooo.pcap");
    let start = || {
        let w = Waker::default();
        let e = Engine::start(
            EngineConfig::new(worker.clone(), cap.clone(), dir.join("cache")),
            w.callback(),
        )
        .unwrap();
        let instant = e.state() == Pass1State::Done;
        w.wait_until("pass 1", || e.state() != Pass1State::Running);
        (e, instant)
    };
    let (e, _) = start();
    let relative = all_rows(&e);
    drop(e);
    let (e, instant) = start();
    assert!(instant, "unchanged profile: instant reopen");
    drop(e);

    std::fs::write(
        profile.join("preferences"),
        "tcp.relative_sequence_numbers: FALSE\n",
    )
    .unwrap();
    let (e, instant) = start();
    assert!(!instant, "edited profile: the cache must not be used");
    let absolute = all_rows(&e);
    assert_eq!(absolute.len(), relative.len());
    assert_ne!(absolute, relative, "Info shows absolute sequence numbers");
    drop(e);

    // Window-state files don't count.
    std::fs::write(profile.join("recent"), "gui.geometry: 1\n").unwrap();
    let (e, instant) = start();
    assert!(instant, "recent files are not part of the key");
    drop(e);
    let _ = std::fs::remove_dir_all(&dir);
}
