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
        index(&cap, &dir.join("cache"));
        let w = Waker::default();
        let e = Engine::start(
            EngineConfig::new(worker.clone(), cap.clone(), dir.join("cache")),
            w.callback(),
        )
        .unwrap();
        let instant = e.state() == Pass1State::Done;
        w.wait_until("pass 1", || e.state() != Pass1State::Running);
        // The rows compared below have them.
        w.wait_until("colors", || e.marked());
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

    // An edit that keeps the file's size and write time: its content counts too.
    let prefs = profile.join("preferences");
    let mtime = std::fs::metadata(&prefs).unwrap().modified().unwrap();
    std::fs::write(&prefs, "tcp.relative_sequence_numbers:  TRUE\n").unwrap();
    std::fs::File::options()
        .write(true)
        .open(&prefs)
        .unwrap()
        .set_modified(mtime)
        .unwrap();
    let (e, instant) = start();
    assert!(
        !instant,
        "same size and time, other content: the cache must not be used"
    );
    assert_eq!(all_rows(&e), relative);
    drop(e);

    // Another settings folder: caught before the worker even reports what it read.
    let other = dir.join("other-profile");
    std::fs::create_dir_all(&other).unwrap();
    std::fs::copy(&prefs, other.join("preferences")).unwrap();
    let (e, _) = start();
    drop(e);
    // SAFETY: as above; no worker is running.
    unsafe { std::env::set_var("WIRESHARK_CONFIG_DIR", &other) };
    let (e, instant) = start();
    assert!(
        !instant,
        "another settings folder: the cache must not be used"
    );
    drop(e);
    unsafe { std::env::set_var("WIRESHARK_CONFIG_DIR", &profile) };
    drop(start().0);

    // Window-state files don't count.
    std::fs::write(profile.join("recent"), "gui.geometry: 1\n").unwrap();
    let (e, instant) = start();
    assert!(instant, "recent files are not part of the key");
    drop(e);
    let _ = std::fs::remove_dir_all(&dir);
}
