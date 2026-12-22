//! Workers that aren't the one this app was built with, and two windows on one file.
mod common;
use common::*;
use packetide_engine::*;
#[cfg(unix)]
use std::path::{Path, PathBuf};
use std::time::Duration;
#[cfg(unix)]
use std::time::Instant;

/// A stand-in for the worker that writes `out` and then stays.
#[cfg(unix)]
fn fake(dir: &Path, out: &[u8]) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;
    std::fs::write(dir.join("out"), out).unwrap();
    let p = dir.join("worker");
    std::fs::write(&p, "#!/bin/sh\ncat out\nexec sleep 600\n").unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
    p
}

#[cfg(unix)]
fn fails_with(name: &str, out: &[u8]) -> String {
    let dir = tmp(name);
    let cap = dir.join("a.pcap");
    std::fs::write(&cap, b"x").unwrap();
    let w = Waker::default();
    let t = Instant::now();
    let e = Engine::start(
        EngineConfig::new(fake(&dir, out), cap, dir.join("cache")),
        w.callback(),
    )
    .unwrap();
    w.wait_until("the failure", || e.state() != Pass1State::Running);
    // Not after the 600 seconds the worker would have stayed.
    assert!(t.elapsed() < Duration::from_secs(10));
    assert!(e.check_filter("tcp", Duration::from_secs(1)).is_err());
    let Pass1State::Failed(why) = e.state() else {
        panic!("{:?}", e.state())
    };
    drop(e);
    let _ = std::fs::remove_dir_all(&dir);
    why
}

#[cfg(unix)]
#[test]
fn a_worker_of_another_version_is_refused() {
    // A Hello whose layout after the version is anything.
    let why = fails_with("old", &[8, 0, 0, 0, 0x81, 3, 0, 0, 0, 9, 9, 9]);
    assert!(why.contains("version 3"), "{why}");
}

#[cfg(unix)]
#[test]
fn an_unreadable_answer_ends_the_analysis() {
    let why = fails_with("garbled", &[5, 0, 0, 0, 0xEE, 1, 2, 3, 4]);
    assert!(why.contains("can't be read"), "{why}");
}

#[test]
fn many_windows_can_open_one_new_file_at_once() {
    let Some((worker, corpus)) = setup() else {
        return;
    };
    let cap = corpus.join("http-ooo.pcap");
    for round in 0..15 {
        let dir = tmp(&format!("race{round}"));
        std::thread::scope(|s| {
            for _ in 0..4 {
                s.spawn(|| {
                    let c = EngineConfig::new(worker.clone(), cap.clone(), dir.clone());
                    let w = Waker::default();
                    let e = Engine::start(c, w.callback()).unwrap();
                    w.wait_until("pass 1", || e.state() != Pass1State::Running);
                    assert_eq!(e.state(), Pass1State::Done);
                    assert_eq!(all_rows(&e).len(), 16);
                });
            }
        });
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// A window that opens a file while others close it: the last one out tidies the session
/// folders away, which must not catch the one coming in.
#[test]
fn windows_can_open_a_file_while_others_close_it() {
    let Some((worker, corpus)) = setup() else {
        return;
    };
    let cap = corpus.join("http-ooo.pcap");
    let dir = tmp("comings");
    std::thread::scope(|s| {
        for _ in 0..8 {
            s.spawn(|| {
                for _ in 0..60 {
                    let c = EngineConfig::new(worker.clone(), cap.clone(), dir.clone());
                    drop(Engine::start(c, || {}).unwrap());
                }
            });
        }
    });
    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(target_os = "linux")]
#[test]
fn a_file_name_need_not_be_utf8() {
    use std::os::unix::ffi::OsStringExt;
    let Some((worker, corpus)) = setup() else {
        return;
    };
    let dir = tmp("name");
    let cap = dir.join(std::ffi::OsString::from_vec(b"caf\xe9.pcap".to_vec()));
    std::fs::copy(corpus.join("http-ooo.pcap"), &cap).unwrap();
    let w = Waker::default();
    let e = Engine::start(
        EngineConfig::new(worker, cap, dir.join("cache")),
        w.callback(),
    )
    .unwrap();
    w.wait_until("pass 1", || e.state() != Pass1State::Running);
    assert_eq!(e.state(), Pass1State::Done);
    drop(e);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_fields_whole_value_is_there_though_its_label_is_cut() {
    let Some((worker, corpus)) = setup() else {
        return;
    };
    let dir = tmp("value");
    let w = Waker::default();
    let e = Engine::start(
        EngineConfig::new(worker, corpus.join("sip-rtp.pcapng"), dir.clone()),
        w.callback(),
    )
    .unwrap();
    w.wait_until("pass 1", || e.session_done());
    let t = Duration::from_secs(20);
    let roots = e.tree(6, None, 0, t).unwrap().nodes;
    let rtp = roots.iter().find(|n| n.abbrev == "rtp").unwrap();
    let kids = e.tree(6, None, rtp.id, t).unwrap().nodes;
    let payload = kids.iter().find(|n| n.abbrev == "rtp.payload").unwrap();
    assert!(payload.label.len() < 320);
    let v = e.value(6, None, payload.id, t).unwrap().value;
    assert_eq!(v.len(), 320);
    assert_eq!(v.len(), payload.len as usize * 2);
    // Its bytes lead back to it, or to nothing past the packet's end.
    let path = e.field_at(6, None, 0, payload.start as usize, t).unwrap();
    assert_eq!(path, [rtp.id, payload.id]);
    assert_eq!(
        e.field_at(6, None, 0, 1 << 20, t).unwrap(),
        Vec::<u32>::new()
    );
    // Old names of protocols are pointed out.
    let FilterCheck::Ok { warning } = e.check_filter("bootp.option.type == 53", t).unwrap() else {
        panic!()
    };
    assert_eq!(warning.unwrap(), "\"bootp\" is an old name for \"dhcp\"");
    drop(e);
    let _ = std::fs::remove_dir_all(&dir);
}
