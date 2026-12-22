//! Stops a real dumpcap and checks the file it leaves: clean exit, every packet indexed,
//! and an Interface Statistics Block (ISB) at the end. Skipped when dumpcap is missing
//! or can't capture on loopback (no permission). Set `PACKETIDE_DUMPCAP` to choose a binary.

use packetide_capture::dumpcap::{DumpcapController, DumpcapSpawnConfig, SyncPipeMessage};
use packetide_core::pcapng::CaptureTailer;
use std::path::PathBuf;
use std::time::{Duration, Instant};

/// Leaves a test out where dumpcap can't be used; CI sets PACKETIDE_REQUIRE_DUMPCAP so that
/// none is left out there unseen.
fn skip(why: &str) {
    assert!(
        std::env::var_os("PACKETIDE_REQUIRE_DUMPCAP").is_none(),
        "{why}"
    );
    eprintln!("skipped: {why}");
}

fn dumpcap() -> Option<PathBuf> {
    let p = std::env::var_os("PACKETIDE_DUMPCAP")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            PathBuf::from(if cfg!(windows) {
                r"C:\Program Files\Wireshark\dumpcap.exe"
            } else {
                "/usr/bin/dumpcap"
            })
        });
    p.is_file().then_some(p)
}

fn loopback() -> &'static str {
    if cfg!(windows) {
        r"\Device\NPF_Loopback"
    } else {
        "lo"
    }
}

/// Walks a little-endian pcapng file, returning (block types in order, EPB count).
fn blocks(bytes: &[u8]) -> (Vec<u32>, usize) {
    let mut types = Vec::new();
    let mut at = 0;
    while at + 12 <= bytes.len() {
        let t = u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap());
        let len = u32::from_le_bytes(bytes[at + 4..at + 8].try_into().unwrap()) as usize;
        assert!(
            len >= 12 && len.is_multiple_of(4) && at + len <= bytes.len(),
            "torn block at {at}"
        );
        types.push(t);
        at += len;
    }
    assert_eq!(at, bytes.len(), "trailing bytes after last block");
    let epbs = types.iter().filter(|&&t| t == 6).count();
    (types, epbs)
}

#[test]
fn real_dumpcap_stop_leaves_a_complete_file_with_isb() {
    let Some(exe) = dumpcap() else {
        skip("no dumpcap");
        return;
    };
    let dir = std::env::temp_dir().join(format!("pi-real-dumpcap-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let out = dir.join("live.pcapng");

    let mut ctrl = DumpcapController::spawn(DumpcapSpawnConfig {
        executable: exe.clone(),
        args: vec![
            "-i".into(),
            loopback().into(),
            "-f".into(),
            "udp port 39917".into(),
            "-w".into(),
            out.to_string_lossy().into_owned(),
        ],
        working_dir: exe.parent().unwrap().to_path_buf(),
    })
    .expect("spawn dumpcap");

    // Wait until dumpcap has written the section header, or bail out on its error.
    let t0 = Instant::now();
    while std::fs::metadata(&out).map_or(true, |m| m.len() < 28) {
        if let Ok(Ok(SyncPipeMessage::ErrorMsg { primary, .. })) = ctrl.receiver().try_recv() {
            let _ = ctrl.stop();
            skip(&format!("dumpcap can't capture here: {primary}"));
            return;
        }
        assert!(
            t0.elapsed() < Duration::from_secs(10),
            "dumpcap never started writing"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    std::thread::sleep(Duration::from_millis(300));

    const SENT: usize = 200;
    let sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    for i in 0..SENT {
        sock.send_to(format!("packetide {i}").as_bytes(), "127.0.0.1:39917")
            .unwrap();
        std::thread::sleep(Duration::from_millis(1));
    }
    std::thread::sleep(Duration::from_millis(700));

    let status = ctrl.stop().expect("stop dumpcap");
    #[cfg(unix)]
    let clean = status.is_none_or(|s| s.success());
    #[cfg(windows)]
    let clean = status.is_none_or(|code| code == 0);
    assert!(clean, "dumpcap exited badly: {status:?}");

    let bytes = std::fs::read(&out).unwrap();
    let (types, epbs) = blocks(&bytes);
    assert_eq!(
        types.first(),
        Some(&0x0A0D0D0A),
        "starts with a section header"
    );
    assert_eq!(
        types.last(),
        Some(&5),
        "ends with an Interface Statistics Block: {:?}",
        &types[types.len().saturating_sub(4)..]
    );
    assert!(epbs >= SENT, "captured {epbs} of {SENT} packets");

    let mut tailer =
        CaptureTailer::open(&out, dir.join("sections.idx"), dir.join("frames.idx")).unwrap();
    tailer.poll_final().expect("index the stopped capture");
    let frames = std::fs::metadata(dir.join("frames.idx")).unwrap().len() / 32;
    assert_eq!(frames as usize, epbs, "every packet indexed");
    let _ = std::fs::remove_dir_all(&dir);
}
