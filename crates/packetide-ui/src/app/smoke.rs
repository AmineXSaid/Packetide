//! The whole window, driven with keys and clicks. No worker here: what it adds is covered by
//! the engine's tests and the oracle.
use crate::{app, theme};
use gpui_kit::{Modifiers, TestAppContext, VisualTestContext, px, size};
use std::time::{Duration, Instant};

/// `n` Ethernet packets of 60, 61, … bytes.
fn capture(n: u32) -> Vec<u8> {
    let mut b = Vec::new();
    for v in [0xa1b2c3d4u32, 0x0004_0002, 0, 0, 65535, 1] {
        b.extend(v.to_le_bytes());
    }
    for i in 0..n {
        let len = 60 + i % 1000;
        for v in [1_700_000_000 + i, 0, len, len] {
            b.extend(v.to_le_bytes());
        }
        b.extend(vec![0u8; len as usize]);
    }
    b
}

/// Lets the window work until `f` says so: files are read on threads of their own.
fn until(
    cx: &mut VisualTestContext,
    what: &str,
    mut f: impl FnMut(&mut VisualTestContext) -> bool,
) {
    let t = Instant::now();
    loop {
        cx.executor().advance_clock(Duration::from_millis(50));
        cx.run_until_parked();
        if f(cx) {
            return;
        }
        assert!(t.elapsed() < Duration::from_secs(20), "waited for {what}");
        std::thread::sleep(Duration::from_millis(5));
    }
}

#[gpui_kit::test]
fn open_click_and_filter(cx: &mut TestAppContext) {
    let _env = crate::TEST_ENV.lock().unwrap_or_else(|e| e.into_inner());
    let dir = std::env::temp_dir().join(format!("packetide-smoke-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    // SAFETY: TEST_ENV is held.
    unsafe {
        for k in [
            "XDG_CONFIG_HOME",
            "XDG_CACHE_HOME",
            "LOCALAPPDATA",
            "APPDATA",
        ] {
            std::env::set_var(k, dir.join("home"));
        }
        std::env::set_var("PACKETIDE_WORKER", dir.join("none"));
    }
    let file = dir.join("a.pcap");
    std::fs::write(&file, capture(100)).unwrap();
    cx.executor().allow_parking();
    cx.update(|cx| {
        gpui_kit::init(cx);
        theme::install(cx);
        app::bind_keys(cx);
    });
    let (shell, cx) = cx.add_window_view(app::Shell::new);
    cx.simulate_resize(size(px(1200.), px(800.)));
    shell.update_in(cx, |s, window, cx| {
        window.focus(&s.focus_handle(), cx);
        s.open_from_cli(file.clone(), window, cx)
    });
    let table = shell.read_with(cx, |s, _| s.table.clone());
    let shown =
        |cx: &mut VisualTestContext| table.read_with(cx, |t, _| t.state.borrow().row_count());
    let selected =
        |cx: &mut VisualTestContext| table.read_with(cx, |t, _| t.state.borrow().selected);
    until(cx, "the rows", |cx| shown(cx) == 100);

    // A click takes the row under it, the arrow keys go on from there.
    let third = table.read_with(cx, |t, _| t.state.borrow().row_center(2));
    cx.simulate_click(third, Modifiers::none());
    until(cx, "the click", |cx| selected(cx) == Some(2));
    cx.simulate_keystrokes("down down");
    until(cx, "the keys", |cx| selected(cx) == Some(4));
    cx.simulate_keystrokes("ctrl-end");
    until(cx, "the last packet", |cx| selected(cx) == Some(99));

    // A filter typed and applied with Enter, then cleared.
    cx.simulate_keystrokes("ctrl-/");
    cx.simulate_input("frame.len > 149");
    cx.simulate_keystrokes("enter");
    until(cx, "the filter", |cx| shown(cx) == 10);
    let _ = std::fs::remove_dir_all(&dir);
}
