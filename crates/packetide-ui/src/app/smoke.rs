//! The whole window, driven with keys and clicks. No worker here: what it adds is covered by
//! the engine's tests and the oracle.
use crate::{app, theme};
use gpui_kit::{Modifiers, TestAppContext, VisualTestContext, px, size};
use std::time::{Duration, Instant};

#[path = "../../../packetide-core/examples/gen_automotive/traffic.rs"]
#[allow(dead_code)]
mod traffic;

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

    // Marks, a time reference and copies, from the list.
    let time = |cx: &mut VisualTestContext, f: u64| {
        table.read_with(cx, |t, _| t.state.borrow().texts(f)[1].clone())
    };
    cx.simulate_click(third, Modifiers::none());
    until(cx, "the third match", |cx| selected(cx) == Some(92));
    assert_eq!(time(cx, 92), "92.000000");
    cx.simulate_keystrokes("ctrl-t ctrl-m down");
    until(cx, "the row below", |cx| selected(cx) == Some(93));
    assert_eq!(
        (time(cx, 91), time(cx, 92), time(cx, 93)),
        ("91.000000".into(), "*REF*".into(), "1.000000".into())
    );
    cx.simulate_keystrokes("ctrl-m down ctrl-shift-n");
    until(cx, "the first mark", |cx| selected(cx) == Some(92));
    cx.simulate_keystrokes("ctrl-c");
    let copied = cx.update(|_, cx| cx.read_from_clipboard().and_then(|c| c.text()));
    assert_eq!(
        copied.unwrap().split('\t').take(2).collect::<Vec<_>>(),
        ["93", "*REF*"]
    );
    cx.simulate_keystrokes("ctrl-shift-m");
    let marked = table.read_with(cx, |t, _| t.state.borrow().marked.runs());
    assert_eq!(marked, [(90, 99)]);
    cx.simulate_keystrokes("ctrl-alt-t ctrl-alt-m");
    let left = table.read_with(cx, |t, _| t.state.borrow().marked.len());
    assert_eq!((left, time(cx, 93)), (0, "93.000000".into()));
    let _ = std::fs::remove_dir_all(&dir);
}

/// The export dialogs down to the files, with the real worker if there is one.
#[gpui_kit::test]
fn export_to_files(cx: &mut TestAppContext) {
    let _env = crate::TEST_ENV.lock().unwrap_or_else(|e| e.into_inner());
    let worker = std::env::var_os("PACKETIDE_WORKER").filter(|w| std::path::Path::new(w).is_file());
    if worker.is_none() {
        eprintln!("skipped: no PACKETIDE_WORKER");
        return;
    }
    let dir = std::env::temp_dir().join(format!("packetide-export-{}", std::process::id()));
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
    }
    let file = dir.join("a.pcap");
    std::fs::write(&file, capture(100)).unwrap();
    cx.executor().allow_parking();
    cx.update(|cx| {
        gpui_kit::init(cx);
        theme::install(cx);
        app::bind_keys(cx);
    });
    let mut shell = None;
    let (_root, cx) = cx.add_window_view(|window, cx| {
        let s = gpui_kit::AppContext::new(cx, |cx| app::Shell::new(window, cx));
        shell = Some(s.clone());
        gpui_kit::component::Root::new(s, window, cx)
    });
    let shell = shell.unwrap();
    cx.simulate_resize(size(px(1200.), px(800.)));
    shell.update_in(cx, |s, window, cx| {
        window.focus(&s.focus_handle(), cx);
        s.open_from_cli(file.clone(), window, cx)
    });
    let table = shell.read_with(cx, |s, _| s.table.clone());
    until(cx, "the rows", |cx| {
        table.read_with(cx, |t, _| t.state.borrow().row_count()) == 100
            && shell.read_with(cx, |s, _| s.dissection().is_some())
    });
    let choose = |cx: &mut VisualTestContext, to: &std::path::Path| {
        until(cx, "the file dialog", |cx| cx.did_prompt_for_new_path());
        let path = to.to_path_buf();
        cx.simulate_new_path_selection(move |_| Some(path));
        until(cx, "the file", |_| to.is_file());
    };

    // What is displayed: the filter's ten packets.
    cx.simulate_keystrokes("ctrl-/");
    cx.simulate_input("frame.len > 149");
    cx.simulate_keystrokes("enter");
    until(cx, "the filter", |cx| {
        table.read_with(cx, |t, _| t.state.borrow().row_count()) == 10
    });
    until(cx, "the filter's end", |cx| {
        shell.read_with(cx, |s, _| s.job.is_none())
    });
    cx.dispatch_action(app::ExportText);
    cx.simulate_keystrokes("enter");
    let text = dir.join("a.txt");
    choose(cx, &text);
    let text = std::fs::read_to_string(text).unwrap();
    assert_eq!(text.matches("Frame Length: ").count(), 10, "{text}");

    // All of them would have been 24 + 100 packets.
    cx.dispatch_action(app::ExportPackets);
    cx.simulate_keystrokes("enter");
    let packets = dir.join("b.pcapng");
    choose(cx, &packets);
    let bytes = std::fs::read(&packets).unwrap();
    assert_eq!(bytes[..4], [0x0a, 0x0d, 0x0d, 0x0a]);
    assert!((1500..3000).contains(&bytes.len()), "{}", bytes.len());

    // Both as one, opened.
    cx.dispatch_action(app::MergeCaptures);
    cx.simulate_keystrokes("enter");
    assert!(!cx.did_prompt_for_new_path(), "one capture can't be merged");
    let add = cx.debug_bounds("merge-add").unwrap();
    let add = gpui_kit::point(add.left() + px(20.), add.center().y);
    cx.simulate_click(add, Modifiers::none());
    assert!(cx.did_prompt_for_paths());
    let more = packets.clone();
    cx.simulate_path_prompt_response(move |_| Some(vec![more]));
    cx.run_until_parked();
    cx.simulate_keystrokes("enter");
    let merged = dir.join("c.pcapng");
    choose(cx, &merged);
    until(cx, "the merged capture", |cx| {
        // The filter goes on to the next file: ten of the first, and the ten exported.
        table.read_with(cx, |t, _| t.state.borrow().row_count()) == 20
            && shell.read_with(cx, |s, _| s.capture.as_ref().unwrap().frame_count()) == 110
    });

    // A transferred file.
    let Some(corpus) = std::env::var_os("PACKETIDE_CORPUS") else {
        eprintln!("transferred files skipped: no PACKETIDE_CORPUS");
        let _ = std::fs::remove_dir_all(&dir);
        return;
    };
    let http = std::path::Path::new(&corpus).join("http-brotli.pcapng");
    cx.simulate_keystrokes("ctrl-/ ctrl-a backspace enter");
    shell.update_in(cx, |s, window, cx| s.open_from_cli(http, window, cx));
    until(cx, "the HTTP capture", |cx| {
        table.read_with(cx, |t, _| t.state.borrow().row_count()) == 10
            && shell.read_with(cx, |s, _| s.dissection().is_some_and(|d| !d.is_busy()))
    });
    cx.dispatch_action(app::ShowObjects);
    let pane = shell.read_with(cx, |s, _| s.statistics.as_ref().unwrap().view.clone());
    until(cx, "the list of files", |cx| {
        pane.read_with(cx, |p, _| p.can_save())
    });
    pane.update(cx, |p, cx| p.save(true, cx));
    until(cx, "the folder dialog", |cx| cx.did_prompt_for_paths());
    let to = dir.clone();
    cx.simulate_path_prompt_response(move |_| Some(vec![to]));
    let saved = dir.join("test.txt");
    until(cx, "the transferred file", |_| saved.is_file());
    assert_eq!(std::fs::metadata(&saved).unwrap().len(), 66);
    let _ = std::fs::remove_dir_all(&dir);
}

#[gpui_kit::test]
fn sessions_of_a_drive(cx: &mut TestAppContext) {
    let _env = crate::TEST_ENV.lock().unwrap_or_else(|e| e.into_inner());
    let worker = std::env::var_os("PACKETIDE_WORKER").filter(|w| std::path::Path::new(w).is_file());
    if worker.is_none() {
        eprintln!("skipped: no PACKETIDE_WORKER");
        return;
    }
    let dir = std::env::temp_dir().join(format!("packetide-sessions-{}", std::process::id()));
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
    }
    let file = dir.join("a.pcap");
    let packets = traffic::write_drive(std::fs::File::create(&file).unwrap()).unwrap();
    cx.executor().allow_parking();
    cx.update(|cx| {
        gpui_kit::init(cx);
        theme::install(cx);
        app::bind_keys(cx);
    });
    let mut shell = None;
    let (_root, cx) = cx.add_window_view(|window, cx| {
        let s = gpui_kit::AppContext::new(cx, |cx| app::Shell::new(window, cx));
        shell = Some(s.clone());
        gpui_kit::component::Root::new(s, window, cx)
    });
    let shell = shell.unwrap();
    cx.simulate_resize(size(px(1200.), px(800.)));
    shell.update_in(cx, |s, window, cx| {
        window.focus(&s.focus_handle(), cx);
        s.open_from_cli(file.clone(), window, cx)
    });
    let table = shell.read_with(cx, |s, _| s.table.clone());
    until(cx, "the rows", |cx| {
        table.read_with(cx, |t, _| t.state.borrow().row_count()) == packets
            && shell.read_with(cx, |s, _| s.dissection().is_some())
    });
    let rows =
        |cx: &mut VisualTestContext| table.read_with(cx, |t, _| t.state.borrow().row_count());
    cx.dispatch_action(app::ShowSessions);
    let pane = shell.read_with(cx, |s, _| s.sessions.as_ref().unwrap().view.clone());
    until(cx, "the sessions", |cx| {
        pane.read_with(cx, |p, _| p.shown().is_some())
    });
    // SOME/IP needs its port in the preferences; DoIP is found without.
    assert_eq!(pane.read_with(cx, |p, _| p.shown()), Some((2, 0, None)));

    // The fourth request is the refused one: the list goes to its answer.
    cx.simulate_keystrokes("down down down down");
    let (.., about) = pane.read_with(cx, |p, _| p.shown()).unwrap();
    let (title, text, frame) = about.expect("a request");
    assert!(title.starts_with("Security access, send key"), "{title}");
    assert!(text.starts_with("Refused: invalid key"), "{text}");
    let at = |cx: &mut VisualTestContext| {
        cx.run_until_parked();
        table.read_with(cx, |t, _| t.state.borrow().selected)
    };
    assert_eq!(at(cx), Some(u64::from(frame) - 1));

    // The timeline has the same one selected, and Return shows only its packets.
    cx.dispatch_action(app::ShowTimeline);
    let (.., about) = pane.read_with(cx, |p, _| p.shown()).unwrap();
    assert_eq!(about, Some((title, text, frame)));
    cx.simulate_keystrokes("enter");
    until(cx, "the request's packets", |cx| {
        (2..=4).contains(&rows(cx))
    });
    let _ = std::fs::remove_dir_all(&dir);
}
