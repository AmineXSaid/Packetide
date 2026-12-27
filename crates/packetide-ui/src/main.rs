mod app;
mod assets;
mod dissect;
mod elevate;
mod filter;
mod model;
mod motion;
mod options;
mod panes;
mod recents;
mod render;
mod search;
mod settings;
mod stream_text;
mod theme;
mod timefmt;

/// Held by the tests that move this process's folders (the environment is shared by all).
#[cfg(test)]
static TEST_ENV: std::sync::Mutex<()> = std::sync::Mutex::new(());

use gpui_kit::component::TitleBar;
use gpui_kit::*;

fn main() {
    // `packetide <file>` opens a capture; `packetide --capture <iface>` starts capturing
    // (used when restarting elevated for Npcap admin-only mode).
    let args: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();
    let (open_arg, capture_arg) = match args.as_slice() {
        [flag, iface, ..] if flag == "--capture" => {
            (None, Some(iface.to_string_lossy().into_owned()))
        }
        [flag, ..]
            if flag
                .to_str()
                .is_some_and(|f| f.starts_with("--") && !std::path::Path::new(f).exists()) =>
        {
            println!(
                "Packetide {}\n\npacketide [file]                   open a capture file\npacketide --capture <interface>    start capturing on an interface",
                env!("CARGO_PKG_VERSION")
            );
            std::process::exit(if flag == "--help" || flag == "--version" {
                0
            } else {
                2
            });
        }
        [file, ..] => (Some(std::path::PathBuf::from(file)), None),
        [] => (None, None),
    };
    gpui_kit::application()
        .with_assets(assets::Assets)
        .run(move |cx| {
            gpui_kit::init(cx);
            settings::load();
            options::load();
            theme::install(cx);
            app::bind_keys(cx);
            let bounds = Bounds::centered(None, size(px(1440.), px(900.)), cx);
            let (open_arg, capture_arg) = (open_arg.clone(), capture_arg.clone());
            gpui_kit::open_window(
                WindowOptions {
                    window_bounds: Some(WindowBounds::Windowed(bounds)),
                    // Below this the panes have no room for what they show.
                    window_min_size: Some(size(px(760.), px(480.))),
                    ..TitleBar::window_options()
                },
                cx,
                move |window, cx| {
                    let shell = cx.new(|cx| app::Shell::new(window, cx));
                    shell.update(cx, |s, cx| {
                        window.focus(&s.focus_handle(), cx);
                        if let Some(p) = open_arg {
                            s.open_from_cli(p, window, cx);
                        }
                        if let Some(iface) = capture_arg {
                            s.capture_from_cli(iface, cx);
                        }
                        if let Ok(script) = std::env::var("PACKETIDE_SCRIPT") {
                            s.run_script(script, window, cx);
                        }
                    });
                    shell
                },
            )
            .detach_and_log_err(cx);
            cx.activate(true);
        });
}
