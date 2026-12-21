mod app;
mod filter;
mod model;
mod motion;
mod panes;
mod recents;
mod render;
mod theme;

use gpui_kit::component::TitleBar;
use gpui_kit::*;

fn main() {
    let open_arg = std::env::args_os().nth(1).map(std::path::PathBuf::from);
    gpui_kit::application()
        .with_assets(gpui_kit::assets::AllAssets)
        .run(move |cx| {
            gpui_kit::init(cx);
            theme::install(cx);
            app::bind_keys(cx);
            let bounds = Bounds::centered(None, size(px(1440.), px(900.)), cx);
            let open_arg = open_arg.clone();
            gpui_kit::open_window(
                WindowOptions { window_bounds: Some(WindowBounds::Windowed(bounds)), ..TitleBar::window_options() },
                cx,
                move |window, cx| {
                    let shell = cx.new(|cx| app::Shell::new(window, cx));
                    shell.update(cx, |s, cx| {
                        window.focus(&s.focus_handle(), cx);
                        if let Some(p) = open_arg {
                            s.open_from_cli(p, window, cx);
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
