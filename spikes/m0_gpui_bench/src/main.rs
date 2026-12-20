use std::sync::Arc;
use std::sync::atomic::{AtomicI32, Ordering};

use gpui::{App, AppContext, AsyncApp, Bounds, WindowBounds, WindowOptions, px, size};
use gpui_platform::application;
use m0_gpui_bench::ui::PacketideApp;

struct CliArgs {
    bench_mode: bool,
    require_hw_vsync: bool,
    win_width: f32,
    win_height: f32,
}

fn parse_dimension_arg(flag: &str, raw: &str, min_val: f32, max_val: f32) -> Result<f32, String> {
    let parsed: f32 = raw
        .parse()
        .map_err(|_| format!("invalid value for {flag}: '{raw}' (expected finite number)"))?;
    if !parsed.is_finite() || parsed <= 0.0 {
        return Err(format!(
            "invalid value for {flag}: '{raw}' (expected finite positive number)"
        ));
    }
    Ok(parsed.clamp(min_val, max_val))
}

fn parse_cli_args() -> Result<CliArgs, String> {
    let mut bench_mode = false;
    let mut require_hw_vsync = false;
    let mut win_width = 1440.0_f32;
    let mut win_height = 900.0_f32;

    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        if arg == "--bench" {
            bench_mode = true;
        } else if arg == "--require-hw-vsync" {
            require_hw_vsync = true;
        } else if arg == "--width" {
            let val = args
                .next()
                .ok_or_else(|| "missing value after --width".to_string())?;
            win_width = parse_dimension_arg("--width", &val, 640.0, 7680.0)?;
        } else if let Some(val) = arg.strip_prefix("--width=") {
            win_width = parse_dimension_arg("--width", val, 640.0, 7680.0)?;
        } else if arg == "--height" {
            let val = args
                .next()
                .ok_or_else(|| "missing value after --height".to_string())?;
            win_height = parse_dimension_arg("--height", &val, 480.0, 4320.0)?;
        } else if let Some(val) = arg.strip_prefix("--height=") {
            win_height = parse_dimension_arg("--height", val, 480.0, 4320.0)?;
        } else {
            return Err(format!("unknown argument: '{arg}'"));
        }
    }

    Ok(CliArgs {
        bench_mode,
        require_hw_vsync,
        win_width,
        win_height,
    })
}

fn main() {
    let cli = match parse_cli_args() {
        Ok(c) => c,
        Err(err) => {
            eprintln!("error: {err}");
            eprintln!(
                "usage: m0_gpui_bench [--bench] [--require-hw-vsync] [--width <640..7680>] [--height <480..4320>]"
            );
            std::process::exit(2);
        }
    };

    let bench_mode = cli.bench_mode;
    let require_hw_vsync = cli.require_hw_vsync;
    let win_width = cli.win_width;
    let win_height = cli.win_height;
    let exit_code = Arc::new(AtomicI32::new(0));
    let exit_code_run = exit_code.clone();

    application().run(move |cx: &mut App| {
        let bounds = Bounds::centered(None, size(px(win_width), px(win_height)), cx);
        let code_for_view = exit_code_run.clone();
        let open_task = cx.open_window(
            WindowOptions {
                focus: true,
                window_bounds: Some(WindowBounds::Windowed(bounds)),
                ..Default::default()
            },
            move |window, cx| {
                let code = code_for_view.clone();
                cx.new(move |cx| {
                    PacketideApp::new(
                        bench_mode,
                        require_hw_vsync,
                        win_width,
                        win_height,
                        code,
                        window,
                        cx,
                    )
                })
            },
        );

        let code_for_err = exit_code_run.clone();
        cx.spawn(async move |cx: &mut AsyncApp| match open_task.await {
            Ok(_) => {
                let _ = cx.update(|cx| cx.activate(true));
            }
            Err(err) => {
                eprintln!("FATAL: failed to open GPUI window: {err:#}");
                code_for_err.store(2, Ordering::Release);
                let _ = cx.update(|cx| cx.quit());
            }
        })
        .detach();
    });

    if bench_mode {
        let code = exit_code.load(Ordering::Acquire);
        if code != 0 {
            std::process::exit(code);
        }
    }
}
