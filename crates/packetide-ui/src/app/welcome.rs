//! The start page: recent files, then the interfaces to capture on with their traffic.

use gpui_kit::component::tooltip::Tooltip;

use super::*;
use crate::recents::{human_ago, human_size};

/// Width of one sparkline sample, with the gap to the next.
const BAR: f32 = 3.0;
const SPARK_H: f32 = 16.0;

/// The last samples as bars, newest on the right.
fn sparkline(samples: &VecDeque<u64>, color: Hsla) -> impl IntoElement + use<> {
    let samples: Vec<u64> = samples.iter().copied().collect();
    canvas(
        |_, _, _| (),
        move |b, _, window, _| {
            let top = samples.iter().copied().max().unwrap_or(0).max(1) as f32;
            let left = b.origin.x + b.size.width - px(samples.len() as f32 * BAR);
            for (i, n) in samples.iter().enumerate() {
                // An idle second still shows as a line, so that the axis is there.
                let h = (*n as f32 / top * SPARK_H).max(1.0);
                window.paint_quad(fill(
                    Bounds::new(
                        point(
                            left + px(i as f32 * BAR),
                            b.origin.y + b.size.height - px(h),
                        ),
                        size(px(BAR - 1.0), px(h)),
                    ),
                    color,
                ));
            }
        },
    )
    .w(px(RATE_SAMPLES as f32 * BAR))
    .h(px(SPARK_H))
}

impl Shell {
    pub(super) fn render_welcome(&mut self, cx: &mut Context<Self>) -> AnyElement {
        let p = palette();
        let now = recents::now_unix();

        let error = self.open_error.clone().map(|(msg, live)| {
            h_flex()
                .gap_3()
                .px_3()
                .py_2()
                .rounded(px(theme::tide::radius::MD))
                .border_1()
                .border_color(p.danger)
                .bg(p.filter_invalid)
                .child(div().flex_1().min_w_0().child(msg))
                .child(
                    Button::new("err-choose")
                        .label(if live {
                            "Choose another interface"
                        } else {
                            "Choose another file"
                        })
                        .flex_none()
                        .outline()
                        .small()
                        .on_click(cx.listener(move |this, _, window, cx| {
                            if live {
                                this.act_capture_options(&CaptureOptions, window, cx)
                            } else {
                                this.act_open(&OpenFile, window, cx)
                            }
                        })),
                )
        });

        let recent_rows: Vec<AnyElement> = self
            .recents
            .iter()
            .enumerate()
            .map(|(i, r)| {
                let text = |s: Option<&std::ffi::OsStr>| {
                    s.map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_default()
                };
                let name = text(r.path.file_name());
                let dir = text(r.path.parent().map(|d| d.as_os_str()));
                let path = r.path.clone();
                pressable(("recent", i), cx)
                    .h(px(28.0))
                    .px_3()
                    .gap_4()
                    .hover(|d| d.bg(p.hover))
                    .child(div().flex_none().max_w(px(320.0)).truncate().child(name))
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .truncate()
                            .text_size(LABEL)
                            .text_color(p.secondary)
                            .child(dir),
                    )
                    .child(
                        div()
                            .flex_none()
                            .text_size(LABEL)
                            .text_color(p.secondary)
                            .child(format!(
                                "{}, {}",
                                recents::packets(r.frames),
                                human_size(r.size)
                            )),
                    )
                    .child(
                        div()
                            .flex_none()
                            .w(px(96.0))
                            .text_right()
                            .text_size(LABEL)
                            .text_color(p.secondary)
                            .child(human_ago(r.opened_unix, now)),
                    )
                    .on_click(cx.listener(move |this, _, window, cx| {
                        this.open_path(path.clone(), window, cx)
                    }))
                    .into_any_element()
            })
            .collect();

        let note = |t: SharedString| {
            div()
                .px_3()
                .py_1()
                .text_color(p.secondary)
                .child(t)
                .into_any_element()
        };
        let ifaces: AnyElement =
            match &self.ifaces {
                Ifaces::Loading => note("Looking for interfaces…".into()),
                Ifaces::Unavailable(m) => note(m.clone().into()),
                Ifaces::Ready(list) if list.is_empty() => note(NO_INTERFACES.into()),
                Ifaces::Ready(list) => v_flex()
                    .children(list.iter().enumerate().map(|(i, f)| {
                        pressable(("w-iface", i), cx)
                            .h(px(28.0))
                            .px_3()
                            .gap_4()
                            .hover(|d| d.bg(p.hover))
                            .child(div().flex_1().min_w_0().truncate().child(iface_label(f)))
                            .children(
                                self.rates
                                    .get(&f.name)
                                    .map(|r| sparkline(&r.samples, p.secondary)),
                            )
                            .tooltip(|window, cx| {
                                Tooltip::new("Start capturing on this interface").build(window, cx)
                            })
                            .on_click(cx.listener(move |this, _, window, cx| {
                                this.start_capture(i, window, cx)
                            }))
                    }))
                    .into_any_element(),
            };

        let card = v_flex()
            .id("start-card")
            .rounded(px(theme::tide::radius::LG))
            .border_1()
            .border_color(p.border)
            .bg(p.surface)
            .p_4()
            .gap_4()
            .drag_over::<ExternalPaths>(move |s, _, _, _| s.border_color(p.focus))
            .child(section(
                "Recent files",
                Button::new("open")
                    .outline()
                    .small()
                    .label("Open capture file…")
                    .tooltip("Open (Ctrl+O)")
                    .on_click(
                        cx.listener(|this, _, window, cx| this.act_open(&OpenFile, window, cx)),
                    ),
            ))
            .child(if recent_rows.is_empty() {
                note("Files you open appear here. You can also drop one on this window.".into())
            } else {
                v_flex().children(recent_rows).into_any_element()
            })
            .child(div().h(px(1.0)).bg(p.border))
            .child(section(
                "Capture",
                Button::new("opts")
                    .outline()
                    .small()
                    .label("Capture options…")
                    .tooltip("Capture options (Ctrl+K)")
                    .on_click(cx.listener(|this, _, window, cx| {
                        this.act_capture_options(&CaptureOptions, window, cx)
                    })),
            ))
            .child(ifaces);

        div()
            .id("welcome")
            .flex_1()
            .overflow_y_scroll()
            .border_t_1()
            .border_color(p.border)
            .child(
                v_flex()
                    .max_w(px(880.0))
                    .mx_auto()
                    .px_8()
                    .pt(px(48.0))
                    .pb_8()
                    .gap_6()
                    .child(wordmark())
                    .children(error)
                    .child(card),
            )
            .into_any_element()
    }
}

fn section(title: &'static str, action: Button) -> impl IntoElement {
    h_flex()
        .justify_between()
        .pl_3()
        .child(
            div()
                .text_size(TITLE)
                .line_height(px(20.0))
                .font_weight(FontWeight::SEMIBOLD)
                .child(title),
        )
        .child(action)
}
