//! Packet details: frame-level fields only until the dissection engine lands (M2).
//!
//! Motion: chevrons rotate in 120 ms and children open by height in 180 ms. Expand all /
//! collapse all are instant, as are selection changes.

use std::collections::HashSet;
use std::f32::consts::FRAC_PI_2;

use gpui_kit::assets::IconName;
use gpui_kit::component::Icon;
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;
use packetide_core::pcapng::{FrameIndexEntry, InterfaceRecord};

use crate::model::{block_kind_name, link_type_name};
use crate::motion::{self, Motion};
use crate::theme::{MONO_FONT, PALETTE};

pub const ROW_H: f32 = 22.0;

pub struct Selected {
    pub frame: u64,
    pub entry: FrameIndexEntry,
    pub iface: Option<InterfaceRecord>,
    pub rel_time: Option<f64>,
}

struct Node {
    id: &'static str,
    text: String,
    children: Vec<Node>,
}

fn leaf(text: String) -> Node {
    Node {
        id: "",
        text,
        children: vec![],
    }
}

fn build(sel: &Selected) -> Vec<Node> {
    let e = &sel.entry;
    let no = sel.frame + 1;
    let iface_name = sel.iface.as_ref().and_then(|i| i.name.clone());
    let link = sel.iface.as_ref().map(|i| i.link_type);
    let mut iface_children = vec![];
    if let Some(n) = &iface_name {
        iface_children.push(leaf(format!("Interface name: {n}")));
    }
    if let Some(i) = &sel.iface {
        iface_children.push(leaf(format!("Snapshot length: {}", i.snaplen)));
    }
    let mut kids = vec![
        Node {
            id: "iface",
            text: format!(
                "Interface id: {}{}",
                e.global_iface_id(),
                iface_name
                    .as_deref()
                    .map(|n| format!(" ({n})"))
                    .unwrap_or_default()
            ),
            children: iface_children,
        },
        leaf(match link {
            Some(l) => format!("Encapsulation type: {} ({l})", link_type_name(l)),
            None => "Encapsulation type: unknown".into(),
        }),
    ];
    if e.has_ts() {
        kids.push(leaf(format!(
            "Arrival Time: {} UTC",
            format_utc(e.ts_secs, e.nsecs())
        )));
        kids.push(leaf(format!(
            "Epoch Arrival Time: {}.{:09}",
            e.ts_secs,
            e.nsecs()
        )));
    } else {
        kids.push(leaf(
            "Arrival Time: not recorded (Simple Packet Block)".into(),
        ));
    }
    if let Some(t) = sel.rel_time {
        kids.push(leaf(format!(
            "Time since reference or first frame: {t:.9} seconds"
        )));
    }
    kids.extend([
        leaf(format!("Frame Number: {no}")),
        leaf(format!(
            "Frame Length: {} bytes ({} bits)",
            e.orig_len,
            e.orig_len as u64 * 8
        )),
        leaf(format!(
            "Capture Length: {} bytes ({} bits)",
            e.cap_len,
            e.cap_len as u64 * 8
        )),
        leaf(format!("Block type: {}", block_kind_name(e.block_kind()))),
        leaf(format!("File offset: 0x{:x}", e.block_offset())),
    ]);
    vec![Node {
        id: "frame",
        text: format!(
            "Frame {no}: {} bytes on wire ({} bits), {} bytes captured ({} bits){}",
            e.orig_len,
            e.orig_len as u64 * 8,
            e.cap_len,
            e.cap_len as u64 * 8,
            iface_name
                .map(|n| format!(" on interface {n}"))
                .unwrap_or_default()
        ),
        children: kids,
    }]
}

/// `YYYY-MM-DD HH:MM:SS.nnnnnnnnn` without a date crate (civil-from-days).
pub fn format_utc(secs: i64, nsecs: u32) -> String {
    let days = secs.div_euclid(86_400);
    let sod = secs.rem_euclid(86_400);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02}.{nsecs:09}",
        sod / 3600,
        sod % 3600 / 60,
        sod % 60
    )
}

pub struct DetailTree {
    selected: Option<Selected>,
    expanded: HashSet<&'static str>,
    /// Node toggled last, and whether it opened: drives its one animation.
    toggled: Option<(&'static str, bool, u64)>,
    gen_: u64,
}

impl DetailTree {
    pub fn new() -> Self {
        Self {
            selected: None,
            expanded: HashSet::from(["frame"]),
            toggled: None,
            gen_: 0,
        }
    }

    pub fn set_selected(&mut self, s: Option<Selected>, cx: &mut Context<Self>) {
        self.selected = s;
        self.toggled = None;
        cx.notify();
    }

    pub fn set_all(&mut self, open: bool, cx: &mut Context<Self>) {
        self.toggled = None;
        if open {
            self.expanded.extend(["frame", "iface"]);
        } else {
            self.expanded.clear();
        }
        cx.notify();
    }

    fn toggle(&mut self, id: &'static str, cx: &mut Context<Self>) {
        let open = !self.expanded.contains(id);
        if open {
            self.expanded.insert(id);
        } else {
            self.expanded.remove(id);
        }
        self.gen_ += 1;
        self.toggled = Some((id, open, self.gen_));
        cx.notify();
    }

    fn render_node(
        &self,
        n: &Node,
        depth: usize,
        out: &mut Vec<AnyElement>,
        cx: &mut Context<Self>,
    ) {
        let p = PALETTE();
        let has_kids = !n.children.is_empty();
        let open = has_kids && self.expanded.contains(n.id);
        let id = n.id;
        let anim = self.toggled.filter(|(t, _, _)| *t == id);
        let chevron: AnyElement = if has_kids {
            let icon = Icon::new(IconName::ChevronRight)
                .size_3p5()
                .text_color(p.muted);
            match anim {
                Some((_, opening, g)) => icon
                    .with_animation(
                        ("chev", g),
                        motion::animation(Motion::Swap, cx),
                        move |i, t| {
                            let t = if opening { t } else { 1.0 - t };
                            i.rotate(radians(FRAC_PI_2 * t))
                        },
                    )
                    .into_any_element(),
                None => icon
                    .rotate(radians(if open { FRAC_PI_2 } else { 0.0 }))
                    .into_any_element(),
            }
        } else {
            div().size_3p5().into_any_element()
        };
        let mut row = div()
            .id(SharedString::from(format!(
                "node-{}-{}",
                depth,
                n.text.len() ^ out.len()
            )))
            .h(px(ROW_H))
            .flex()
            .items_center()
            .gap_1()
            .pl(px(8.0 + depth as f32 * 16.0))
            .pr_2()
            .rounded_sm()
            .text_color(if depth == 0 { p.fg } else { p.fg.opacity(0.9) })
            .whitespace_nowrap()
            .hover(|s| s.bg(p.surface))
            .child(chevron)
            .child(n.text.clone());
        if has_kids {
            row = row
                .cursor_pointer()
                .on_click(cx.listener(move |this, _, _, cx| this.toggle(id, cx)));
        }
        out.push(row.into_any_element());
        if open {
            let mut kids = Vec::new();
            for c in &n.children {
                self.render_node(c, depth + 1, &mut kids, cx);
            }
            let rows = count_rows(n, &self.expanded) - 1;
            let body = div().flex().flex_col().overflow_hidden().children(kids);
            match anim {
                Some((_, true, g)) => {
                    let full = rows as f32 * ROW_H;
                    out.push(
                        body.with_animation(
                            ("reveal", g),
                            motion::animation(Motion::Enter, cx),
                            move |b, t| b.h(px(full * t)).opacity(t),
                        )
                        .into_any_element(),
                    );
                }
                _ => out.push(body.into_any_element()),
            }
        }
    }
}

fn count_rows(n: &Node, expanded: &HashSet<&'static str>) -> usize {
    1 + if !n.children.is_empty() && expanded.contains(n.id) {
        n.children.iter().map(|c| count_rows(c, expanded)).sum()
    } else {
        0
    }
}

impl Render for DetailTree {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let p = PALETTE();
        let mut rows = Vec::new();
        if let Some(sel) = &self.selected {
            for n in build(sel) {
                self.render_node(&n, 0, &mut rows, cx);
            }
            rows.push(
                div()
                    .mt_2()
                    .px_2()
                    .text_color(p.subtle)
                    .child("Protocol layers appear here once the dissection engine lands (M2).")
                    .into_any_element(),
            );
        }
        div()
            .id("detail-tree")
            .size_full()
            .overflow_y_scroll()
            .py_1()
            .font_family(MONO_FONT)
            .text_size(px(12.0))
            .when(self.selected.is_none(), |d| {
                d.flex()
                    .items_center()
                    .justify_center()
                    .font_family(crate::theme::UI_FONT)
                    .text_size(px(13.0))
                    .text_color(p.subtle)
                    .child("Select a packet to see its fields")
            })
            .children(rows)
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn utc_formatting() {
        assert_eq!(super::format_utc(0, 0), "1970-01-01 00:00:00.000000000");
        assert_eq!(
            super::format_utc(1_700_000_000, 5),
            "2023-11-14 22:13:20.000000005"
        );
        assert_eq!(
            super::format_utc(951_782_400, 0),
            "2000-02-29 00:00:00.000000000"
        );
    }
}
