//! Packet bytes: offset, 16 hex bytes, ASCII, for each data source the dissector produced
//! (the frame, reassembled PDUs, decrypted or decompressed data). The field selected in Packet
//! details is highlighted, and so, more quietly, is the one under the pointer. Bytes are read
//! off the UI thread.

use std::fmt::Write as _;
use std::ops::Range;
use std::sync::Arc;

use gpui_kit::component::menu::ShowContextMenu;
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;

use crate::panes::focus_line;
use crate::settings;
use crate::theme::{self, BODY, Palette, palette};

pub const BYTES_PER_ROW: usize = 16;

pub struct Source {
    pub name: String,
    pub data: Arc<Vec<u8>>,
}

pub enum HexEvent {
    /// The context menu was asked for, at this point.
    Menu(Point<Pixels>),
    /// A byte was clicked: (data source, offset).
    Byte(usize, usize),
}

impl EventEmitter<HexEvent> for HexView {}

/// The ways Wireshark copies bytes.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum CopyAs {
    HexAscii,
    Hex,
    Utf8,
    Ascii,
    Stream,
    Base64,
    CString,
    CArray,
}

impl CopyAs {
    pub const ALL: [(&str, Self); 8] = [
        ("Copy Bytes as Hex + ASCII Dump", Self::HexAscii),
        ("…as Hex Dump", Self::Hex),
        ("…as UTF-8 Text", Self::Utf8),
        ("…as ASCII Text", Self::Ascii),
        ("…as a Hex Stream", Self::Stream),
        ("…as a Base64 String", Self::Base64),
        ("…as C String", Self::CString),
        ("…as C Array", Self::CArray),
    ];
}

/// `data` as text, laid out as Wireshark's copies are.
pub fn copy_text(data: &[u8], how: CopyAs) -> String {
    let printable = |b: u8| (0x20..0x7f).contains(&b);
    let mut out = String::new();
    match how {
        CopyAs::HexAscii | CopyAs::Hex => {
            for (i, row) in data.chunks(BYTES_PER_ROW).enumerate() {
                let _ = write!(out, "{:04x}  ", i * BYTES_PER_ROW);
                for b in row {
                    let _ = write!(out, " {b:02x}");
                }
                if how == CopyAs::HexAscii {
                    let gap = 3 + 3 * (BYTES_PER_ROW - row.len());
                    out.extend(std::iter::repeat_n(' ', gap));
                    out.extend(
                        row.iter()
                            .map(|b| if printable(*b) { *b as char } else { '.' }),
                    );
                }
                out.push('\n');
            }
        }
        CopyAs::Utf8 => out.push_str(&String::from_utf8_lossy(data)),
        CopyAs::Ascii => {
            let text = |b: &&u8| printable(**b) || matches!(**b, b'\t'..=b'\r');
            out.extend(data.iter().filter(text).map(|b| *b as char));
        }
        CopyAs::Stream => {
            for b in data {
                let _ = write!(out, "{b:02x}");
            }
        }
        CopyAs::Base64 => {
            const DIGITS: &[u8; 64] =
                b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
            for c in data.chunks(3) {
                let at = |i: usize| u32::from(c.get(i).copied().unwrap_or(0));
                let n = at(0) << 16 | at(1) << 8 | at(2);
                for i in 0..4 {
                    out.push(if i <= c.len() {
                        DIGITS[(n >> (18 - 6 * i) & 63) as usize] as char
                    } else {
                        '='
                    });
                }
            }
        }
        CopyAs::CString => {
            out.push('"');
            for b in data {
                let short = match b {
                    b'"' => "\\\"",
                    b'\\' => "\\\\",
                    0x07 => "\\a",
                    0x08 => "\\b",
                    0x0c => "\\f",
                    b'\n' => "\\n",
                    b'\r' => "\\r",
                    b'\t' => "\\t",
                    0x0b => "\\v",
                    b if printable(*b) => {
                        out.push(*b as char);
                        continue;
                    }
                    b => {
                        let _ = write!(out, "\\{b:03o}");
                        continue;
                    }
                };
                out.push_str(short);
            }
            out.push('"');
        }
        CopyAs::CArray => {
            out.push_str("unsigned char bytes[] = {");
            for (i, b) in data.iter().enumerate() {
                let sep = if i > 0 { ", " } else { "" };
                let _ = write!(out, "{sep}0x{b:02x}");
            }
            out.push_str("};");
        }
    }
    out
}

/// Bytes a field covers: (data source, start, length).
pub type Span = (usize, usize, usize);

/// The selected field's part of a data source, if it has one there.
pub type FieldRange = Option<Range<usize>>;

pub struct HexView {
    pub focus: FocusHandle,
    sources: Vec<Source>,
    active: usize,
    /// Bytes of the selected field, and of the one under the pointer.
    picked: Option<(usize, Range<usize>)>,
    hovered: Option<(usize, Range<usize>)>,
    loading: bool,
    scroll: UniformListScrollHandle,
}

impl HexView {
    pub fn new(cx: &mut Context<Self>) -> Self {
        Self {
            focus: cx.focus_handle(),
            sources: Vec::new(),
            active: 0,
            picked: None,
            hovered: None,
            loading: false,
            scroll: UniformListScrollHandle::new(),
        }
    }

    pub fn is_loading(&self) -> bool {
        self.loading
    }

    pub fn set_loading(&mut self, cx: &mut Context<Self>) {
        self.loading = true;
        cx.notify();
    }

    /// Just the frame's bytes (before, or without, the dissector's data sources).
    pub fn set_bytes(&mut self, b: Option<Arc<Vec<u8>>>, cx: &mut Context<Self>) {
        let sources = b
            .map(|data| {
                vec![Source {
                    name: "Frame".into(),
                    data,
                }]
            })
            .unwrap_or_default();
        self.set_sources(sources, cx);
    }

    /// Replaces the data sources; keeps the scroll position if the first source is unchanged
    /// (the dissector's "Packet" source arriving after the raw frame bytes).
    pub fn set_sources(&mut self, sources: Vec<Source>, cx: &mut Context<Self>) {
        let same = matches!((self.sources.first(), sources.first()), (Some(a), Some(b)) if a.data == b.data);
        if !same {
            self.scroll.scroll_to_item(0, ScrollStrategy::Top);
            self.picked = None;
            self.hovered = None;
        }
        if self.active >= sources.len() || !same {
            self.active = 0;
        }
        self.sources = sources;
        self.loading = false;
        cx.notify();
    }

    pub fn tabs(&self) -> Vec<(String, usize)> {
        self.sources
            .iter()
            .map(|s| (s.name.clone(), s.data.len()))
            .collect()
    }

    pub fn active(&self) -> usize {
        self.active
    }

    pub fn set_active(&mut self, i: usize, cx: &mut Context<Self>) {
        if i < self.sources.len() && i != self.active {
            self.active = i;
            self.scroll.scroll_to_item(0, ScrollStrategy::Top);
            cx.notify();
        }
    }

    /// Highlights the selected field's bytes and brings them into view, switching tabs if the
    /// field lives in another data source (as Wireshark does); marks the hovered field's
    /// bytes where they are.
    pub fn set_marks(
        &mut self,
        picked: Option<Span>,
        hovered: Option<Span>,
        cx: &mut Context<Self>,
    ) {
        let range = |h: Option<Span>| {
            h.filter(|(ds, _, len)| *ds < self.sources.len() && *len > 0)
                .map(|(ds, start, len)| (ds, start..start + len))
        };
        let (picked, hovered) = (range(picked), range(hovered));
        if picked != self.picked
            && let Some((ds, r)) = &picked
        {
            self.active = *ds;
            self.scroll
                .scroll_to_item(r.start / BYTES_PER_ROW, ScrollStrategy::Nearest);
        }
        if picked != self.picked || hovered != self.hovered {
            self.picked = picked;
            self.hovered = hovered;
            cx.notify();
        }
    }

    /// What the context menu copies: the data source, and the part of it that is the selected
    /// field's.
    pub fn to_copy(&self) -> Option<(Arc<Vec<u8>>, FieldRange)> {
        let data = self.sources.get(self.active)?.data.clone();
        let field = self
            .picked
            .as_ref()
            .filter(|(ds, _)| *ds == self.active)
            .map(|(_, r)| r.start.min(data.len())..r.end.min(data.len()))
            .filter(|r| !r.is_empty());
        (!data.is_empty()).then_some((data, field))
    }

    /// The byte shown at `at` in the window.
    fn byte_under(&self, at: Point<Pixels>, window: &Window) -> Option<usize> {
        let len = self.sources.get(self.active)?.data.len();
        let set = settings::get();
        let text = window.text_system();
        let font = text.resolve_font(&theme::data_font());
        let advance = text.ch_advance(font, px(set.data_px)).ok()?;
        let handle = self.scroll.0.borrow().base_handle.clone();
        let from = at - handle.bounds().origin - handle.offset();
        let row = ((from.y - px(PAD_Y)) / px(set.hex_row_h())).floor();
        let col = ((from.x - px(PAD_X)) / advance).floor();
        if row < 0.0 || col < 0.0 {
            return None;
        }
        byte_at(len, row as usize, col as usize)
    }

    fn on_menu_key(&mut self, cx: &mut Context<Self>) {
        let b = self.scroll.0.borrow().base_handle.bounds();
        cx.emit(HexEvent::Menu(b.origin + point(px(24.0), px(24.0))));
    }

    fn on_key(&mut self, ev: &KeyDownEvent, cx: &mut Context<Self>) {
        if ev.keystroke.key == "menu" {
            cx.stop_propagation();
            return self.on_menu_key(cx);
        }
        let Some(src) = self.sources.get(self.active) else {
            return;
        };
        if ev.keystroke.modifiers.modified() {
            return;
        }
        let row_h = settings::get().hex_row_h();
        let handle = self.scroll.0.borrow().base_handle.clone();
        let view = f32::from(handle.bounds().size.height);
        let all = src.data.len().div_ceil(BYTES_PER_ROW) as f32 * row_h + 8.0;
        let page = (view - row_h).max(row_h);
        let at = -f32::from(handle.offset().y);
        let to = match ev.keystroke.key.as_str() {
            "down" => at + row_h,
            "up" => at - row_h,
            "pagedown" => at + page,
            "pageup" => at - page,
            "home" => 0.0,
            "end" => all,
            _ => return,
        };
        cx.stop_propagation();
        handle.set_offset(point(
            handle.offset().x,
            px(-to.clamp(0.0, (all - view).max(0.0))),
        ));
        cx.notify();
    }
}

/// Column of byte `i`'s first digit: 4 characters between the two groups of 8.
fn hex_col(i: usize) -> usize {
    i * 3 + if i >= 8 { 3 } else { 0 }
}

/// Digits of an offset: as many as the last one has, so that the columns line up.
fn offset_digits(len: usize) -> usize {
    format!("{:x}", len.saturating_sub(1)).len().max(4)
}

/// The byte whose digits or character are at `col` of `row`, among `len` bytes. The space
/// after a byte's digits is its too.
fn byte_at(len: usize, row: usize, col: usize) -> Option<usize> {
    let col = col.checked_sub(offset_digits(len) + 4)?;
    let i = match col.checked_sub(HEX_COLS + 2) {
        Some(i) => i,
        None => (0..BYTES_PER_ROW).find(|i| (hex_col(*i)..hex_col(*i) + 3).contains(&col))?,
    };
    let at = row * BYTES_PER_ROW + i;
    (i < BYTES_PER_ROW && at < len).then_some(at)
}

/// Space around the rows.
const PAD_X: f32 = 12.0;
const PAD_Y: f32 = 4.0;

/// Characters of a row's hex part.
const HEX_COLS: usize = 16 * 3 + 3 - 1;

fn ascii_char(b: u8) -> char {
    if (0x20..0x7f).contains(&b) {
        b as char
    } else {
        '·'
    }
}

/// What a stretch of a row is, and so how it looks.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Ink {
    Offset,
    Hex,
    Ascii,
    Unprintable,
}

/// One row as text plus its runs: (bytes of text, ink, byte index if it shows one).
fn format_row(bytes: &[u8], row: usize) -> (String, Vec<(usize, Ink, Option<usize>)>) {
    let start = row * BYTES_PER_ROW;
    let chunk = &bytes[start..(start + BYTES_PER_ROW).min(bytes.len())];
    let digits = offset_digits(bytes.len());
    let mut text = String::with_capacity(120);
    let mut runs: Vec<(usize, Ink, Option<usize>)> = Vec::with_capacity(40);
    let mut push = |s: &str, ink, byte| {
        text.push_str(s);
        runs.push((s.len(), ink, byte));
    };
    push(&format!("{start:0digits$x}    "), Ink::Offset, None);
    let mut at = 0;
    for (i, b) in chunk.iter().enumerate() {
        let col = hex_col(i);
        if col > at {
            // The gap belongs to a highlight that covers both of its sides.
            push(&" ".repeat(col - at), Ink::Hex, None);
        }
        push(&format!("{b:02x}"), Ink::Hex, Some(start + i));
        at = col + 2;
    }
    push(&" ".repeat(HEX_COLS - at + 2), Ink::Hex, None);
    for (i, b) in chunk.iter().enumerate() {
        let c = ascii_char(*b);
        let ink = if c == '·' {
            Ink::Unprintable
        } else {
            Ink::Ascii
        };
        push(c.encode_utf8(&mut [0; 4]), ink, Some(start + i));
    }
    (text, runs)
}

fn styled_row(
    bytes: &[u8],
    row: usize,
    picked: Option<&Range<usize>>,
    hovered: Option<&Range<usize>>,
    p: &Palette,
) -> StyledText {
    let (text, parts) = format_row(bytes, row);
    let mark = |byte: Option<usize>| {
        let within =
            |r: Option<&Range<usize>>| byte.is_some_and(|b| r.is_some_and(|r| r.contains(&b)));
        (within(picked), within(hovered))
    };
    let mut runs: Vec<TextRun> = Vec::with_capacity(parts.len());
    for (i, (len, ink, byte)) in parts.iter().enumerate() {
        // A gap between two marked bytes is marked too.
        let (sel, hov) = match byte {
            Some(_) => mark(*byte),
            None if *ink == Ink::Hex && i > 0 => {
                let (a, b) = (
                    mark(parts[i - 1].2),
                    mark(parts.get(i + 1).and_then(|n| {
                        parts[i - 1]
                            .2
                            .and_then(|prev| n.2.filter(|next| *next == prev + 1))
                    })),
                );
                (a.0 && b.0, a.1 && b.1)
            }
            None => (false, false),
        };
        let color = match ink {
            _ if sel => p.text,
            Ink::Hex => p.text,
            Ink::Offset | Ink::Ascii => p.secondary,
            Ink::Unprintable => p.disabled,
        };
        runs.push(TextRun {
            len: *len,
            font: if sel {
                theme::data_strong()
            } else {
                theme::data_font()
            },
            color,
            background_color: if sel {
                Some(p.hex_highlight)
            } else {
                hov.then_some(p.hex_hover)
            },
            underline: None,
            strikethrough: None,
        });
    }
    StyledText::new(text).with_runs(runs)
}

impl Render for HexView {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let p = palette();
        let set = settings::get();
        let base = div()
            .id("hex")
            .key_context("PacketBytes")
            .track_focus(&self.focus)
            .on_key_down(cx.listener(|this, ev: &KeyDownEvent, _, cx| this.on_key(ev, cx)))
            .on_action(cx.listener(|this, _: &ShowContextMenu, _, cx| this.on_menu_key(cx)))
            .on_mouse_down(
                MouseButton::Right,
                cx.listener(|this, ev: &MouseDownEvent, window, cx| {
                    window.focus(&this.focus, cx);
                    cx.emit(HexEvent::Menu(ev.position));
                }),
            )
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|this, ev: &MouseDownEvent, window, cx| {
                    window.focus(&this.focus, cx);
                    if let Some(at) = this.byte_under(ev.position, window) {
                        cx.emit(HexEvent::Byte(this.active, at));
                    }
                }),
            )
            .relative()
            .size_full()
            .bg(p.surface)
            .when(self.focus.is_focused(window), |d| d.child(focus_line()));
        let Some(src) = self.sources.get(self.active) else {
            // A packet's bytes load in well under 150 ms, so no spinner: just the quiet hint.
            return base
                .flex()
                .items_center()
                .justify_center()
                .text_size(BODY)
                .text_color(p.secondary)
                .child(if self.loading {
                    ""
                } else {
                    "Packet bytes appear here"
                });
        };
        let bytes = src.data.clone();
        let here = |h: &Option<(usize, Range<usize>)>| {
            h.as_ref()
                .filter(|(ds, _)| *ds == self.active)
                .map(|(_, r)| r.clone())
        };
        let (picked, hovered) = (here(&self.picked), here(&self.hovered));
        let rows = bytes.len().div_ceil(BYTES_PER_ROW);
        let row_h = px(set.hex_row_h());
        base.child(
            uniform_list("hex-rows", rows, move |range, _, _| {
                range
                    .map(|r| {
                        div()
                            .h(row_h)
                            .line_height(row_h)
                            .px(px(PAD_X))
                            .whitespace_nowrap()
                            .child(styled_row(&bytes, r, picked.as_ref(), hovered.as_ref(), &p))
                    })
                    .collect()
            })
            .track_scroll(&self.scroll)
            // A row wider than the pane scrolls sideways.
            .with_horizontal_sizing_behavior(ListHorizontalSizingBehavior::Unconstrained)
            .size_full()
            .py(px(PAD_Y))
            .font(theme::data_font())
            .text_size(px(set.data_px)),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::{CopyAs, byte_at, copy_text, format_row};

    #[test]
    fn a_place_in_a_row_leads_to_its_byte() {
        let b: Vec<u8> = (0..40).map(|i| b'A' + i).collect();
        for row in 0..3 {
            let (text, runs) = format_row(&b, row);
            let mut col = 0;
            for (len, _, byte) in runs {
                let n = text[..].char_indices().count().min(col + len);
                if let Some(at) = byte {
                    assert_eq!(byte_at(b.len(), row, col), Some(at));
                    assert_eq!(byte_at(b.len(), row, n - 1), Some(at));
                }
                col += len;
            }
        }
        assert_eq!(byte_at(40, 0, 0), None);
        assert_eq!(byte_at(40, 2, 8 + 8 * 3 + 3), None, "past the end");
        assert_eq!(byte_at(40, 0, 500), None);
    }

    #[test]
    fn bytes_copy_as_wireshark_copies_them() {
        let to = |how, b: &[u8]| copy_text(b, how);
        let b = b"GET /\"\r\n\x00\xff0123456789";
        assert_eq!(
            to(CopyAs::HexAscii, b),
            "0000   47 45 54 20 2f 22 0d 0a 00 ff 30 31 32 33 34 35   GET /\"....012345\n\
             0010   36 37 38 39                                       6789\n"
        );
        assert_eq!(to(CopyAs::Hex, b"AB"), "0000   41 42\n");
        assert_eq!(to(CopyAs::Ascii, b), "GET /\"\r\n0123456789");
        assert_eq!(to(CopyAs::Utf8, "é".as_bytes()), "é");
        assert_eq!(to(CopyAs::Stream, b"\x00\xff"), "00ff");
        assert_eq!(to(CopyAs::CString, b"a\"\n\x00\xff"), r#""a\"\n\000\377""#);
        assert_eq!(
            to(CopyAs::CArray, b"\x05\xff"),
            "unsigned char bytes[] = {0x05, 0xff};"
        );
        for (s, coded) in [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg=="),
        ] {
            assert_eq!(to(CopyAs::Base64, s.as_bytes()), coded);
        }
    }

    #[test]
    fn rows_line_up() {
        let b: Vec<u8> = (0x41..0x41 + 20).collect();
        let (t, runs) = format_row(&b, 0);
        assert_eq!(
            t,
            "0000    41 42 43 44 45 46 47 48    49 4a 4b 4c 4d 4e 4f 50  ABCDEFGHIJKLMNOP"
        );
        assert_eq!(runs.iter().map(|r| r.0).sum::<usize>(), t.len());
        let (short, _) = format_row(&b, 1);
        assert_eq!(short.find("QRST"), t.find("ABCD"));
        assert!(short.starts_with("0010    51 52 53 54 "));
    }

    #[test]
    fn unprintable_bytes_are_dots_and_offsets_stay_aligned() {
        let b = vec![0u8; 0x1_0010];
        let (first, runs) = format_row(&b, 0);
        let (last, _) = format_row(&b, 0x1000);
        assert!(first.starts_with("00000  ") && last.starts_with("10000  "));
        assert!(first.ends_with("················"));
        assert_eq!(runs.iter().map(|r| r.0).sum::<usize>(), first.len());
    }
}
