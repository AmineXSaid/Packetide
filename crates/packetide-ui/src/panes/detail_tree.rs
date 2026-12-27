//! Packet details: the dissection tree, fetched one level at a time from the engine as
//! nodes are expanded. Without a worker it falls back to frame-level fields.
//!
//! Subtrees stay open across packets by field name, as in Wireshark. Rows are virtualised.
//! Motion: a toggled chevron turns and its rows fade in over 80 ms; everything else is instant.

use std::collections::{HashMap, HashSet};
use std::f32::consts::FRAC_PI_2;
use std::sync::Arc;
use std::time::{Duration, Instant};

use gpui_kit::component::menu::ShowContextMenu;
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;
use packetide_core::pcapng::{FrameIndexEntry, InterfaceRecord};

use crate::dissect::Dissection;
use crate::model::{block_kind_name, link_type_name};
use crate::motion::{self, Motion};
use crate::panes::focus_line;
use crate::panes::hex_view::Span;
use crate::theme::{self, BODY, LABEL, palette};
use crate::{assets, settings};
use packetide_core::reltime::RelTime;
use packetide_engine::{FindHow, Value};

pub struct Selected {
    pub frame: u64,
    pub entry: FrameIndexEntry,
    pub iface: Option<InterfaceRecord>,
    pub rel_time: Option<RelTime>,
    /// Where the preview worker can read the packet, if it can.
    pub peek: Option<u64>,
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
        leaf(format!(
            "Block type: {}",
            if e.is_non_packet() {
                "Record (custom block, journal entry or event; not a packet)"
            } else {
                block_kind_name(e.block_kind())
            }
        )),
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

/// One displayed node, from the engine or the frame-only fallback.
#[derive(Clone)]
struct Item {
    id: u32,
    label: String,
    abbrev: String,
    has_children: bool,
    severity: u8,
    /// (data source, start, len) of the bytes this field covers.
    bytes: Option<Span>,
}

pub enum DetailEvent {
    /// The bytes of the selected field and of the one under the pointer changed.
    Marks {
        picked: Option<Span>,
        hovered: Option<Span>,
    },
    Menu(FieldMenu),
    /// Something the user asked for didn't work out, or not wholly.
    Problem(SharedString),
}

/// The field a context menu was asked for.
#[derive(Clone)]
pub struct FieldMenu {
    pub node: u32,
    pub label: String,
    /// As much of its value as the label has.
    pub value: String,
    pub abbrev: String,
    pub has_children: bool,
    pub at: Point<Pixels>,
}

impl FieldMenu {
    fn new(it: &Item, at: Point<Pixels>) -> Self {
        Self {
            node: it.id,
            label: it.label.clone(),
            value: label_value(&it.label).to_string(),
            abbrev: it.abbrev.clone(),
            has_children: it.has_children,
            at,
        }
    }
}

/// A row on screen: `kids[parent][at]`.
#[derive(Clone, Copy)]
struct Row {
    parent: u32,
    at: usize,
    depth: u16,
    /// Below the node opened last.
    fresh: bool,
}

/// Splits `Name: value` for display. Only leaves read that way: a subtree's label is a summary.
fn split_label(label: &str) -> Option<(&str, &str)> {
    let i = label.find(": ")?;
    Some((&label[..i + 1], &label[i + 1..]))
}

/// How a field is looked for.
enum Seek {
    /// The first one whose text has this.
    Text(String, FindHow),
    /// The one with this byte of a data source.
    Byte(usize, usize),
}

impl EventEmitter<DetailEvent> for DetailTree {}

const TREE_TIMEOUT: Duration = Duration::from_secs(60);
/// Wait this long before saying a packet is still being dissected (motion rule 3).
const GRACE: Duration = Duration::from_millis(150);

/// A label without the brackets that mark it as generated.
fn unbracketed(label: &str) -> &str {
    label
        .strip_prefix('[')
        .and_then(|l| l.strip_suffix(']'))
        .unwrap_or(label)
}

/// The field's name: what comes before the value.
pub fn label_name(label: &str) -> &str {
    let l = unbracketed(label);
    split_label(l).map_or(l, |(n, _)| n.trim_end_matches(':'))
}

fn label_value(label: &str) -> &str {
    let l = unbracketed(label);
    split_label(l).map_or(l, |(_, v)| v.trim_start())
}

pub struct DetailTree {
    pub focus: FocusHandle,
    scroll: UniformListScrollHandle,
    selected: Option<Selected>,
    dissect: Option<Arc<Dissection>>,
    /// Children by parent id (0 = roots).
    kids: HashMap<u32, Vec<Item>>,
    loading: HashSet<u32>,
    open: HashSet<u32>,
    /// Field names of open subtrees, carried to the next packet.
    remember: HashSet<String>,
    expand_all: bool,
    /// Subtrees to open all the way down, as they load.
    expand_under: HashSet<u32>,
    /// The field to select once it has loaded, and what it is in: ids from the root down.
    reveal: Vec<u32>,
    /// The field to reveal once the tree is there.
    seek: Option<Seek>,
    provisional: bool,
    error: Option<String>,
    started: Instant,
    picked: Option<u32>,
    hovered: Option<u32>,
    /// Node toggled last, and whether it opened: drives its one animation.
    toggled: Option<(u32, bool, u64, Instant)>,
    gen_: u64,
    /// Bumped per selection; replies for an older one are dropped.
    sel_gen: u64,
    tasks: Vec<Task<()>>,
}

impl DetailTree {
    pub fn new(cx: &mut Context<Self>) -> Self {
        Self {
            focus: cx.focus_handle(),
            scroll: UniformListScrollHandle::new(),
            selected: None,
            dissect: None,
            kids: HashMap::new(),
            loading: HashSet::new(),
            open: HashSet::new(),
            remember: HashSet::new(),
            expand_all: false,
            expand_under: HashSet::new(),
            reveal: Vec::new(),
            seek: None,
            provisional: false,
            error: None,
            started: Instant::now(),
            picked: None,
            hovered: None,
            toggled: None,
            gen_: 0,
            sel_gen: 0,
            tasks: Vec::new(),
        }
    }

    /// The details couldn't be had, or not all of them.
    pub fn has_error(&self) -> bool {
        self.error.is_some()
    }

    /// The packet shown, 0-based.
    pub fn frame(&self) -> Option<u64> {
        self.selected.as_ref().map(|s| s.frame)
    }

    /// `field` is among the loaded ones.
    pub fn has_field(&self, field: &str) -> bool {
        self.kids.values().flatten().any(|k| k.abbrev == field)
    }

    pub fn is_provisional(&self) -> bool {
        self.provisional
    }

    /// Shows `s`, dissected by `dissect` when there is one.
    pub fn set_selected(
        &mut self,
        s: Option<Selected>,
        dissect: Option<Arc<Dissection>>,
        cx: &mut Context<Self>,
    ) {
        self.sel_gen += 1;
        self.tasks.clear();
        self.kids.clear();
        self.loading.clear();
        self.open.clear();
        self.toggled = None;
        self.picked = None;
        self.hovered = None;
        self.provisional = false;
        self.error = None;
        self.expand_all = false;
        self.expand_under.clear();
        self.reveal.clear();
        self.seek = None;
        self.started = Instant::now();
        self.dissect = dissect;
        self.selected = s;
        if let Some(sel) = &self.selected {
            if self.dissect.is_some() {
                self.fetch(0, cx);
                let g = self.sel_gen;
                self.tasks.push(cx.spawn(async move |this, cx| {
                    cx.background_executor().timer(GRACE).await;
                    let _ = this.update(cx, |this, cx| {
                        if this.sel_gen == g {
                            cx.notify();
                        }
                    });
                }));
            } else {
                let mut next = 1;
                let roots = fallback(&build(sel), &mut self.kids, &mut next);
                self.kids.insert(0, roots);
                self.reopen(0);
            }
        }
        self.scroll.scroll_to_item(0, ScrollStrategy::Top);
        self.emit_marks(cx);
        cx.notify();
    }

    fn emit_marks(&self, cx: &mut Context<Self>) {
        let bytes = |id: Option<u32>| id.and_then(|i| self.find(i)).and_then(|i| i.bytes);
        cx.emit(DetailEvent::Marks {
            picked: bytes(self.picked),
            hovered: bytes(self.hovered),
        });
    }

    /// The selected field, as its context menu has it.
    pub fn picked_menu(&self) -> Option<FieldMenu> {
        Some(FieldMenu::new(self.find(self.picked?)?, Point::default()))
    }

    /// The selected field: (label, filter name, bytes covered).
    pub fn picked_field(&self) -> Option<(&str, &str, usize)> {
        let i = self.find(self.picked?)?;
        Some((&i.label, &i.abbrev, i.bytes.map_or(0, |b| b.2)))
    }

    /// Opens remembered subtrees among `parent`'s (loaded) children.
    fn reopen(&mut self, parent: u32) {
        let Some(kids) = self.kids.get(&parent) else {
            return;
        };
        let under = self.expand_under.contains(&parent);
        let want: Vec<u32> = kids
            .iter()
            .filter(|k| {
                k.has_children && (self.expand_all || under || self.remember.contains(&k.abbrev))
            })
            .map(|k| k.id)
            .collect();
        for id in want {
            if under {
                self.expand_under.insert(id);
            }
            self.open.insert(id);
            if self.kids.contains_key(&id) {
                self.reopen(id);
            }
        }
    }

    fn fetch(&mut self, parent: u32, cx: &mut Context<Self>) {
        let (Some(d), Some(sel)) = (self.dissect.clone(), self.selected.as_ref()) else {
            return;
        };
        if self.kids.contains_key(&parent) || !self.loading.insert(parent) {
            return;
        }
        let (frame, off, g) = (sel.frame, sel.peek, self.sel_gen);
        self.tasks.push(cx.spawn(async move |this, cx| {
            let r = cx
                .background_spawn(async move { d.engine.tree(frame, off, parent, TREE_TIMEOUT) })
                .await;
            let _ = this.update(cx, |this, cx| {
                if this.sel_gen != g {
                    return;
                }
                this.loading.remove(&parent);
                match r {
                    Ok(t) => {
                        this.provisional |= t.provisional;
                        let items = t
                            .nodes
                            .into_iter()
                            .map(|n| Item {
                                id: n.id,
                                bytes: (n.data_source >= 0 && n.len > 0).then_some((
                                    n.data_source as usize,
                                    n.start as usize,
                                    n.len as usize,
                                )),
                                label: n.label,
                                abbrev: n.abbrev,
                                has_children: n.has_children,
                                severity: n.severity,
                            })
                            .collect();
                        this.kids.insert(parent, items);
                        this.reopen(parent);
                        // Children of reopened nodes that aren't loaded yet.
                        let more: Vec<u32> = this
                            .open
                            .iter()
                            .copied()
                            .filter(|id| !this.kids.contains_key(id))
                            .collect();
                        for id in more {
                            this.fetch(id, cx);
                        }
                    }
                    Err(e) => this.error = Some(e.to_string()),
                }
                this.keep_revealing(cx);
                this.keep_seeking(cx);
                cx.notify();
            });
        }));
    }

    /// Selects the first field whose text has `what`.
    pub fn seek_text(&mut self, what: String, how: FindHow, cx: &mut Context<Self>) {
        self.seek = Some(Seek::Text(what, how));
        self.keep_seeking(cx);
    }

    /// Selects the field that byte `offset` of data source `source` belongs to, as a click on
    /// the byte does in Wireshark.
    pub fn pick_byte(&mut self, source: usize, offset: usize, cx: &mut Context<Self>) {
        self.seek = Some(Seek::Byte(source, offset));
        self.keep_seeking(cx);
    }

    fn keep_seeking(&mut self, cx: &mut Context<Self>) {
        // The worker looks in the tree it has open.
        if !self.kids.contains_key(&0) {
            return;
        }
        let (Some(seek), Some(d), Some(sel)) =
            (self.seek.take(), self.dissect.clone(), &self.selected)
        else {
            return;
        };
        let (frame, off) = (sel.frame, sel.peek);
        self.reveal_from(
            move || match seek {
                Seek::Text(what, how) => d.engine.find_field(frame, off, &what, how, TREE_TIMEOUT),
                Seek::Byte(source, at) => d.engine.field_at(frame, off, source, at, TREE_TIMEOUT),
            },
            cx,
        );
    }

    /// Reveals the field that `ask`, run in the background, gives the way to.
    fn reveal_from(
        &mut self,
        ask: impl FnOnce() -> std::io::Result<Vec<u32>> + Send + 'static,
        cx: &mut Context<Self>,
    ) {
        let g = self.sel_gen;
        self.tasks.push(cx.spawn(async move |this, cx| {
            let r = cx.background_spawn(async move { ask() }).await;
            let _ = this.update(cx, |this, cx| {
                if this.sel_gen == g
                    && let Ok(path) = r
                {
                    this.reveal = path;
                    this.keep_revealing(cx);
                }
            });
        }));
    }

    /// Asks the worker for the whole value of `node`: blocks, so in the background. None if
    /// there is no worker.
    pub fn ask_value(
        &self,
        node: u32,
        timeout: Duration,
    ) -> Option<impl FnOnce() -> std::io::Result<Value> + Send + use<>> {
        let (d, sel) = (self.dissect.clone()?, self.selected.as_ref()?);
        let (frame, off) = (sel.frame, sel.peek);
        Some(move || d.engine.value(frame, off, node, timeout))
    }

    /// Copies the value of `node`: all of it, though its label is cut at 240 characters.
    pub fn copy_value(&mut self, node: u32, short: String, cx: &mut Context<Self>) {
        let Some(ask) = self.ask_value(node, TREE_TIMEOUT) else {
            return cx.write_to_clipboard(ClipboardItem::new_string(short));
        };
        cx.spawn(async move |this, cx| {
            let v = cx.background_spawn(async move { ask() }).await;
            let whole = v.is_ok();
            let v = v.map_or(short, |v| v.value);
            cx.update(|cx| cx.write_to_clipboard(ClipboardItem::new_string(v)));
            if !whole {
                let _ = this.update(cx, |_, cx| {
                    cx.emit(DetailEvent::Problem(
                        "The dissection engine didn't give the whole value. What is shown of it was copied.".into(),
                    ))
                });
            }
        })
        .detach();
    }

    /// Opens what the field to reveal is in, level by level as it loads, then selects it.
    fn keep_revealing(&mut self, cx: &mut Context<Self>) {
        let Some((field, above)) = self.reveal.split_last() else {
            return;
        };
        let (field, above) = (*field, above.to_vec());
        for id in above {
            if !self.kids.contains_key(&id) {
                self.open.insert(id);
                return self.fetch(id, cx);
            }
            self.open.insert(id);
        }
        self.reveal.clear();
        let Some(it) = self.find(field).cloned() else {
            return;
        };
        let at = self
            .rows()
            .iter()
            .position(|r| self.item(*r).is_some_and(|i| i.id == field));
        if let Some(at) = at {
            self.scroll.scroll_to_item(at, ScrollStrategy::Nearest);
        }
        self.pick(&it, cx);
    }

    /// Opens or closes `node` and everything below it.
    pub fn set_under(&mut self, node: u32, open: bool, cx: &mut Context<Self>) {
        self.toggled = None;
        let mut todo = vec![node];
        while let Some(id) = todo.pop() {
            if open {
                self.open.insert(id);
                self.expand_under.insert(id);
                self.fetch(id, cx);
            } else {
                self.open.remove(&id);
                self.expand_under.remove(&id);
                if let Some(it) = self.find(id) {
                    let abbrev = it.abbrev.clone();
                    self.remember.remove(&abbrev);
                }
            }
            let kids = self.kids.get(&id).into_iter().flatten();
            todo.extend(kids.filter(|k| k.has_children).map(|k| k.id));
        }
        cx.notify();
    }

    /// The context menu of the picked field, from the keyboard.
    fn on_menu_key(&mut self, cx: &mut Context<Self>) {
        let rows = self.rows();
        let row = rows
            .iter()
            .position(|r| self.item(*r).is_some_and(|i| Some(i.id) == self.picked));
        let Some((i, it)) = row.and_then(|i| Some((i, self.item(rows[i])?))) else {
            return;
        };
        let handle = self.scroll.0.borrow().base_handle.clone();
        let b = handle.bounds();
        let y = px((i + 1) as f32 * settings::get().row_h()) + handle.offset().y;
        let y = y.clamp(px(0.0), b.size.height);
        let at = b.origin + point(px(24.0), y);
        cx.emit(DetailEvent::Menu(FieldMenu::new(it, at)));
    }

    pub fn set_all(&mut self, open: bool, cx: &mut Context<Self>) {
        self.toggled = None;
        self.expand_all = open;
        if open {
            let all: Vec<u32> = self
                .kids
                .values()
                .flatten()
                .filter(|k| k.has_children)
                .map(|k| k.id)
                .collect();
            for id in all {
                self.open.insert(id);
                self.fetch(id, cx);
            }
        } else {
            self.open.clear();
            self.expand_under.clear();
            self.remember.clear();
        }
        cx.notify();
    }

    fn toggle(&mut self, item: &Item, cx: &mut Context<Self>) {
        let id = item.id;
        let open = !self.open.contains(&id);
        if open {
            self.open.insert(id);
            self.remember.insert(item.abbrev.clone());
            self.fetch(id, cx);
        } else {
            self.open.remove(&id);
            self.remember.remove(&item.abbrev);
        }
        self.gen_ += 1;
        self.toggled = Some((id, open, self.gen_, Instant::now()));
        cx.notify();
    }

    fn pick(&mut self, item: &Item, cx: &mut Context<Self>) {
        self.picked = Some(item.id);
        self.emit_marks(cx);
        cx.notify();
    }

    /// Test hook: selects the first loaded field named `abbrev`.
    pub fn pick_abbrev(&mut self, abbrev: &str, cx: &mut Context<Self>) {
        if let Some(it) = self
            .kids
            .values()
            .flatten()
            .find(|i| i.abbrev == abbrev)
            .cloned()
        {
            self.pick(&it, cx);
        }
    }

    fn hover(&mut self, item: &Item, on: bool, cx: &mut Context<Self>) {
        if on {
            self.hovered = Some(item.id);
        } else if self.hovered == Some(item.id) {
            self.hovered = None;
        } else {
            return;
        }
        self.emit_marks(cx);
    }

    fn find(&self, id: u32) -> Option<&Item> {
        self.kids.values().flatten().find(|i| i.id == id)
    }

    /// Every row on screen or scrolled out of it, top to bottom.
    fn rows(&self) -> Vec<Row> {
        fn walk(t: &DetailTree, parent: u32, depth: u16, fresh: bool, out: &mut Vec<Row>) {
            let Some(kids) = t.kids.get(&parent) else {
                return;
            };
            for (at, k) in kids.iter().enumerate() {
                out.push(Row {
                    parent,
                    at,
                    depth,
                    fresh,
                });
                if k.has_children && t.open.contains(&k.id) {
                    let opened = t.toggled.is_some_and(|(id, open, ..)| open && id == k.id);
                    walk(t, k.id, depth + 1, fresh || opened, out);
                }
            }
        }
        let mut out = Vec::new();
        walk(self, 0, 0, false, &mut out);
        out
    }

    fn item(&self, r: Row) -> Option<&Item> {
        self.kids.get(&r.parent)?.get(r.at)
    }

    fn on_key(&mut self, ev: &KeyDownEvent, cx: &mut Context<Self>) {
        if ev.keystroke.key == "menu" {
            cx.stop_propagation();
            return self.on_menu_key(cx);
        }
        if ev.keystroke.modifiers.modified() {
            return;
        }
        let rows = self.rows();
        let Some(last) = rows.len().checked_sub(1) else {
            return;
        };
        let cur = self.picked.and_then(|p| {
            rows.iter()
                .position(|r| self.item(*r).is_some_and(|i| i.id == p))
        });
        let view = f32::from(self.scroll.0.borrow().base_handle.bounds().size.height);
        let page = ((view / settings::get().row_h()) as usize)
            .saturating_sub(1)
            .max(1);
        let item = cur.and_then(|c| self.item(rows[c])).cloned();
        let target = match ev.keystroke.key.as_str() {
            "down" => cur.map_or(0, |c| (c + 1).min(last)),
            "up" => cur.map_or(0, |c| c.saturating_sub(1)),
            "pagedown" => cur.map_or(0, |c| (c + page).min(last)),
            "pageup" => cur.map_or(0, |c| c.saturating_sub(page)),
            "home" => 0,
            "end" => last,
            key @ ("right" | "left" | "enter" | "space") => {
                let (Some(c), Some(it)) = (cur, item) else {
                    return;
                };
                cx.stop_propagation();
                let open = self.open.contains(&it.id);
                match key {
                    "right" if open => (c + 1).min(last),
                    "right" | "enter" | "space" if it.has_children => {
                        return self.toggle(&it, cx);
                    }
                    "left" if open && it.has_children => return self.toggle(&it, cx),
                    // To the parent, as in Wireshark.
                    "left" => match rows[..c].iter().rposition(|r| r.depth < rows[c].depth) {
                        Some(up) => up,
                        None => return,
                    },
                    _ => return,
                }
            }
            _ => return,
        };
        cx.stop_propagation();
        if let Some(it) = self.item(rows[target]).cloned() {
            self.scroll.scroll_to_item(target, ScrollStrategy::Nearest);
            self.pick(&it, cx);
        }
    }

    fn render_row(
        &self,
        r: Row,
        row_h: Pixels,
        focused: bool,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let Some(n) = self.item(r) else {
            return div().h(row_h).into_any_element();
        };
        let p = palette();
        let id = n.id;
        // Only while it lasts: a row scrolled back into view must not play it again.
        let quick = motion::duration(Motion::Quick, cx);
        let anim = self.toggled.filter(|(.., at)| at.elapsed() < quick);
        let open = n.has_children && self.open.contains(&id);
        let chevron: AnyElement = if n.has_children {
            let icon = assets::icon("chev").size(px(10.0)).text_color(p.secondary);
            let icon = match anim.filter(|(t, ..)| *t == id) {
                Some((_, opening, g, _)) => icon
                    .with_animation(
                        ("chev", g),
                        motion::animation(Motion::Quick, cx),
                        move |i, t| {
                            let t = if opening { t } else { 1.0 - t };
                            i.rotate(radians(FRAC_PI_2 * t))
                        },
                    )
                    .into_any_element(),
                None => icon
                    .rotate(radians(if open { FRAC_PI_2 } else { 0.0 }))
                    .into_any_element(),
            };
            let it = n.clone();
            div()
                .id(("chev", id))
                .size(px(16.0))
                .flex_none()
                .flex()
                .items_center()
                .justify_center()
                .rounded(px(theme::tide::radius::SM))
                .cursor_pointer()
                .child(icon)
                .on_click(cx.listener(move |this, _, _, cx| {
                    cx.stop_propagation();
                    this.toggle(&it, cx);
                }))
                .into_any_element()
        } else {
            div().size(px(16.0)).flex_none().into_any_element()
        };
        // Expert items: a stripe, and an icon so that colour isn't the only sign.
        let expert = match n.severity {
            8.. => Some((p.danger, "✕")),
            6..=7 => Some((p.accent, "!")),
            1..=5 => Some((p.info, "i")),
            0 => None,
        };
        let text: AnyElement = match split_label(&n.label) {
            Some((k, v)) if r.depth > 0 && !n.has_children => {
                let runs = [(k.len(), p.secondary), (v.len(), p.text)];
                StyledText::new(n.label.clone())
                    .with_runs(
                        runs.into_iter()
                            .filter(|(l, _)| *l > 0)
                            .map(|(len, color)| TextRun {
                                len,
                                font: theme::data_font(),
                                color,
                                background_color: None,
                                underline: None,
                                strikethrough: None,
                            })
                            .collect(),
                    )
                    .into_any_element()
            }
            _ => SharedString::from(n.label.clone()).into_any_element(),
        };
        let picked = self.picked == Some(id);
        let (it_click, it_hover, it_menu) = (n.clone(), n.clone(), n.clone());
        let row = div()
            .id(("node", id))
            .relative()
            .h(row_h)
            .w_full()
            .flex()
            .items_center()
            .gap_1()
            .pl(px(4.0 + f32::from(r.depth) * 16.0))
            .pr_2()
            .font(theme::data_font())
            .text_size(px(settings::get().data_px))
            .line_height(row_h)
            .text_color(p.text)
            .whitespace_nowrap()
            .when(r.depth == 0, |d| {
                d.font(Font {
                    weight: FontWeight::SEMIBOLD,
                    ..theme::ui_font()
                })
                .text_size(BODY)
            })
            .map(|d| match (picked, focused) {
                (true, true) => d.bg(p.selected),
                (true, false) => d.bg(p.selected_unfocused),
                _ => d.hover(|s| s.bg(p.hover)),
            })
            .when_some(expert, |d, (color, _)| {
                d.child(
                    div()
                        .absolute()
                        .left(px(if picked && focused { 2.0 } else { 0.0 }))
                        .top_0()
                        .bottom_0()
                        .w(px(3.0))
                        .bg(color),
                )
            })
            .when(picked && focused, |d| {
                d.child(
                    div()
                        .absolute()
                        .left_0()
                        .top_0()
                        .bottom_0()
                        .w(px(2.0))
                        .bg(p.accent),
                )
            })
            .child(chevron)
            .when_some(expert, |d, (color, sign)| {
                d.child(
                    div()
                        .flex_none()
                        .text_color(color)
                        .font_weight(FontWeight::SEMIBOLD)
                        .child(sign),
                )
            })
            .child(
                div()
                    .min_w_0()
                    .overflow_hidden()
                    .text_ellipsis()
                    .child(text),
            )
            .when(self.provisional && r.depth == 0 && r.at == 0, |d| {
                d.child(crate::app::badge("Provisional", p.accent, p.accent_text))
            })
            .on_hover(cx.listener(move |this, on: &bool, _, cx| this.hover(&it_hover, *on, cx)))
            .on_click(cx.listener(move |this, ev: &ClickEvent, _, cx| {
                this.pick(&it_click, cx);
                if ev.click_count() == 2 && it_click.has_children {
                    this.toggle(&it_click, cx);
                }
            }));
        let row = match anim {
            Some((_, true, g, _)) if r.fresh => row
                .with_animation(
                    ("reveal", g << 32 | u64::from(id)),
                    motion::animation(Motion::Quick, cx),
                    |d, t| d.opacity(t),
                )
                .into_any_element(),
            _ => row.into_any_element(),
        };
        div()
            .id(("menu", id))
            .w_full()
            .on_mouse_down(
                MouseButton::Right,
                cx.listener(move |this, ev: &MouseDownEvent, window, cx| {
                    window.focus(&this.focus, cx);
                    this.pick(&it_menu, cx);
                    cx.emit(DetailEvent::Menu(FieldMenu::new(&it_menu, ev.position)));
                }),
            )
            .child(row)
            .into_any_element()
    }
}

/// Frame-only nodes as items, depth first.
fn fallback(nodes: &[Node], kids: &mut HashMap<u32, Vec<Item>>, next: &mut u32) -> Vec<Item> {
    nodes
        .iter()
        .map(|n| {
            let id = *next;
            *next += 1;
            if !n.children.is_empty() {
                let c = fallback(&n.children, kids, next);
                kids.insert(id, c);
            }
            Item {
                id,
                label: n.text.clone(),
                abbrev: n.id.to_string(),
                has_children: !n.children.is_empty(),
                severity: 0,
                bytes: None,
            }
        })
        .collect()
}

impl Render for DetailTree {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let p = palette();
        let set = settings::get();
        let row_h = px(set.row_h());
        let focused = self.focus.is_focused(window);
        let rows = if self.selected.is_some() {
            self.rows()
        } else {
            Vec::new()
        };
        let note: Option<SharedString> = if self.selected.is_none() {
            None
        } else if self.kids.contains_key(&0) {
            self.dissect
                .is_none()
                .then(|| "Only frame fields are shown: the dissection worker isn't running.".into())
        } else if let Some(e) = &self.error {
            Some(format!("This packet couldn't be dissected: {e}").into())
        } else if self.started.elapsed() >= GRACE {
            Some("Reading this packet…".into())
        } else {
            None
        };
        let n = rows.len();
        div()
            .id("detail-tree")
            .key_context("PacketDetails")
            .track_focus(&self.focus)
            .on_key_down(cx.listener(|this, ev: &KeyDownEvent, _, cx| this.on_key(ev, cx)))
            .on_action(cx.listener(|this, _: &ShowContextMenu, _, cx| this.on_menu_key(cx)))
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|this, _, window, cx| window.focus(&this.focus, cx)),
            )
            .relative()
            .size_full()
            .flex()
            .flex_col()
            .bg(p.surface)
            .when(focused, |d| d.child(focus_line()))
            .when(self.selected.is_none(), |d| {
                d.items_center()
                    .justify_center()
                    .text_size(BODY)
                    .text_color(p.secondary)
                    .child("Select a packet to see its fields")
            })
            .when(n > 0, |d| {
                d.child(
                    uniform_list(
                        "detail-rows",
                        n,
                        cx.processor(move |this, range: std::ops::Range<usize>, _, cx| {
                            range
                                .filter_map(|i| rows.get(i).copied())
                                .map(|r| this.render_row(r, row_h, focused, cx))
                                .collect::<Vec<_>>()
                        }),
                    )
                    .track_scroll(&self.scroll)
                    .flex_1()
                    .min_h_0()
                    .w_full()
                    .py(px(2.0)),
                )
            })
            .when_some(note, |d, n| {
                d.child(
                    div()
                        .px_3()
                        .py_2()
                        .text_size(LABEL)
                        .text_color(p.secondary)
                        .child(n),
                )
            })
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn labels_split_at_the_name() {
        use super::{label_name, label_value, split_label};
        assert_eq!(label_name("[Time shift: 0.0 seconds]"), "Time shift");
        assert_eq!(label_value("[Time shift: 0.0 seconds]"), "0.0 seconds");
        assert_eq!(label_value("[Checksum unverified]"), "Checksum unverified");
        assert_eq!(split_label("Length: 15"), Some(("Length:", " 15")));
        assert_eq!(
            split_label("Src: a4:c3:f0:3a:9c:51"),
            Some(("Src:", " a4:c3:f0:3a:9c:51"))
        );
        assert_eq!(split_label("[Checksum unverified]"), None);
    }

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
