//! Statistics: the pane with the capture's properties, tables of its protocols, conversations,
//! endpoints and expert information, and a graph over time. It asks the engine itself; what it
//! wants done with packets it says with a [`StatsPaneEvent`].

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use gpui_kit::component::button::{Button, ButtonVariants as _};
use gpui_kit::component::input::{Input, InputEvent, InputState};
use gpui_kit::component::menu::{DropdownMenu as _, PopupMenuItem};
use gpui_kit::component::scroll::ScrollableElement as _;
use gpui_kit::component::switch::Switch;
use gpui_kit::component::tooltip::Tooltip;
use gpui_kit::component::{Disableable as _, Sizable as _, h_flex, v_flex};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;
use packetide_engine::{Points, Properties, Series, Stats, StatsEvent, Table, Tally, Unit};

use crate::app::{CopyFocused, FindPacket};
use crate::assets::icon;
use crate::dissect::Dissection;
use crate::panes::focus_line;
use crate::panes::io_graph::{self as graph, Scale};
use crate::panes::stats_table::{self as rows, By};
use crate::recents::{human_size, thousands};
use crate::settings;
use crate::theme::{self, BODY, LABEL, Palette, palette};
use crate::timefmt;

const SIDEBAR_W: f32 = 200.0;
const CELL_PAD: f32 = 8.0;
const HEAD_H: f32 = 24.0;
/// Around the plot, for what its axes say.
const PLOT_LEFT: f32 = 64.0;
const PLOT_BOTTOM: f32 = 24.0;
const PLOT_TOP: f32 = 12.0;
const PLOT_RIGHT: f32 = 16.0;
/// A graph has a colour for no more lines than this.
const MAX_LINES: usize = 4;
/// The pointer finds a packet this far away.
const REACH: f32 = 8.0;
const KINDS_AGAIN: Duration = Duration::from_secs(2);

pub enum StatsPaneEvent {
    Close,
    /// Go to this packet (from 1).
    Packet(u32),
    /// Show this packet in the list, if it is there.
    Look(u32),
    /// Show only these packets.
    Filter(String),
    /// The menu of a row.
    Menu {
        filter: String,
        frame: Option<u32>,
        text: String,
        at: Point<Pixels>,
    },
    /// Save objects by their rows: one under this name, or several into a folder.
    Save {
        displayed: bool,
        rows: Vec<u32>,
        name: Option<String>,
    },
    /// Use all of the window's height, or not.
    Resize,
}

impl EventEmitter<StatsPaneEvent> for StatsView {}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Page {
    Properties,
    Hierarchy,
    Conversations,
    Endpoints,
    Graph,
    Expert,
    Objects,
    Tree(String),
}

const PAGES: [(&str, Page); 7] = [
    ("Capture file properties", Page::Properties),
    ("Protocol hierarchy", Page::Hierarchy),
    ("Conversations", Page::Conversations),
    ("Endpoints", Page::Endpoints),
    ("I/O graph", Page::Graph),
    ("Expert information", Page::Expert),
    ("Transferred files", Page::Objects),
];

impl Page {
    fn stats(&self) -> Option<Stats> {
        Some(match self {
            Page::Properties => Stats::Properties,
            Page::Hierarchy => Stats::Hierarchy,
            Page::Conversations | Page::Endpoints => Stats::Talkers,
            Page::Expert => Stats::Expert,
            Page::Objects => Stats::Objects,
            Page::Tree(name) => Stats::Tree(name.clone()),
            Page::Graph => return None,
        })
    }

    /// Which of a run's tables are this page's.
    fn has(&self, id: &str) -> bool {
        match self {
            Page::Conversations => id.starts_with("conversations."),
            Page::Endpoints => id.starts_with("endpoints."),
            _ => true,
        }
    }

    /// Whether it has a table for each of several protocols.
    fn has_tabs(&self) -> bool {
        matches!(self, Page::Conversations | Page::Endpoints)
    }

    /// The column a table is sorted by at first; None leaves it as it came.
    fn sorted(&self) -> Option<By> {
        match self {
            Page::Conversations => Some((4, true)),
            Page::Endpoints => Some((2, true)),
            Page::Hierarchy => Some((2, true)),
            _ => None,
        }
    }
}

/// What to ask, and whether only about what is displayed.
type Key = (Stats, bool);

#[derive(Default)]
enum State {
    #[default]
    Running,
    Done,
    Failed(SharedString),
}

/// A run and its result so far.
#[derive(Default)]
struct Result_ {
    state: State,
    scanned: u64,
    /// Counted while packets still came in.
    partial: bool,
    /// What is here is an earlier run's, until this one has some.
    old: bool,
    tables: Vec<Table>,
    about: Option<Box<Properties>>,
    points: Option<Points>,
    run: Option<(Arc<Dissection>, u32)>,
    gen_: u64,
    _task: Option<Task<()>>,
}

impl Result_ {
    fn stop(&mut self) {
        if let Some((d, req)) = self.run.take() {
            d.engine.cancel_filter(req);
        }
    }
}

impl Drop for Result_ {
    fn drop(&mut self) {
        self.stop();
    }
}

/// The table on screen, arranged.
struct Shown {
    key: Key,
    index: usize,
    by: Option<By>,
    find: String,
    order: Arc<Vec<u32>>,
    widths: Vec<usize>,
}

struct Line {
    on: bool,
    /// Its place in the colours, which it keeps.
    color: usize,
    filter: Entity<InputState>,
    /// The filter in use.
    text: String,
    _sub: Subscription,
}

struct Graph {
    lines: Vec<Line>,
    unit: Unit,
    field: Entity<InputState>,
    field_text: String,
    /// None: whichever suits the capture's length.
    interval: Option<u32>,
    log: bool,
    /// The part in view, in intervals; None is all of it.
    zoom: Option<(f64, f64)>,
    /// The interval under the pointer or picked with the keyboard.
    at: Option<u32>,
    /// Where the button went down, and where the pointer is: both along the plot, 0 to 1.
    drag: Option<(f32, f32)>,
    plot: Bounds<Pixels>,
    _sub: Subscription,
}

pub struct StatsView {
    pub focus: FocusHandle,
    source: Option<Arc<Dissection>>,
    incarnation: u64,
    /// The filter whose packets are displayed; None while it is running.
    filter: Option<String>,
    path: String,
    page: Page,
    displayed: bool,
    pub big: bool,
    results: HashMap<Key, Result_>,
    /// (its id, what it is called, whether the capture has any of it)
    kinds: Vec<(String, String, Option<bool>)>,
    every_kind: bool,
    /// The protocol shown on the pages that have several, and how each table is sorted.
    tabs: HashMap<Page, String>,
    sorts: HashMap<String, Option<By>>,
    shown: Option<Shown>,
    selected: Option<u32>,
    find: Entity<InputState>,
    graph: Graph,
    list: UniformListScrollHandle,
    across: ScrollHandle,
    side: ScrollHandle,
    about: ScrollHandle,
    next: u64,
    /// Until the capture's protocols are asked for again.
    waiting: Option<Task<()>>,
    _sub: Subscription,
}

fn unit_name(u: Unit) -> &'static str {
    match u {
        Unit::Packets => "Packets",
        Unit::Bytes => "Bytes",
        Unit::Bits => "Bits",
        Unit::Sum => "Sum of a field",
        Unit::CountFrames => "Packets with a field",
        Unit::CountFields => "Count of a field",
        Unit::Max => "Greatest value of a field",
        Unit::Min => "Least value of a field",
        Unit::Average => "Average of a field",
        Unit::Throughput => "Throughput of a field",
        Unit::Load => "Load of a time field",
    }
}

/// What an interval without packets has; None if it has no value.
fn empty_value(u: Unit) -> Option<f64> {
    match u {
        Unit::Max | Unit::Min | Unit::Average => None,
        _ => Some(0.0),
    }
}

/// "12.345678" seconds, as short as it can be said.
fn seconds(s: f64) -> String {
    let t = format!("{s:.6}");
    let t = t.trim_end_matches('0').trim_end_matches('.');
    format!("{t} s")
}

fn time_span(ns: i64) -> String {
    let s = ns as f64 / 1e9;
    let whole = s as u64;
    let clock = match whole {
        0..60 => return seconds(s),
        60..86_400 => String::new(),
        _ => format!("{} d ", whole / 86_400),
    };
    let (h, m, sec) = (whole / 3600 % 24, whole / 60 % 60, whole % 60);
    format!("{clock}{h:02}:{m:02}:{sec:02} ({})", seconds(s))
}

impl StatsView {
    pub fn new(path: String, page: Page, window: &mut Window, cx: &mut Context<Self>) -> Self {
        let find = cx.new(|cx| InputState::new(window, cx).placeholder("Find in table…"));
        let sub = cx.subscribe(&find, |this, _, ev: &InputEvent, cx| {
            if let InputEvent::Change = ev {
                this.selected = None;
                cx.notify();
            }
        });
        let field = cx.new(|cx| InputState::new(window, cx).placeholder("Field, such as tcp.len"));
        let field_sub = cx.subscribe(&field, |this, input, ev: &InputEvent, cx| {
            if matches!(ev, InputEvent::PressEnter { .. } | InputEvent::Blur) {
                let text = input.read(cx).value().trim().to_string();
                if this.graph.field_text != text {
                    this.graph.field_text = text;
                    this.ask(cx);
                }
            }
        });
        let mut this = Self {
            focus: cx.focus_handle(),
            source: None,
            incarnation: 0,
            filter: Some(String::new()),
            path,
            page,
            displayed: false,
            big: false,
            results: HashMap::new(),
            kinds: Vec::new(),
            every_kind: false,
            tabs: HashMap::new(),
            sorts: HashMap::new(),
            shown: None,
            selected: None,
            find,
            graph: Graph {
                lines: Vec::new(),
                unit: Unit::Packets,
                field,
                field_text: String::new(),
                interval: None,
                log: false,
                zoom: None,
                at: None,
                drag: None,
                plot: Bounds::default(),
                _sub: field_sub,
            },
            list: UniformListScrollHandle::new(),
            across: ScrollHandle::new(),
            side: ScrollHandle::new(),
            about: ScrollHandle::new(),
            next: 0,
            waiting: None,
            _sub: sub,
        };
        this.add_line("", window, cx);
        this.add_line("tcp.analysis.flags", window, cx);
        this
    }

    // ---------------------------------------------------------------- asking

    /// The dissection the statistics are about, and the filter that says what is displayed.
    pub fn sync(
        &mut self,
        source: Option<Arc<Dissection>>,
        filter: Option<String>,
        cx: &mut Context<Self>,
    ) {
        let incarnation = source.as_ref().map_or(0, |d| d.engine.incarnation());
        let same = match (&self.source, &source) {
            (Some(a), Some(b)) => Arc::ptr_eq(a, b) && self.incarnation == incarnation,
            (None, None) => true,
            _ => false,
        };
        if same && self.filter == filter {
            return;
        }
        if !same {
            (self.source, self.incarnation) = (source, incarnation);
            self.results.clear();
            self.shown = None;
            self.graph.zoom = None;
        }
        if self.filter != filter {
            if let Some(now) = &filter
                && Some(now) != self.filter.as_ref()
            {
                // What was counted of other packets. It stays on screen until there is more.
                let stale = |k: &Key, r: &Result_| k.1 || r.about.is_some();
                let gone = self.results.iter_mut().filter(|(k, r)| stale(k, r));
                gone.for_each(|(_, r)| {
                    r.stop();
                    r.old = true;
                    r.state = State::Running;
                });
            }
            self.filter = filter;
        }
        self.ask(cx);
        cx.notify();
    }

    pub fn open(&mut self, page: Page, cx: &mut Context<Self>) {
        if self.page != page {
            self.page = page;
            self.selected = None;
            self.list.scroll_to_item(0, ScrollStrategy::Top);
            self.ask(cx);
        }
        cx.notify();
    }

    fn length(&self) -> f64 {
        let about = self.results.get(&(Stats::Properties, false));
        let times = about.and_then(|r| r.about.as_ref()?.all.times);
        times.map_or(0.0, |(a, b)| (b - a) as f64 / 1e9)
    }

    fn interval(&self) -> u32 {
        let auto = || graph::auto_interval(self.length());
        self.graph.interval.unwrap_or_else(auto)
    }

    fn line_key(&self, l: &Line) -> Key {
        let g = &self.graph;
        let series = Series {
            unit: g.unit,
            interval_us: self.interval(),
            filter: l.text.clone(),
            field: match g.unit.needs_field() {
                true => g.field_text.clone(),
                false => String::new(),
            },
        };
        (Stats::Series(series), self.displayed)
    }

    /// What this page needs.
    fn keys(&self) -> Vec<Key> {
        let mut keys = vec![(Stats::Kinds, false), (Stats::Properties, false)];
        match self.page.stats() {
            // It says itself what is displayed.
            Some(Stats::Properties) => {}
            Some(s) => keys.push((s, self.displayed)),
            None => {
                let known = self.results.get(&(Stats::Properties, false));
                let g = &self.graph;
                let ready = known.is_some_and(|r| r.about.is_some())
                    && !(g.unit.needs_field() && g.field_text.is_empty());
                if ready {
                    let on = g.lines.iter().filter(|l| l.on);
                    keys.extend(on.map(|l| self.line_key(l)));
                }
            }
        }
        keys
    }

    /// Asks for what the page needs and isn't here, and stops what it doesn't need.
    fn ask(&mut self, cx: &mut Context<Self>) {
        let keys = self.keys();
        self.results
            .retain(|k, r| r.run.is_none() || keys.contains(k));
        let Some(d) = self.source.clone() else { return };
        for key in keys {
            let there = self
                .results
                .get(&key)
                .is_some_and(|r| !r.old || r.run.is_some());
            // Until the filter is done it isn't known what is displayed.
            if there || (self.filter.is_none() && (key.1 || key.0 == Stats::Properties)) {
                continue;
            }
            self.next += 1;
            let gen_ = self.next;
            let (tx, rx) = async_channel::unbounded::<StatsEvent>();
            let req = d.engine.stats(key.0.clone(), key.1, move |ev| {
                let _ = tx.try_send(ev);
            });
            let k = key.clone();
            let task = cx.spawn(async move |this, cx| {
                while let Ok(ev) = rx.recv().await {
                    let mut all = vec![ev];
                    while let Ok(ev) = rx.try_recv() {
                        all.push(ev);
                    }
                    let r = this.update(cx, |this, cx| {
                        all.into_iter().all(|ev| this.on_event(&k, gen_, ev, cx))
                    });
                    if !r.unwrap_or(false) {
                        break;
                    }
                }
            });
            let r = self.results.entry(key).or_default();
            r.state = State::Running;
            (r.scanned, r.gen_) = (0, gen_);
            r.run = Some((d.clone(), req));
            r._task = Some(task);
        }
        cx.notify();
    }

    fn on_event(&mut self, key: &Key, gen_: u64, ev: StatsEvent, cx: &mut Context<Self>) -> bool {
        let Some(r) = self.results.get_mut(key).filter(|r| r.gen_ == gen_) else {
            return false;
        };
        cx.notify();
        if !matches!(ev, StatsEvent::Progress { .. }) && std::mem::take(&mut r.old) {
            r.tables.clear();
            (r.about, r.points) = (None, None);
        }
        let (mut again, mut later) = (false, false);
        match ev {
            StatsEvent::Table(t) => match r.tables.last_mut() {
                Some(last) if last.id == t.id => last.rows.extend(t.rows),
                _ => r.tables.push(t),
            },
            StatsEvent::Points(p) => r.points = Some(p),
            StatsEvent::Properties(p) => r.about = Some(p),
            StatsEvent::Progress { scanned_to } => r.scanned = scanned_to,
            StatsEvent::Parts(_) => {}
            StatsEvent::Done {
                cancelled,
                one_pass,
                error,
                ..
            } => {
                r.run = None;
                r.partial = one_pass;
                r.state = match error {
                    Some(e) => State::Failed(e.into()),
                    None if cancelled => {
                        State::Failed("It was stopped. Count again to go on.".into())
                    }
                    None => State::Done,
                };
                match key.0 {
                    Stats::Kinds => {
                        let t = r.tables.first();
                        let rows = t.map(|t| t.rows.as_slice()).unwrap_or_default();
                        let one = |r: &packetide_engine::StatsRow| {
                            let seen = match r.cells.get(1) {
                                Some(packetide_engine::Cell::Whole(n)) => Some(*n > 0),
                                _ => None,
                            };
                            let name = rows::text(&r.cells[0], packetide_engine::CellKind::Text);
                            // An underscore marks a menu's letter.
                            let name = name.replace('_', "").replace(" Statistics /", " /");
                            (r.filter.clone(), name, seen)
                        };
                        self.kinds = rows.iter().map(one).collect();
                        self.kinds.sort_by_key(|k| k.1.to_lowercase());
                        // They are known once the worker has gone through the capture.
                        later = self.kinds.iter().any(|k| k.2.is_none());
                    }
                    // The graph's interval depends on it.
                    Stats::Properties => again = true,
                    _ => {}
                }
            }
        }
        self.shown = None;
        if again {
            self.ask(cx);
        }
        if later {
            self.waiting = Some(cx.spawn(async move |this, cx| {
                cx.background_executor().timer(KINDS_AGAIN).await;
                let _ = this.update(cx, |this, cx| {
                    if let Some(k) = this.results.get_mut(&(Stats::Kinds, false)) {
                        k.old = true;
                        this.ask(cx);
                    }
                });
            }));
        }
        true
    }

    /// Counts again: more packets may have come in.
    fn again(&mut self, cx: &mut Context<Self>) {
        for r in self.results.values_mut() {
            r.stop();
            r.old = true;
        }
        self.ask(cx);
    }

    /// What the page shows: its run, or the one of several that says most.
    fn result(&self) -> Option<&Result_> {
        match self.page.stats() {
            Some(Stats::Properties) => self.results.get(&(Stats::Properties, false)),
            Some(s) => self.results.get(&(s, self.displayed)),
            None => {
                let on = self.graph.lines.iter().filter(|l| l.on);
                let runs: Vec<_> = on
                    .filter_map(|l| self.results.get(&self.line_key(l)))
                    .collect();
                let running = |r: &&&Result_| matches!(r.state, State::Running);
                let bad = |r: &&&Result_| matches!(r.state, State::Failed(_));
                let first = runs.iter().find(bad).or_else(|| runs.iter().find(running));
                first.or(runs.first()).copied()
            }
        }
    }

    // ---------------------------------------------------------------- tables

    /// The page's tables: their place in the result, title and number of rows.
    fn tables(&self) -> Vec<(usize, &Table)> {
        let r = self.result().filter(|_| self.page != Page::Graph);
        let all = r.map(|r| r.tables.as_slice()).unwrap_or_default();
        let mine = all.iter().enumerate().filter(|(_, t)| self.page.has(&t.id));
        mine.collect()
    }

    /// The one that is on screen.
    fn table(&self) -> Option<(usize, &Table)> {
        let all = self.tables();
        let picked = self.tabs.get(&self.page);
        let same = all.iter().find(|(_, t)| Some(&t.id) == picked);
        // At first the highest layer: what the user's protocols talk over.
        const FIRST: [&str; 4] = [".tcp", ".udp", ".ip", ".eth"];
        let usual = || {
            let named = |end: &&str| all.iter().find(|(_, t)| t.id.ends_with(*end));
            FIRST.iter().find_map(named)
        };
        same.or_else(usual).or(all.first()).copied()
    }

    fn by(&self, t: &Table) -> Option<By> {
        let first = || self.page.sorted();
        self.sorts.get(&t.id).copied().unwrap_or_else(first)
    }

    /// Brings `shown` up to date with the page.
    fn arrange(&mut self, cx: &App) {
        let find = self.find.read(cx).value().to_string();
        let Some((index, t)) = self.table() else {
            self.shown = None;
            return;
        };
        let stats = self.page.stats().unwrap_or(Stats::Kinds);
        let (key, by) = ((stats, self.displayed), self.by(t));
        let same = |s: &Shown| s.key == key && s.index == index && s.by == by && s.find == find;
        if self.shown.as_ref().is_some_and(same) {
            return;
        }
        let order = Arc::new(rows::arrange(t, by, &find));
        let widths = rows::widths(t);
        self.shown = Some(Shown {
            key,
            index,
            by,
            find,
            order,
            widths,
        });
    }

    fn sort_by(&mut self, column: usize, cx: &mut Context<Self>) {
        let Some((_, t)) = self.table() else { return };
        // Numbers from the greatest down first, text from A.
        let first = rows::is_number(t.columns[column].1);
        let next = match self.by(t) {
            Some((c, down)) if c == column && down == first => Some((column, !first)),
            Some((c, _)) if c == column => None,
            _ => Some((column, first)),
        };
        let id = t.id.clone();
        self.sorts.insert(id, next);
        self.selected = None;
        self.list.scroll_to_item(0, ScrollStrategy::Top);
        cx.notify();
    }

    /// The selected row's filter, first packet and text.
    fn picked(&self) -> Option<(String, Option<u32>, String)> {
        let (_, t) = self.table()?;
        let row = t.rows.get(self.selected? as usize)?;
        let text = rows::row_text(t, self.selected? as usize);
        Some((row.filter.clone(), row.frame, text))
    }

    fn select(&mut self, place: usize, cx: &mut Context<Self>) {
        let row = self.shown.as_ref().and_then(|s| s.order.get(place));
        if let Some(row) = row {
            self.selected = Some(*row);
            self.list.scroll_to_item(place, ScrollStrategy::Nearest);
            cx.notify();
        }
    }

    fn use_row(&mut self, cx: &mut Context<Self>) {
        match self.picked() {
            Some((f, ..)) if !f.is_empty() => cx.emit(StatsPaneEvent::Filter(f)),
            _ => {}
        }
    }

    fn on_key(&mut self, ev: &KeyDownEvent, cx: &mut Context<Self>) {
        let key = ev.keystroke.key.as_str();
        if ev.keystroke.modifiers.modified() {
            return;
        }
        if self.page == Page::Graph {
            return self.on_graph_key(key, cx);
        }
        let row_h = settings::get().row_h();
        if self.page == Page::Properties {
            let by = match key {
                "down" => row_h,
                "up" => -row_h,
                "pagedown" => 10.0 * row_h,
                "pageup" => -10.0 * row_h,
                _ => return,
            };
            let at = self.about.offset();
            let most = f32::from(self.about.max_offset().y);
            let y = (f32::from(at.y) - by).clamp(-most, 0.0);
            self.about.set_offset(point(at.x, px(y)));
            cx.stop_propagation();
            return cx.notify();
        }
        let Some(s) = &self.shown else { return };
        let last = s.order.len().saturating_sub(1);
        let at = self
            .selected
            .and_then(|r| s.order.iter().position(|o| *o == r));
        let page = {
            let view = f32::from(self.list.0.borrow().base_handle.bounds().size.height);
            ((view / row_h) as usize).max(2) - 1
        };
        let to = match (key, at) {
            ("enter", _) => {
                cx.stop_propagation();
                return self.use_row(cx);
            }
            ("down" | "up" | "pagedown" | "pageup" | "home", None) | ("home", _) => 0,
            ("end", _) => last,
            ("down", Some(i)) => (i + 1).min(last),
            ("up", Some(i)) => i.saturating_sub(1),
            ("pagedown", Some(i)) => (i + page).min(last),
            ("pageup", Some(i)) => i.saturating_sub(page),
            _ => return,
        };
        cx.stop_propagation();
        self.select(to, cx);
    }

    // ---------------------------------------------------------------- the graph

    fn add_line(&mut self, filter: &str, window: &mut Window, cx: &mut Context<Self>) {
        let used = |c: &usize| self.graph.lines.iter().any(|l| l.color == *c);
        let Some(color) = (0..MAX_LINES).find(|c| !used(c)) else {
            return;
        };
        let input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("All packets")
                .default_value(filter.to_string())
        });
        let sub = cx.subscribe(&input, |this, input, ev: &InputEvent, cx| {
            if matches!(ev, InputEvent::PressEnter { .. } | InputEvent::Blur) {
                let text = input.read(cx).value().trim().to_string();
                let line = this.graph.lines.iter_mut().find(|l| l.filter == input);
                if let Some(l) = line.filter(|l| l.text != text) {
                    (l.text, l.on) = (text, true);
                    this.ask(cx);
                }
            }
        });
        self.graph.lines.push(Line {
            on: true,
            color,
            filter: input,
            text: filter.into(),
            _sub: sub,
        });
    }

    /// The lines that are on, with their points.
    fn series(&self) -> Vec<(usize, String, Option<&Points>)> {
        let on = self.graph.lines.iter().filter(|l| l.on);
        on.map(|l| {
            let name = match l.text.as_str() {
                "" if self.displayed => "Displayed packets",
                "" => "All packets",
                t => t,
            };
            let r = self.results.get(&self.line_key(l));
            (l.color, name.to_string(), r.and_then(|r| r.points.as_ref()))
        })
        .collect()
    }

    /// How many intervals the capture has. A line's own count ends with its last packet.
    fn intervals(&self) -> u32 {
        let whole = (self.length() * 1e6 / f64::from(self.interval())) as u32;
        let lines = self.series();
        let most = lines.iter().filter_map(|s| s.2).map(|p| p.intervals).max();
        most.unwrap_or(1).max(whole.saturating_add(1))
    }

    /// The intervals in view.
    fn range(&self) -> (f64, f64) {
        let all = (0.0, f64::from(self.intervals() - 1).max(1.0));
        self.graph.zoom.unwrap_or(all)
    }

    /// How far along the plot a place in the window is.
    fn along(&self, x: Pixels) -> f32 {
        let b = self.graph.plot;
        ((x - b.left()) / b.size.width.max(px(1.0))).clamp(0.0, 1.0)
    }

    fn on_graph_down(&mut self, ev: &MouseDownEvent, window: &mut Window, cx: &mut Context<Self>) {
        window.focus(&self.focus, cx);
        if ev.click_count == 2 {
            self.graph.zoom = None;
            self.graph.drag = None;
        } else {
            let x = self.along(ev.position.x);
            self.graph.drag = Some((x, x));
        }
        cx.notify();
    }

    fn on_graph_move(&mut self, ev: &MouseMoveEvent, cx: &mut Context<Self>) {
        let x = self.along(ev.position.x);
        if ev.pressed_button == Some(MouseButton::Left) {
            if let Some(d) = &mut self.graph.drag {
                d.1 = x;
            }
        } else {
            self.graph.drag = None;
        }
        let (from, to) = self.range();
        self.graph.at = Some((from + f64::from(x) * (to - from)).round() as u32);
        cx.notify();
    }

    fn on_graph_up(&mut self, cx: &mut Context<Self>) {
        let Some((a, b)) = self.graph.drag.take() else {
            return;
        };
        let (from, to) = self.range();
        let wide = f32::from(self.graph.plot.size.width) * (b - a).abs();
        if wide > 4.0 {
            let at = |x: f32| from + f64::from(x) * (to - from);
            let (a, b) = (at(a.min(b)), at(a.max(b)));
            self.graph.zoom = Some((a, b.max(a + 2.0)));
            self.graph.at = None;
        } else {
            self.go_to_point(cx);
        }
        cx.notify();
    }

    /// The marked interval's first packet, of the first line that has one near it.
    fn point_packet(&self) -> Option<u32> {
        let at = self.graph.at?;
        let (from, to) = self.range();
        let wide = f64::from(f32::from(self.graph.plot.size.width)).max(1.0);
        let near = (f64::from(REACH) * (to - from) / wide).ceil() as u32;
        let points = self.series().into_iter().filter_map(|s| s.2);
        let found = points.filter_map(|p| graph::nearest(&p.points, at, near));
        found.min_by_key(|p| p.0.abs_diff(at)).map(|p| p.2)
    }

    fn go_to_point(&mut self, cx: &mut Context<Self>) {
        if let Some(n) = self.point_packet() {
            cx.emit(StatsPaneEvent::Packet(n));
        }
    }

    fn on_wheel(&mut self, ev: &ScrollEvent, window: &mut Window, cx: &mut Context<Self>) {
        let y = f64::from(f32::from(ev.delta.pixel_delta(window.line_height()).y));
        let (from, to) = self.range();
        if y == 0.0 {
            return;
        }
        self.graph.zoom = None;
        let all = self.range();
        let x = f64::from(self.along(ev.position.x));
        let at = from + x * (to - from);
        let span = ((to - from) * (-y / 200.0).exp()).max(5.0);
        if span < all.1 - all.0 {
            let low = (at - x * span).clamp(0.0, all.1 - span);
            self.graph.zoom = Some((low, low + span));
        }
        cx.stop_propagation();
        cx.notify();
    }

    fn on_graph_key(&mut self, key: &str, cx: &mut Context<Self>) {
        let (from, to) = self.range();
        let step = ((to - from) / 200.0).max(1.0);
        let at = self.graph.at.map_or(from - step, f64::from);
        let at = match key {
            "right" => at + step,
            "left" => at - step,
            "home" => from,
            "end" => to,
            "enter" => return self.go_to_point(cx),
            _ => return,
        };
        self.graph.at = Some(at.clamp(from, to) as u32);
        cx.stop_propagation();
        cx.notify();
    }

    fn graph_sheet(&self) -> String {
        let s = self.series();
        let secs = f64::from(self.interval()) / 1e6;
        let mut all: std::collections::BTreeMap<u32, Vec<String>> = Default::default();
        for (i, (_, _, points)) in s.iter().enumerate() {
            for p in points.iter().flat_map(|p| &p.points) {
                let row = all
                    .entry(p.0)
                    .or_insert_with(|| vec![String::new(); s.len()]);
                row[i] = p.1.to_string();
            }
        }
        let names = s.iter().map(|s| s.1.clone());
        let mut out = rows::tabbed(["Seconds".to_string()].into_iter().chain(names));
        for (i, row) in all {
            let at = (f64::from(i) * secs * 1e6).round() / 1e6;
            out += &rows::tabbed([at.to_string()].into_iter().chain(row));
        }
        out
    }

    // ---------------------------------------------------------------- looks

    fn copy(&mut self, all: bool, cx: &mut Context<Self>) {
        self.arrange(cx);
        let text = match (&self.page, self.table(), &self.shown) {
            (Page::Properties, ..) => {
                let about = self.properties(cx);
                let mut out = String::new();
                for (title, lines) in about {
                    out += &format!("{title}\n");
                    for (k, v) in lines {
                        out += &format!("  {k}: {v}\n");
                    }
                }
                out
            }
            (Page::Graph, ..) => self.graph_sheet(),
            (_, Some((_, t)), Some(s)) => match self.selected.filter(|_| !all) {
                Some(row) => rows::row_text(t, row as usize),
                None => rows::for_sheet(t, &s.order),
            },
            _ => return,
        };
        cx.write_to_clipboard(ClipboardItem::new_string(text));
    }

    /// The capture's properties, in groups of (what, value).
    fn properties(&self, _cx: &App) -> Vec<(String, Vec<(String, String)>)> {
        let r = self.results.get(&(Stats::Properties, false));
        let Some(p) = r.and_then(|r| r.about.as_ref()) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        let mut group = |title: &str, lines: Vec<(&str, String)>| {
            let lines = lines.into_iter().filter(|(_, v)| !v.is_empty());
            let lines: Vec<_> = lines.map(|(k, v)| (k.to_string(), v)).collect();
            if !lines.is_empty() {
                out.push((title.to_string(), lines));
            }
        };
        let snap = |n: u32| match n {
            0 => String::new(),
            n => format!("{} bytes", thousands(n.into())),
        };
        group(
            "File",
            vec![
                ("Name", self.path.clone()),
                (
                    "Size",
                    format!("{} ({} bytes)", human_size(p.size), thousands(p.size)),
                ),
                ("Format", p.format.clone()),
                ("Compression", p.compression.clone()),
                ("Link type", p.link.clone()),
                ("Longest packet kept", snap(p.snapshot)),
            ],
        );
        if let Some((a, b)) = p.all.times {
            group(
                "Time",
                vec![
                    ("First packet", timefmt::local_ns(a)),
                    ("Last packet", timefmt::local_ns(b)),
                    ("Elapsed", time_span(b - a)),
                ],
            );
        }
        for (i, s) in p.sections.iter().enumerate() {
            let title = match p.sections.len() {
                1 => "Capture".to_string(),
                _ => format!("Capture, section {}", i + 1),
            };
            group(
                &title,
                vec![
                    ("Hardware", s.hardware.clone()),
                    ("System", s.system.clone()),
                    ("Program", s.program.clone()),
                    ("Comment", s.comments.join("\n")),
                ],
            );
        }
        for (n, i) in p.interfaces.iter().enumerate() {
            let title = match i.name.as_str() {
                "" => format!("Interface {n}"),
                name => format!("Interface {name}"),
            };
            group(
                &title,
                vec![
                    ("Description", i.description.clone()),
                    ("Capture filter", i.filter.clone()),
                    ("Link type", i.link.clone()),
                    ("Longest packet kept", snap(i.snapshot)),
                    ("Lost packets", i.lost.map(thousands).unwrap_or_default()),
                ],
            );
        }
        let tally = |t: &Tally| -> Vec<(&str, String)> {
            let span = t.times.map_or(0, |(a, b)| b - a);
            let per = |v: f64| match span {
                0 => String::new(),
                _ => graph::short((v * 1e9 / span as f64 * 1000.0).round() / 1000.0),
            };
            let (n, bytes) = (f64::from(t.packets), t.bytes as f64);
            vec![
                ("Packets", thousands(t.packets.into())),
                ("Bytes", thousands(t.bytes)),
                ("Time span", time_span(span)),
                (
                    "Average packet size",
                    match t.packets {
                        0 => String::new(),
                        _ => format!("{:.0} bytes", bytes / n),
                    },
                ),
                ("Average packets/s", per(n)),
                ("Average bytes/s", per(bytes)),
                ("Average bits/s", per(bytes * 8.0)),
            ]
        };
        group("All packets", tally(&p.all));
        if self.filter.as_ref().is_some_and(|f| !f.trim().is_empty()) {
            group("Displayed packets", tally(&p.displayed));
        }
        if p.marked.packets > 0 {
            group("Marked packets", tally(&p.marked));
        }
        out
    }

    fn status(&self, cx: &App) -> (SharedString, bool) {
        let Some(d) = &self.source else {
            return ("The dissection worker isn't running.".into(), true);
        };
        let g = &self.graph;
        if self.page == Page::Graph && g.unit.needs_field() && g.field_text.is_empty() {
            return ("Type the field to count, then press Enter.".into(), false);
        }
        if self.page == Page::Graph && !g.lines.iter().any(|l| l.on) {
            return ("Every line is hidden.".into(), false);
        }
        let waits = self.filter.is_none() && (self.displayed || self.page == Page::Properties);
        let Some(r) = self.result().filter(|_| !waits) else {
            return ("Waiting for the filter…".into(), false);
        };
        match &r.state {
            State::Failed(e) => (e.clone(), true),
            State::Running if r.scanned == 0 && d.is_busy() => (
                "Counting starts once every packet is dissected…".into(),
                false,
            ),
            State::Running => {
                let all = d.rows().max(1);
                let done = (r.scanned * 100 / all).min(99);
                (format!("Counting… {done} %").into(), false)
            }
            State::Done if r.partial => (
                "Counted while packets were still coming in. Count again for all of them.".into(),
                false,
            ),
            State::Done => match (&self.shown, self.table()) {
                (Some(s), Some((_, t))) if self.page != Page::Graph => {
                    let n = s.order.len() as u64;
                    let what = match (n < t.rows.len() as u64, (t.all as usize) > t.rows.len()) {
                        (true, _) => {
                            format!(
                                "{} of {} rows",
                                thousands(n),
                                thousands(t.rows.len() as u64)
                            )
                        }
                        (_, true) => format!(
                            "The first {} of {} rows",
                            thousands(n),
                            thousands(t.all.into())
                        ),
                        _ if n == 1 => "1 row".into(),
                        _ => format!("{} rows", thousands(n)),
                    };
                    (what.into(), false)
                }
                _ if self.page == Page::Graph => (
                    "Drag to zoom in, double-click for all of it. A click goes to the packet."
                        .into(),
                    false,
                ),
                _ if self.page != Page::Properties => ("Nothing to count".into(), false),
                _ => {
                    let _ = cx;
                    ("".into(), false)
                }
            },
        }
    }

    fn sidebar(&self, p: &Palette, cx: &mut Context<Self>) -> impl IntoElement + use<> {
        let entry = |id: ElementId, name: String, page: Page, cx: &mut Context<Self>| {
            let on = self.page == page;
            div()
                .id(id)
                .relative()
                .flex_none()
                .h(px(settings::get().menu_item_h() - 2.0))
                .px_3()
                .flex()
                .items_center()
                .text_size(BODY)
                .cursor_pointer()
                .map(|d| match on {
                    true => d.bg(p.selected_unfocused).text_color(p.text),
                    false => d.text_color(p.secondary).hover(|d| d.bg(p.hover)),
                })
                .when(name.chars().count() > 25, |d| {
                    let whole = SharedString::from(name.clone());
                    d.tooltip(move |window, cx| Tooltip::new(whole.clone()).build(window, cx))
                })
                .child(div().min_w_0().truncate().child(name))
                .on_click(cx.listener(move |this, _, window, cx| {
                    window.focus(&this.focus, cx);
                    this.open(page.clone(), cx);
                }))
        };
        let pages: Vec<_> = PAGES
            .into_iter()
            .enumerate()
            .map(|(i, (name, page))| entry(("stats-page", i).into(), name.into(), page, cx))
            .collect();
        let here = |k: &&(String, String, Option<bool>)| {
            self.every_kind || k.2 != Some(false) || self.page == Page::Tree(k.0.clone())
        };
        let shown: Vec<_> = self.kinds.iter().filter(here).collect();
        let hidden = self.kinds.iter().any(|k| k.2 == Some(false));
        let kinds: Vec<_> = shown
            .iter()
            .enumerate()
            .map(|(i, (id, name, _))| {
                entry(
                    ("stats-kind", i).into(),
                    name.clone(),
                    Page::Tree(id.clone()),
                    cx,
                )
            })
            .collect();
        div()
            .flex_none()
            .relative()
            .w(px(SIDEBAR_W))
            .h_full()
            .border_r_1()
            .border_color(p.border)
            .child(
                v_flex()
                    .id("stats-side")
                    .size_full()
                    .overflow_y_scroll()
                    .track_scroll(&self.side)
                    .py_1()
                    .children(pages)
                    .when(!kinds.is_empty(), |d| {
                        d.child(
                            div()
                                .flex_none()
                                .mt_2()
                                .pt_2()
                                .px_3()
                                .pb_1()
                                .border_t_1()
                                .border_color(p.border)
                                .text_size(LABEL)
                                .text_color(p.secondary)
                                .child("By protocol"),
                        )
                        .children(kinds)
                    })
                    .when(hidden, |d| {
                        let label = match self.every_kind {
                            true => "Only this capture's",
                            false => "Show all protocols",
                        };
                        d.child(
                            h_flex().flex_none().px_1().py_1().child(
                                Button::new("stats-every")
                                    .ghost()
                                    .xsmall()
                                    .label(label)
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.every_kind = !this.every_kind;
                                        cx.notify();
                                    })),
                            ),
                        )
                    }),
            )
            .vertical_scrollbar(&self.side)
    }

    fn header(
        &self,
        p: &Palette,
        window: &Window,
        cx: &mut Context<Self>,
    ) -> impl IntoElement + use<> {
        let (status, bad) = self.status(cx);
        let title = match &self.page {
            Page::Tree(id) => {
                let kind = self.kinds.iter().find(|k| k.0 == *id);
                kind.map_or_else(|| id.clone(), |k| k.1.clone())
            }
            page => {
                let known = PAGES.iter().find(|x| x.1 == *page);
                known.map(|x| x.0).unwrap_or_default().to_string()
            }
        };
        let tool = |id: &'static str, img, tip: &'static str| {
            Button::new(id)
                .ghost()
                .small()
                .tooltip(tip)
                .child(icon(img).size(px(14.0)).text_color(p.secondary))
        };
        let picked = self.picked();
        let filter = picked.as_ref().map(|p| p.0.clone()).unwrap_or_default();
        let frame = picked.and_then(|p| p.1);
        let has_rows = !matches!(self.page, Page::Properties | Page::Graph | Page::Tree(_));
        let find =
            (self.page.stats().is_some() && self.page != Page::Properties && !self.page.has_tabs())
                .then(|| {
                    let focused = self.find.read(cx).focus_handle(cx).is_focused(window);
                    self.boxed(p, focused, 200.0, &self.find, Some("find"))
                });
        let copy_tip = match self.page {
            Page::Properties => "Copy all of it as text",
            Page::Graph => "Copy the lines' values, to paste in a spreadsheet",
            _ => "Copy the table, to paste in a spreadsheet",
        };
        h_flex()
            .flex_none()
            .w_full()
            .min_w_0()
            .px_3()
            .py(px(4.0))
            .gap_2()
            .child(
                div()
                    .flex_none()
                    .font(theme::ui_medium())
                    .text_size(BODY)
                    .child(title),
            )
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .truncate()
                    .text_size(LABEL)
                    .text_color(if bad { p.danger } else { p.secondary })
                    .child(status),
            )
            .children(find)
            .when(has_rows, |d| {
                d.child(
                    Button::new("stats-filter")
                        .ghost()
                        .small()
                        .label("Show packets")
                        .tooltip("Filter for the selected row (Enter, or double-click)")
                        .disabled(filter.is_empty())
                        .on_click(cx.listener(|this, _, _, cx| this.use_row(cx))),
                )
            })
            .when(self.page == Page::Expert, |d| {
                d.child(
                    Button::new("stats-first")
                        .ghost()
                        .small()
                        .label("Go to first")
                        .tooltip("Go to the first packet of the selected row")
                        .disabled(frame.is_none())
                        .on_click(cx.listener(move |_, _, _, cx| {
                            if let Some(n) = frame {
                                cx.emit(StatsPaneEvent::Packet(n));
                            }
                        })),
                )
            })
            .when(self.page == Page::Objects, |d| {
                d.children(self.save_buttons(cx))
            })
            .when(self.page != Page::Properties, |d| {
                d.child(
                    h_flex()
                        .flex_none()
                        .gap_2()
                        .child(
                            Switch::new("stats-displayed")
                                .small()
                                .checked(self.displayed)
                                .tooltip("Count only what the display filter lets through")
                                .on_change(cx.listener(|this, on: &bool, _, cx| {
                                    this.displayed = *on;
                                    this.selected = None;
                                    this.ask(cx);
                                })),
                        )
                        .child(
                            div()
                                .text_size(LABEL)
                                .text_color(p.secondary)
                                .child("Displayed only"),
                        ),
                )
            })
            .child(
                Button::new("stats-copy")
                    .ghost()
                    .small()
                    .label("Copy")
                    .tooltip(copy_tip)
                    .on_click(cx.listener(|this, _, _, cx| this.copy(true, cx))),
            )
            .child(
                tool("stats-again", "reload", "Count again")
                    .on_click(cx.listener(|this, _, _, cx| this.again(cx))),
            )
            .child(
                Button::new("stats-big")
                    .ghost()
                    .small()
                    .label(if self.big { "Smaller" } else { "Larger" })
                    .tooltip(match self.big {
                        true => "Show the packet list again",
                        false => "Use the packet list's room too",
                    })
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.big = !this.big;
                        cx.emit(StatsPaneEvent::Resize);
                        cx.notify();
                    })),
            )
            .child(
                tool("stats-close", "close", "Close (Esc)")
                    .on_click(cx.listener(|_, _, _, cx| cx.emit(StatsPaneEvent::Close))),
            )
    }

    /// The worker still has the list it sent last, and only that.
    pub(crate) fn can_save(&self) -> bool {
        let done = |r: &Result_| matches!(r.state, State::Done) && !r.old;
        self.result().is_some_and(done)
    }

    /// Saves the selected object, or those the table shows.
    fn save_buttons(&self, cx: &mut Context<Self>) -> [Button; 2] {
        let ready = self.can_save();
        let shown = self.shown.as_ref().map_or(0, |s| s.order.len());
        let one = self.selected.filter(|_| ready);
        [
            Button::new("stats-save")
                .ghost()
                .small()
                .label("Save…")
                .tooltip("Save the selected file")
                .disabled(one.is_none())
                .on_click(cx.listener(|this, _, _, cx| this.save(false, cx))),
            Button::new("stats-save-all")
                .ghost()
                .small()
                .label("Save all…")
                .tooltip("Save every file in the table to a folder")
                .disabled(!ready || shown == 0)
                .on_click(cx.listener(|this, _, _, cx| this.save(true, cx))),
        ]
    }

    pub(crate) fn save(&mut self, all: bool, cx: &mut Context<Self>) {
        let Some((_, t)) = self.table() else { return };
        let (rows, name) = match (all, self.selected) {
            (true, _) => {
                let shown = self.shown.as_ref().map(|s| s.order.to_vec());
                (shown.unwrap_or_default(), None)
            }
            (false, Some(row)) => {
                let cells = t.rows.get(row as usize).map(|r| r.cells.as_slice());
                let name = match cells.and_then(|c| c.last()) {
                    Some(packetide_engine::Cell::Text(n)) => n.clone(),
                    _ => String::new(),
                };
                (vec![row], Some(name))
            }
            (false, None) => return,
        };
        cx.emit(StatsPaneEvent::Save {
            displayed: self.displayed,
            rows,
            name,
        });
    }

    /// The protocols of the page's tables, and what to look for in the one shown.
    fn table_bar(
        &self,
        p: &Palette,
        window: &Window,
        cx: &mut Context<Self>,
    ) -> impl IntoElement + use<> {
        let all = self.tables();
        let now = self.table().map(|t| t.1.id.clone());
        let tabs = all.iter().map(|(i, t)| {
            let (id, on) = (t.id.clone(), Some(&t.id) == now.as_ref());
            Button::new(("stats-tab", *i))
                .ghost()
                .small()
                .child(
                    h_flex()
                        .gap_1()
                        .child(
                            div()
                                .text_color(if on { p.text } else { p.secondary })
                                .child(t.title.clone()),
                        )
                        .child(
                            div()
                                .text_size(LABEL)
                                .text_color(p.secondary)
                                .child(thousands(t.all.into())),
                        ),
                )
                .when(on, |b| b.bg(p.hover))
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.tabs.insert(this.page.clone(), id.clone());
                    this.selected = None;
                    this.list.scroll_to_item(0, ScrollStrategy::Top);
                    cx.notify();
                }))
        });
        let tabs: Vec<_> = tabs.collect();
        let focused = self.find.read(cx).focus_handle(cx).is_focused(window);
        h_flex()
            .flex_none()
            .w_full()
            .min_w_0()
            .px_3()
            .pb(px(4.0))
            .gap_2()
            .child(
                h_flex()
                    .id("stats-tabs")
                    .flex_1()
                    .min_w_0()
                    .gap(px(2.0))
                    .overflow_x_scroll()
                    .children(tabs),
            )
            .child(self.boxed(p, focused, 220.0, &self.find, Some("find")))
    }

    /// A text field in the pane's style.
    fn boxed(
        &self,
        p: &Palette,
        focused: bool,
        width: f32,
        input: &Entity<InputState>,
        image: Option<&'static str>,
    ) -> Div {
        h_flex()
            .flex_none()
            .w(px(width))
            .h(px(settings::get().filter_h() - 4.0))
            .px_2()
            .gap_2()
            .rounded(px(theme::tide::radius::MD))
            .border_1()
            .border_color(if focused { p.focus } else { p.border_strong })
            .bg(p.input)
            .when_some(image, |d, img| {
                d.child(icon(img).size(px(14.0)).text_color(p.secondary))
            })
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .child(Input::new(input).appearance(false).px_0().text_size(BODY)),
            )
    }

    fn render_table(
        &mut self,
        p: Palette,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let set = settings::get();
        let row_h = px(set.row_h());
        let text = window.text_system();
        let advance = text
            .ch_advance(text.resolve_font(&theme::data_font()), px(set.data_px))
            .unwrap_or(px(set.data_px * 0.6));
        let (Some((_, t)), Some(s)) = (self.table(), &self.shown) else {
            return div().flex_1().into_any_element();
        };
        let advance = f32::from(advance);
        // Titles are set in the other font, with an arrow behind them.
        let width = |i: usize| {
            let title = t.columns[i].0.chars().count() as f32 * 7.0 + 14.0;
            (s.widths[i] as f32 * advance).max(title).ceil() + 2.0 * CELL_PAD
        };
        let widths: Arc<Vec<f32>> = Arc::new((0..t.columns.len()).map(width).collect());
        let total: f32 = widths.iter().sum();
        let by = s.by;
        let heads: Vec<_> = t
            .columns
            .iter()
            .enumerate()
            .map(|(i, (title, kind))| {
                let arrow = by.filter(|b| b.0 == i).map(|b| if b.1 { "↓" } else { "↑" });
                div()
                    .id(("stats-head", i))
                    .flex_none()
                    .w(px(widths[i]))
                    .h_full()
                    .px(px(CELL_PAD))
                    .flex()
                    .items_center()
                    .gap_1()
                    .when(rows::is_number(*kind), |d| d.justify_end())
                    .whitespace_nowrap()
                    .hover(|d| d.bg(p.hover))
                    .cursor_pointer()
                    .child(title.clone())
                    .children(arrow)
                    .on_click(cx.listener(move |this, _, _, cx| this.sort_by(i, cx)))
            })
            .collect();
        let head = h_flex()
            .flex_none()
            .w_full()
            .h(px(HEAD_H))
            .bg(p.raised)
            .border_b_1()
            .border_color(p.border)
            .text_size(LABEL)
            .text_color(p.secondary)
            .children(heads);
        let focused = self.focus.is_focused(window);
        let order = s.order.clone();
        let view = cx.entity();
        let list = uniform_list("stats-rows", order.len(), move |range, _, cx| {
            let this = view.read(cx);
            let Some((_, t)) = this.table() else {
                return Vec::new();
            };
            let rows = range.filter_map(|place| {
                let row = *order.get(place)?;
                let r = t.rows.get(row as usize)?;
                let on = this.selected == Some(row);
                let bad = matches!(&r.cells[0], packetide_engine::Cell::Text(s) if s == "Error")
                    && this.page == Page::Expert;
                let cells = r.cells.iter().zip(&t.columns).enumerate();
                let cells = cells.map(|(i, (cell, (_, kind)))| {
                    let indent = if i == 0 {
                        2.0 * f32::from(r.depth) * advance
                    } else {
                        0.0
                    };
                    div()
                        .flex_none()
                        .w(px(widths[i]))
                        .px(px(CELL_PAD))
                        .pl(px(CELL_PAD + indent))
                        .truncate()
                        .when(rows::is_number(*kind), |d| d.text_right())
                        .when(bad && i == 0, |d| d.text_color(p.danger))
                        .child(rows::text(cell, *kind))
                });
                let view = view.clone();
                let menu = view.clone();
                Some(
                    h_flex()
                        .id(("stats-row", place))
                        .w_full()
                        .h(row_h)
                        .line_height(row_h)
                        .map(|d| match (on, focused) {
                            (true, true) => d.bg(p.selected),
                            (true, false) => d.bg(p.selected_unfocused),
                            _ => d.hover(|d| d.bg(p.hover)),
                        })
                        .children(cells)
                        .on_click(move |ev, window, cx| {
                            let twice = ev.click_count() == 2;
                            view.update(cx, |this, cx| {
                                window.focus(&this.focus, cx);
                                this.select(place, cx);
                                if twice {
                                    this.use_row(cx);
                                }
                            })
                        })
                        .on_mouse_down(MouseButton::Right, move |ev, window, cx| {
                            menu.update(cx, |this, cx| {
                                window.focus(&this.focus, cx);
                                this.select(place, cx);
                                if let Some((filter, frame, text)) = this.picked() {
                                    let at = ev.position;
                                    cx.emit(StatsPaneEvent::Menu {
                                        filter,
                                        frame,
                                        text,
                                        at,
                                    });
                                }
                            })
                        }),
                )
            });
            rows.collect()
        })
        .track_scroll(&self.list)
        .flex_1()
        .min_h_0()
        .w_full()
        .font(theme::data_font())
        .text_size(px(set.data_px));
        div()
            .relative()
            .flex_1()
            .min_h_0()
            .w_full()
            .child(
                div()
                    .id("stats-across")
                    .size_full()
                    .overflow_x_scroll()
                    .track_scroll(&self.across)
                    .child(
                        v_flex()
                            .h_full()
                            .min_w_full()
                            .w(px(total))
                            .child(head)
                            .child(list),
                    ),
            )
            .vertical_scrollbar(&self.list)
            .horizontal_scrollbar(&self.across)
            .into_any_element()
    }

    fn render_properties(&self, p: &Palette, cx: &App) -> AnyElement {
        let groups = self.properties(cx).into_iter().map(|(title, lines)| {
            let lines = lines.into_iter().map(|(k, v)| {
                h_flex()
                    .items_start()
                    .gap_4()
                    .child(
                        div()
                            .flex_none()
                            .w(px(160.0))
                            .text_size(BODY)
                            .text_color(p.secondary)
                            .child(k),
                    )
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .font(theme::data_font())
                            .text_size(px(settings::get().data_px))
                            .child(v),
                    )
            });
            v_flex()
                .flex_none()
                .gap_1()
                .child(
                    div()
                        .font(theme::ui_medium())
                        .text_size(BODY)
                        .pb_1()
                        .child(title),
                )
                .children(lines)
        });
        let groups: Vec<_> = groups.collect();
        div()
            .relative()
            .flex_1()
            .min_h_0()
            .w_full()
            .border_t_1()
            .border_color(p.border)
            .child(
                v_flex()
                    .id("stats-about")
                    .size_full()
                    .overflow_y_scroll()
                    .track_scroll(&self.about)
                    .p_4()
                    .gap_4()
                    .children(groups),
            )
            .vertical_scrollbar(&self.about)
            .into_any_element()
    }

    fn graph_bar(
        &self,
        p: &Palette,
        window: &Window,
        cx: &mut Context<Self>,
    ) -> impl IntoElement + use<> {
        let g = &self.graph;
        let is_focused = |i: &Entity<InputState>| i.read(cx).focus_handle(cx).is_focused(window);
        let label = |s: &'static str| {
            div()
                .flex_none()
                .text_size(LABEL)
                .text_color(p.secondary)
                .child(s)
        };
        let (unit, view) = (g.unit, cx.weak_entity());
        let units = Button::new("stats-unit")
            .small()
            .outline()
            .label(unit_name(unit))
            .dropdown_caret(true)
            .dropdown_menu(move |m, _, _| {
                Unit::ALL.into_iter().fold(m, |m, u| {
                    let view = view.clone();
                    let item = PopupMenuItem::new(unit_name(u)).checked(u == unit);
                    m.item(item.on_click(move |_, window, cx| {
                        let _ = view.update(cx, |this, cx| {
                            this.graph.unit = u;
                            if u.needs_field() && this.graph.field_text.is_empty() {
                                let field = this.graph.field.clone();
                                window.defer(cx, move |window, cx| {
                                    field.update(cx, |f, cx| f.focus(window, cx))
                                });
                            }
                            this.ask(cx);
                        });
                    }))
                })
            });
        let (now, auto) = (g.interval, graph::auto_interval(self.length()));
        let (length, view) = (self.length(), cx.weak_entity());
        let intervals = Button::new("stats-interval")
            .small()
            .outline()
            .label(match now {
                Some(us) => graph::interval_name(us),
                None => format!("Automatic ({})", graph::interval_name(auto)),
            })
            .dropdown_caret(true)
            .dropdown_menu(move |m, _, _| {
                let some = graph::INTERVALS.iter().map(|i| Some(i.0));
                [None].into_iter().chain(some).fold(m, |m, us| {
                    let view = view.clone();
                    let name = us.map_or("Automatic".into(), graph::interval_name);
                    // The engine wouldn't make that many.
                    let many = us.is_some_and(|us| length * 1e6 / f64::from(us) >= graph::MOST);
                    let item = PopupMenuItem::new(name).checked(us == now).disabled(many);
                    m.item(item.on_click(move |_, _, cx| {
                        let _ = view.update(cx, |this, cx| {
                            let old = f64::from(this.interval());
                            this.graph.interval = us;
                            // The same time stays in view.
                            let by = old / f64::from(this.interval());
                            let zoom = this.graph.zoom.take();
                            this.graph.zoom =
                                zoom.map(|(a, b)| (a * by, (b * by).max(a * by + 2.0)));
                            this.graph.at = None;
                            this.ask(cx);
                        });
                    }))
                })
            });
        let many = g.lines.len();
        let lines: Vec<_> = g
            .lines
            .iter()
            .enumerate()
            .map(|(i, l)| {
                let r = self.results.get(&self.line_key(l)).filter(|_| l.on);
                let bad = r.is_some_and(|r| matches!(r.state, State::Failed(_)));
                let color = p.series[l.color];
                h_flex()
                    .flex_none()
                    .gap_1()
                    .child(
                        Button::new(("stats-line-on", i))
                            .ghost()
                            .small()
                            .tooltip(if l.on {
                                "Hide this line"
                            } else {
                                "Show this line"
                            })
                            .child(div().w(px(16.0)).h(px(3.0)).bg(if l.on {
                                color
                            } else {
                                p.border_strong
                            }))
                            .on_click(cx.listener(move |this, _, _, cx| {
                                if let Some(l) = this.graph.lines.get_mut(i) {
                                    l.on = !l.on;
                                    this.ask(cx);
                                }
                            })),
                    )
                    .child(
                        self.boxed(p, is_focused(&l.filter), 190.0, &l.filter, None)
                            .when(bad, |d| d.border_color(p.danger)),
                    )
                    .when(many > 1, |d| {
                        d.child(
                            Button::new(("stats-line-off", i))
                                .ghost()
                                .small()
                                .tooltip("Remove this line")
                                .child(icon("close").size(px(12.0)).text_color(p.secondary))
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    if i < this.graph.lines.len() {
                                        this.graph.lines.remove(i);
                                        this.ask(cx);
                                    }
                                })),
                        )
                    })
            })
            .collect();
        let row = || h_flex().w_full().px_3().gap_2().min_w_0().flex_wrap();
        v_flex()
            .flex_none()
            .w_full()
            .pb(px(4.0))
            .gap(px(4.0))
            .child(
                row()
                    .child(label("Show"))
                    .child(units)
                    .when(g.unit.needs_field(), |d| {
                        d.child(self.boxed(p, is_focused(&g.field), 200.0, &g.field, None))
                    })
                    .child(label("every"))
                    .child(intervals)
                    .child(
                        Switch::new("stats-log")
                            .small()
                            .checked(g.log)
                            .tooltip("Small values show next to great ones")
                            .on_change(cx.listener(|this, on: &bool, _, cx| {
                                this.graph.log = *on;
                                cx.notify();
                            })),
                    )
                    .child(label("Logarithmic"))
                    .when(g.zoom.is_some(), |d| {
                        d.child(
                            Button::new("stats-whole")
                                .ghost()
                                .small()
                                .label("Whole capture")
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.graph.zoom = None;
                                    cx.notify();
                                })),
                        )
                    }),
            )
            .child(row().children(lines).when(many < MAX_LINES, |d| {
                d.child(
                    Button::new("stats-add")
                        .ghost()
                        .small()
                        .label("Add line")
                        .tooltip("Another line, for the packets of a display filter")
                        .on_click(cx.listener(|this, _, window, cx| {
                            this.add_line("", window, cx);
                            // It is the same as another one until it has a filter.
                            if let Some(l) = this.graph.lines.last_mut() {
                                l.on = false;
                                l.filter.clone().update(cx, |f, cx| f.focus(window, cx));
                            }
                            cx.notify();
                        })),
                )
            }))
    }

    fn render_graph(&self, p: Palette, window: &Window, cx: &mut Context<Self>) -> AnyElement {
        let g = &self.graph;
        let (from, to) = self.range();
        let columns = f32::from(g.plot.size.width).max(1.0) as usize;
        let gaps = empty_value(g.unit);
        let count = self.intervals();
        let lines: Vec<(Hsla, Vec<graph::Piece>)> = self
            .series()
            .iter()
            .filter_map(|(c, _, points)| {
                let g = points.as_ref()?;
                let line = graph::trace(&g.points, count, (from, to), columns, gaps);
                Some((p.series[*c], line))
            })
            .collect();
        let values = || {
            let in_view = |x: &&(f32, f64)| (0.0..=1.0).contains(&x.0);
            let all = lines.iter().flat_map(|l| l.1.iter().flatten());
            all.filter(in_view).map(|x| x.1)
        };
        let scale = Scale::new(
            values().fold(0.0, f64::min),
            values().fold(0.0, f64::max),
            g.log,
        );
        let secs = f64::from(self.interval()) / 1e6;
        let (times, digits) = graph::time_ticks(from * secs, to * secs);
        let along = move |i: f64| ((i - from) / (to - from).max(1e-9)) as f32;
        let marks: Vec<(f32, SharedString)> = times
            .iter()
            .map(|t| (along(t / secs), format!("{t:.digits$} s").into()))
            .collect();
        let hover = g.at.filter(|_| g.drag.is_none_or(|(a, b)| a == b));
        let hover_x = hover
            .map(|i| along(f64::from(i)))
            .filter(|x| (0.0..=1.0).contains(x));
        let band = g.drag.filter(|(a, b)| a != b);
        let view = cx.entity();
        let plot_now = g.plot;
        let paint_scale = scale.clone();
        let drawing = canvas(
            move |bounds, window, cx| {
                let plot = Bounds::from_corners(
                    bounds.origin + point(px(PLOT_LEFT), px(PLOT_TOP)),
                    bounds.bottom_right() - point(px(PLOT_RIGHT), px(PLOT_BOTTOM)),
                );
                if plot != plot_now {
                    window.defer(cx, move |_, cx| {
                        view.update(cx, |this, cx| {
                            this.graph.plot = plot;
                            cx.notify();
                        })
                    });
                }
                plot
            },
            move |_, plot, window, cx| {
                let label = |s: SharedString, window: &mut Window| {
                    let run = TextRun {
                        len: s.len(),
                        font: theme::ui_font(),
                        color: p.secondary,
                        background_color: None,
                        underline: None,
                        strikethrough: None,
                    };
                    window
                        .text_system()
                        .shape_line(s, theme::CAPTION, &[run], None)
                };
                let line_h = px(14.0);
                for v in &paint_scale.ticks {
                    let y = plot.bottom() - plot.size.height * paint_scale.at(*v);
                    window.paint_quad(fill(
                        Bounds::new(
                            point(plot.left(), y.floor()),
                            size(plot.size.width, px(1.0)),
                        ),
                        p.border,
                    ));
                    let l = label(graph::short(*v).into(), window);
                    let at = point(plot.left() - px(8.0) - l.width(), y - line_h / 2.0);
                    let _ = l.paint(at, line_h, TextAlign::Left, None, window, cx);
                }
                for (x, s) in marks {
                    let l = label(s, window);
                    let x = plot.left() + plot.size.width * x;
                    let most = plot.right() + px(PLOT_RIGHT - 4.0) - l.width();
                    let at = point((x - l.width() / 2.0).min(most), plot.bottom() + px(6.0));
                    let _ = l.paint(at, line_h, TextAlign::Left, None, window, cx);
                }
                if let Some((a, b)) = band {
                    let x = |f: f32| plot.left() + plot.size.width * f;
                    window.paint_quad(fill(
                        Bounds::from_corners(
                            point(x(a.min(b)), plot.top()),
                            point(x(a.max(b)), plot.bottom()),
                        ),
                        p.hex_hover,
                    ));
                }
                if let Some(x) = hover_x {
                    let x = plot.left() + plot.size.width * x;
                    window.paint_quad(fill(
                        Bounds::new(
                            point(x.floor(), plot.top()),
                            size(px(1.0), plot.size.height),
                        ),
                        p.border_strong,
                    ));
                }
                let mask = ContentMask {
                    bounds: Bounds::from_corners(
                        point(plot.left(), plot.top() - px(2.0)),
                        point(plot.right(), plot.bottom() + px(2.0)),
                    ),
                };
                window.with_content_mask(Some(mask), |window| {
                    // The first line is on top.
                    for (color, pieces) in lines.iter().rev() {
                        for piece in pieces {
                            let at = |(x, v): (f32, f64)| {
                                point(
                                    plot.left() + plot.size.width * x,
                                    plot.bottom() - plot.size.height * paint_scale.at(v),
                                )
                            };
                            if let [one] = piece[..] {
                                let r = px(3.0);
                                let b = Bounds::new(at(one) - point(r, r), size(r * 2.0, r * 2.0));
                                window.paint_quad(fill(b, *color).corner_radii(r));
                                continue;
                            }
                            let mut path = PathBuilder::stroke(px(2.0));
                            path.move_to(at(piece[0]));
                            piece[1..].iter().for_each(|q| path.line_to(at(*q)));
                            if let Ok(path) = path.build() {
                                window.paint_path(path, *color);
                            }
                        }
                    }
                });
            },
        )
        .size_full();

        let tip = hover_x.zip(hover).map(|(x, i)| {
            let time = |i: u32| format!("{:.*}", digits.max(3), f64::from(i) * secs);
            let on_right = x < 0.6;
            let left = f32::from(g.plot.size.width) * x + PLOT_LEFT;
            let rows: Vec<_> = self
                .series()
                .into_iter()
                .map(|(c, name, points)| {
                    let points = points.map(|p| p.points.as_slice()).unwrap_or_default();
                    let v = graph::nearest(points, i, 0).map(|p| p.1).or(gaps);
                    h_flex()
                        .gap_2()
                        .child(div().flex_none().w(px(12.0)).h(px(3.0)).bg(p.series[c]))
                        .child(
                            div()
                                .font(theme::ui_medium())
                                .child(v.map_or("no value".into(), graph::short)),
                        )
                        .child(
                            div()
                                .max_w(px(220.0))
                                .truncate()
                                .text_color(p.secondary)
                                .child(name),
                        )
                })
                .collect();
            let wide = f32::from(g.plot.size.width) + PLOT_LEFT + PLOT_RIGHT;
            v_flex()
                .absolute()
                .top(px(PLOT_TOP + 4.0))
                .map(|d| match on_right {
                    true => d.left(px(left + 12.0)),
                    false => d.right(px(wide - left + 12.0)),
                })
                .p_2()
                .gap_1()
                .rounded(px(theme::tide::radius::MD))
                .bg(p.raised)
                .border_1()
                .border_color(p.border_strong)
                .text_size(LABEL)
                .child(div().text_color(p.secondary).child(format!(
                    "{} to {} s",
                    time(i),
                    time(i + 1)
                )))
                .children(rows)
        });
        div()
            .id("stats-plot")
            .relative()
            .flex_1()
            .min_h_0()
            .w_full()
            .border_t_1()
            .border_color(p.border)
            .cursor(CursorStyle::Crosshair)
            .on_mouse_down(MouseButton::Left, cx.listener(Self::on_graph_down))
            .on_mouse_up(
                MouseButton::Left,
                cx.listener(|this, _, _, cx| this.on_graph_up(cx)),
            )
            .on_mouse_up_out(
                MouseButton::Left,
                cx.listener(|this, _, _, cx| this.on_graph_up(cx)),
            )
            .on_mouse_move(cx.listener(|this, ev, _, cx| this.on_graph_move(ev, cx)))
            .on_scroll(cx.listener(Self::on_wheel))
            .on_hover(cx.listener(|this, over: &bool, _, cx| {
                if !over && this.graph.drag.is_none() {
                    this.graph.at = None;
                    cx.notify();
                }
            }))
            .child(drawing)
            .children(tip)
            .when(self.focus.is_focused(window), |d| d.child(focus_line()))
            .into_any_element()
    }
}

impl Render for StatsView {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let p = palette();
        self.arrange(cx);
        let side = self.sidebar(&p, cx);
        let header = self.header(&p, window, cx);
        // What is there is another filter's: not what it says.
        let old = self.result().is_some_and(|r| r.old);
        let body = match self.page {
            Page::Properties => v_flex()
                .size_full()
                .child(header)
                .child(self.render_properties(&p, cx)),
            Page::Graph => v_flex()
                .size_full()
                .child(header)
                .child(self.graph_bar(&p, window, cx))
                .child(self.render_graph(p, window, cx)),
            _ => {
                let bar = self.page.has_tabs().then(|| self.table_bar(&p, window, cx));
                let focused = self.focus.is_focused(window);
                v_flex().size_full().child(header).children(bar).child(
                    v_flex()
                        .relative()
                        .flex_1()
                        .min_h_0()
                        .w_full()
                        .border_t_1()
                        .border_color(p.border)
                        .when(old, |d| d.opacity(0.5))
                        .child(self.render_table(p, window, cx))
                        .when(focused, |d| d.child(focus_line())),
                )
            }
        };
        h_flex()
            .id("statistics")
            .key_context("Statistics")
            .size_full()
            .items_start()
            .bg(p.surface)
            .capture_key_down(cx.listener(|this, ev: &KeyDownEvent, window, cx| {
                if ev.keystroke.key == "escape" {
                    cx.stop_propagation();
                    // Out of a text field first.
                    if this.focus.is_focused(window) {
                        cx.emit(StatsPaneEvent::Close);
                    } else {
                        window.focus(&this.focus, cx);
                    }
                }
            }))
            .on_action(cx.listener(|this, _: &FindPacket, window, cx| {
                if !matches!(this.page, Page::Properties | Page::Graph) {
                    this.find.update(cx, |i, cx| {
                        i.focus(window, cx);
                        i.select_all(window, cx);
                    });
                }
            }))
            .on_action(cx.listener(|this, _: &CopyFocused, _, cx| this.copy(false, cx)))
            .child(side)
            .child(
                div()
                    .id("stats-body")
                    .track_focus(&self.focus)
                    .flex_1()
                    .min_w_0()
                    .h_full()
                    .on_key_down(cx.listener(|this, ev: &KeyDownEvent, _, cx| this.on_key(ev, cx)))
                    .child(body),
            )
    }
}

#[cfg(test)]
mod tests {
    use super::time_span;

    #[test]
    fn spans_of_time_are_short() {
        assert_eq!(time_span(0), "0 s");
        assert_eq!(time_span(1_500_000_000), "1.5 s");
        assert_eq!(time_span(3_725_000_000_000), "01:02:05 (3725 s)");
        assert_eq!(time_span(90_000_000_000_000), "1 d 01:00:00 (90000 s)");
    }
}
