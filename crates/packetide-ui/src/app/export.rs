//! Export: packets, their text, transferred files, TLS keys and bytes to files, and several
//! captures into one. The engine writes; a file has its name once it is complete.

use gpui_kit::component::scroll::ScrollableElement as _;
use gpui_kit::component::switch::Switch;
use packetide_engine::{Cell, Clock, Export, ExportKind, Packets, Stats, StatsEvent, TextFormat};

use super::decode::picked_row;
use super::*;
use crate::options;
use crate::panes::packet_table::{COLS, OWN, title};

/// Runs of packets, first and last, from 1.
type Runs = Vec<(u32, u32)>;

fn count(runs: &[(u32, u32)]) -> u64 {
    runs.iter().map(|(a, b)| u64::from(b - a) + 1).sum()
}

/// "1-20, 35, 40-": what a person types for packets of a capture that has `total`.
fn parse_numbers(text: &str, total: u32) -> Result<Runs, String> {
    let mut runs = Runs::new();
    for part in text.split([',', ';', ' ']).filter(|p| !p.is_empty()) {
        let number = |t: &str, or: u32| match t.trim() {
            "" => Ok(or),
            t => t
                .parse::<u32>()
                .map_err(|_| format!("{part} is no packet number, nor a range such as 1-20.")),
        };
        let (a, b) = match part.split_once('-') {
            Some(("", "")) => return Err("Enter numbers such as 1-20, 35, 40-.".into()),
            Some((a, b)) => (number(a, 1)?, number(b, total)?),
            None => (number(part, 0)?, number(part, 0)?),
        };
        if a == 0 || b < a {
            return Err(format!("{part} is no range of packets."));
        }
        if a > total {
            return Err(format!(
                "There are only {} packets.",
                thousands(total.into())
            ));
        }
        runs.push((a, b.min(total)));
    }
    if runs.is_empty() {
        return Err("Enter packet numbers, such as 1-20, 35, 40-.".into());
    }
    runs.sort();
    let mut out = Runs::new();
    for (a, b) in runs {
        match out.last_mut() {
            Some(l) if a <= l.1.saturating_add(1) => l.1 = l.1.max(b),
            _ => out.push((a, b)),
        }
    }
    Ok(out)
}

/// What is in both.
fn both(a: &[(u32, u32)], b: &[(u32, u32)]) -> Runs {
    let (mut i, mut k, mut out) = (0, 0, Runs::new());
    while let (Some(x), Some(y)) = (a.get(i), b.get(k)) {
        let (from, to) = (x.0.max(y.0), x.1.min(y.1));
        if from <= to {
            out.push((from, to));
        }
        if x.1 < y.1 { i += 1 } else { k += 1 }
    }
    out
}

/// From the 0-based runs of the list.
fn from_one(runs: Vec<(u64, u64)>) -> Runs {
    let up = |n: u64| u32::try_from(n + 1).unwrap_or(u32::MAX);
    runs.into_iter().map(|(a, b)| (up(a), up(b))).collect()
}

/// The list's columns, as Wireshark names what is in them.
fn columns() -> Vec<(String, String)> {
    const FORMATS: [&str; OWN] = ["%m", "%t", "%Gt", "%s", "%d", "%p", "%L", "%i"];
    let info = OWN - 1;
    let fixed = |i: usize| (COLS[i].0.to_string(), FORMATS[i].to_string());
    let own = options::get().columns.clone().into_iter().enumerate();
    let own = own.map(|(i, c)| (title(OWN + i), format!("%Cus:{}:0:R", c.field)));
    (0..info)
        .map(fixed)
        .chain(own)
        .chain([fixed(info)])
        .collect()
}

fn clock() -> Clock {
    match settings::get().time {
        TimeFormat::DateTime => Clock::Date,
        TimeFormat::TimeOfDay => Clock::Day,
        TimeFormat::UtcDateTime => Clock::UtcDate,
        TimeFormat::UtcTimeOfDay => Clock::UtcDay,
        TimeFormat::Epoch => Clock::Epoch,
        TimeFormat::SinceStart => Clock::SinceStart,
        TimeFormat::SinceCaptured => Clock::SinceCaptured,
        TimeFormat::SinceDisplayed => Clock::SinceDisplayed,
    }
}

/// A name without what a folder can't have.
fn plain_name(name: &str) -> String {
    let bad = |c: char| c.is_control() || "<>:\"/\\|?*".contains(c);
    let name: String = name.chars().map(|c| if bad(c) { '_' } else { c }).collect();
    name.trim().trim_end_matches('.').into()
}

/// The path chosen, with the format's extension if it was given none.
fn with_extension(path: PathBuf, ext: &str) -> PathBuf {
    if path.extension().is_some() || ext.is_empty() {
        return path;
    }
    let mut name = path.clone().into_os_string();
    name.push(format!(".{ext}"));
    let named = PathBuf::from(name);
    // The user was asked about replacing the other name only.
    if named.exists() { path } else { named }
}

fn file_name(p: &Path) -> String {
    p.file_name()
        .unwrap_or_default()
        .to_string_lossy()
        .into_owned()
}

fn packets(n: u64) -> String {
    match n {
        1 => "1 packet".into(),
        n => format!("{} packets", thousands(n)),
    }
}

/// The folder a file dialog opens in: the capture's own.
fn folder(capture: &Path) -> PathBuf {
    let own = capture.parent().filter(|p| p.is_dir());
    own.map(Path::to_path_buf)
        .or_else(std::env::home_dir)
        .unwrap_or_default()
}

/// Runs an export; its events arrive in turn. Dropped, it is stopped.
struct Run {
    d: Arc<Dissection>,
    req: u32,
    _task: Task<()>,
}

impl Drop for Run {
    fn drop(&mut self) {
        self.d.engine.cancel_filter(self.req);
    }
}

// ------------------------------------------------------------------- packets

const PCAPNG: &str = "pcapng, Wireshark's own";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Pick {
    All,
    Shown,
    Selected,
    Marked,
    /// From the first marked one to the last.
    Between,
    Typed,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum What {
    /// A capture file: its format's name, and whether it can be compressed.
    Capture(String, bool),
    Text(TextFormat),
}

struct Format {
    title: String,
    ext: String,
    what: What,
}

/// What each text format is called, and its extension.
fn text_format(f: TextFormat) -> (&'static str, &'static str) {
    match f {
        TextFormat::Plain => ("Plain text", "txt"),
        TextFormat::Csv => ("CSV, for a spreadsheet", "csv"),
        TextFormat::Json => ("JSON", "json"),
        TextFormat::JsonLines => ("JSON lines, for Elasticsearch", "ndjson"),
        TextFormat::Pdml => ("PDML, details as XML", "pdml"),
        TextFormat::Psml => ("PSML, summaries as XML", "psml"),
        TextFormat::CArrays => ("C arrays", "c"),
    }
}

/// The dialog. Everything stays as it was until a file is chosen.
pub(super) struct ExportPackets {
    shell: WeakEntity<Shell>,
    d: Arc<Dissection>,
    capture: PathBuf,
    total: u32,
    shown: Runs,
    selected: Option<u32>,
    marked: Runs,
    filtered: bool,
    pick: Pick,
    typed: Entity<InputState>,
    /// Of what is picked, only what is displayed.
    only_shown: bool,
    formats: Vec<Format>,
    /// Capture formats are still to come.
    asking: bool,
    format: usize,
    gzip: bool,
    needed: bool,
    keys: bool,
    summary: bool,
    details: bool,
    bytes: bool,
    problem: Option<SharedString>,
    /// While it is being written: its name, and the packets gone through.
    writing: Option<(String, u64)>,
    run: Option<Run>,
    _ask: Option<Run>,
    scroll: ScrollHandle,
    /// Enter then exports, rather than going to the first switch.
    focus: FocusHandle,
    _sub: Subscription,
}

/// One of the dialog's switches.
type Set = fn(&mut ExportPackets) -> &mut bool;

impl ExportPackets {
    fn chosen(&self) -> &What {
        &self.formats[self.format].what
    }

    /// The packets there are to pick, before `only_shown`.
    fn runs(&self, pick: Pick, cx: &App) -> Result<Runs, String> {
        Ok(match pick {
            Pick::All => vec![(1, self.total)],
            Pick::Shown => self.shown.clone(),
            Pick::Selected => self.selected.map(|f| (f, f)).into_iter().collect(),
            Pick::Marked => self.marked.clone(),
            Pick::Between => match (self.marked.first(), self.marked.last()) {
                (Some(a), Some(b)) => vec![(a.0, b.1)],
                _ => Runs::new(),
            },
            Pick::Typed => parse_numbers(&self.typed.read(cx).value(), self.total)?,
        })
    }

    /// `only_shown` changes something: the filter may hide some of what is picked.
    fn can_narrow(&self) -> bool {
        self.filtered && matches!(self.pick, Pick::Marked | Pick::Between | Pick::Typed)
    }

    fn picked(&self, cx: &App) -> Result<Runs, String> {
        let runs = self.runs(self.pick, cx)?;
        let narrow = self.only_shown && self.can_narrow();
        let runs = if narrow {
            both(&runs, &self.shown)
        } else {
            runs
        };
        match runs.is_empty() {
            true => Err("None of these packets are displayed.".into()),
            false => Ok(runs),
        }
    }

    fn ask_formats(&mut self, cx: &mut Context<Self>) {
        let (tx, rx) = async_channel::unbounded::<StatsEvent>();
        let req = self.d.engine.stats(Stats::Formats, false, move |ev| {
            let _ = tx.try_send(ev);
        });
        let task = cx.spawn(async move |this, cx| {
            while let Ok(ev) = rx.recv().await {
                let go_on = this.update(cx, |this, cx| {
                    match ev {
                        StatsEvent::Table(t) => {
                            let text = |c: Option<&Cell>| match c {
                                Some(Cell::Text(t)) => t.clone(),
                                _ => String::new(),
                            };
                            let was = this.chosen().clone();
                            this.formats = t
                                .rows
                                .iter()
                                .map(|r| Format {
                                    title: match r.filter.as_str() {
                                        "pcapng" => PCAPNG.into(),
                                        "pcap" => "pcap, for older programs".into(),
                                        _ => text(r.cells.first()),
                                    },
                                    ext: text(r.cells.get(1)),
                                    what: What::Capture(
                                        r.filter.clone(),
                                        r.cells.get(2) == Some(&Cell::Whole(1)),
                                    ),
                                })
                                .collect();
                            // Those everyone reads come first.
                            this.formats.sort_by_key(|f| match &f.what {
                                What::Capture(n, _) if n == "pcapng" => 0,
                                What::Capture(n, _) if n == "pcap" => 1,
                                _ => 2,
                            });
                            let at = this.formats.iter().position(|f| f.what == was);
                            this.format = at.unwrap_or(0);
                        }
                        StatsEvent::Done { .. } => {
                            this.asking = false;
                            this._ask = None;
                        }
                        _ => {}
                    }
                    cx.notify();
                });
                if go_on.is_err() {
                    break;
                }
            }
        });
        self._ask = Some(Run {
            d: self.d.clone(),
            req,
            _task: task,
        });
    }

    /// What is written, once it is known where to.
    fn order(&self, runs: Runs) -> ExportKind {
        let which = Packets {
            runs,
            ..Default::default()
        };
        match self.chosen() {
            What::Capture(name, can) => ExportKind::Packets {
                which,
                format: name.clone(),
                compress: self.gzip && *can,
                needed: self.needed,
                keys: self.keys && name == "pcapng",
            },
            What::Text(format) => ExportKind::Text {
                which,
                format: *format,
                summary: self.summary,
                details: self.details,
                bytes: self.bytes,
                time: clock(),
                columns: columns(),
            },
        }
    }

    fn submit(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.writing.is_some() {
            return;
        }
        let plain = self.chosen() == &What::Text(TextFormat::Plain);
        let runs = match self.picked(cx) {
            _ if plain && !(self.summary || self.details || self.bytes) => {
                Err("Choose what to write of each packet.".into())
            }
            r => r,
        };
        let runs = match runs {
            Ok(r) => r,
            Err(e) => {
                self.problem = Some(e.into());
                return cx.notify();
            }
        };
        self.problem = None;
        let what = self.order(runs);
        let gz = matches!(&what, ExportKind::Packets { compress: true, .. });
        let mut ext = self.formats[self.format].ext.clone();
        if gz {
            ext += ".gz";
        }
        let stem = file_name(&self.capture);
        let stem = stem.split('.').find(|s| !s.is_empty()).unwrap_or("packets");
        let name = format!("{stem}-export.{ext}");
        let rx = cx.prompt_for_new_path(&folder(&self.capture), Some(&name));
        cx.spawn_in(window, async move |this, cx| {
            let Ok(Ok(Some(to))) = rx.await else { return };
            let to = with_extension(to, &ext);
            let _ = this.update_in(cx, |this, window, cx| this.write(to, what, window, cx));
        })
        .detach();
    }

    fn write(
        &mut self,
        to: PathBuf,
        what: ExportKind,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let (tx, rx) = async_channel::unbounded::<StatsEvent>();
        let export = Export {
            path: to.to_string_lossy().into_owned(),
            what,
        };
        let req = self.d.engine.export(export, move |ev| {
            let _ = tx.try_send(ev);
        });
        let name = file_name(&to);
        self.writing = Some((name.clone(), 0));
        let task = cx.spawn_in(window, async move |this, cx| {
            while let Ok(ev) = rx.recv().await {
                let go_on = this.update_in(cx, |this, window, cx| {
                    cx.notify();
                    match ev {
                        StatsEvent::Progress { scanned_to } => {
                            if let Some(w) = &mut this.writing {
                                w.1 = scanned_to;
                            }
                        }
                        StatsEvent::Done {
                            matched,
                            error,
                            cancelled,
                            ..
                        } => {
                            this.writing = None;
                            if let Some(e) = error {
                                this.problem = Some(e.into());
                            } else if !cancelled {
                                this.done(&name, matched, window, cx);
                            }
                        }
                        _ => {}
                    }
                });
                if go_on.is_err() {
                    break;
                }
            }
        });
        self.run = Some(Run {
            d: self.d.clone(),
            req,
            _task: task,
        });
        cx.notify();
    }

    fn done(&mut self, name: &str, n: u64, window: &mut Window, cx: &mut Context<Self>) {
        let says = format!("Exported {} to {name}", packets(n));
        let shell = self.shell.clone();
        window.defer(cx, move |window, cx| {
            window.close_dialog(cx);
            window.push_notification(Notification::success(says), cx);
            let _ = shell.update(cx, |s, cx| {
                window.focus(&s.table.read(cx).focus.clone(), cx)
            });
        });
    }

    fn picks(&self, cx: &mut Context<Self>) -> Vec<AnyElement> {
        let p = palette();
        let all = [
            (Pick::All, "All packets"),
            (Pick::Shown, "Displayed packets"),
            (Pick::Selected, "Selected packet"),
            (Pick::Marked, "Marked packets"),
            (Pick::Between, "From the first marked packet to the last"),
            (Pick::Typed, "Packet numbers"),
        ];
        let row = |(i, (pick, says)): (usize, (Pick, &'static str))| {
            let runs = self.runs(pick, cx);
            let n = runs.as_ref().map_or(0, |r| count(r));
            let off = pick != Pick::Typed && n == 0;
            let on = self.pick == pick;
            let number = match pick {
                Pick::Selected if !off => self
                    .selected
                    .map(|f| format!("No. {}", thousands(f.into()))),
                Pick::Typed if n == 0 => None,
                _ if off => Some("none".into()),
                _ => Some(thousands(n)),
            };
            picked_row(("export-pick", i), on, &p)
                .child(div().flex_none().child(says))
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .when(pick == Pick::Typed && on, |d| {
                            d.child(Input::new(&self.typed).xsmall().font(theme::data_font()))
                        }),
                )
                .children(number.map(|n| div().text_color(p.secondary).child(n)))
                .when(off, |d| d.opacity(0.5).cursor_default())
                .when(!off, |d| {
                    d.on_click(cx.listener(move |this, _, window, cx| {
                        if this.pick == pick {
                            return;
                        }
                        this.pick = pick;
                        this.problem = None;
                        if pick == Pick::Typed {
                            this.typed.update(cx, |i, cx| i.focus(window, cx));
                        }
                        cx.notify();
                    }))
                })
                .into_any_element()
        };
        all.into_iter().enumerate().map(row).collect()
    }

    fn format_rows(&self, cx: &mut Context<Self>) -> Vec<AnyElement> {
        let p = palette();
        let row = |(i, f): (usize, &Format)| {
            let ext = match f.ext.as_str() {
                "" => String::new(),
                e => format!(".{e}"),
            };
            picked_row(("export-format", i), i == self.format, &p)
                .child(div().flex_1().min_w_0().truncate().child(f.title.clone()))
                .child(
                    div()
                        .text_size(LABEL)
                        .text_color(p.secondary)
                        .font(theme::data_font())
                        .child(ext),
                )
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.format = i;
                    this.problem = None;
                    cx.notify();
                }))
                .into_any_element()
        };
        self.formats.iter().enumerate().map(row).collect()
    }

    fn switch(
        &self,
        id: &'static str,
        says: &'static str,
        on: bool,
        cx: &mut Context<Self>,
        set: Set,
    ) -> AnyElement {
        h_flex()
            .h(px(26.0))
            .gap_2()
            .child(Switch::new(id).small().checked(on).on_change(cx.listener(
                move |this, on: &bool, _, cx| {
                    *set(this) = *on;
                    this.problem = None;
                    cx.notify();
                },
            )))
            .child(says)
            .into_any_element()
    }

    /// What can be chosen for this format.
    fn choices(&self, cx: &mut Context<Self>) -> Vec<AnyElement> {
        let mut out = Vec::new();
        match self.chosen() {
            What::Capture(name, gz) => {
                if self.pick != Pick::All {
                    let says = "Include the other parts of split messages";
                    let set: Set = |s| &mut s.needed;
                    out.push(self.switch("export-needed", says, self.needed, cx, set));
                }
                if *gz {
                    let says = "Compress with gzip";
                    let set: Set = |s| &mut s.gzip;
                    out.push(self.switch("export-gzip", says, self.gzip, cx, set));
                }
                if name == "pcapng" {
                    let says = "Include the TLS keys in use, so others can decrypt it";
                    let set: Set = |s| &mut s.keys;
                    out.push(self.switch("export-keys", says, self.keys, cx, set));
                }
            }
            What::Text(TextFormat::Plain) => {
                let set: Set = |s| &mut s.summary;
                out.push(self.switch("export-summary", "Summary line", self.summary, cx, set));
                let set: Set = |s| &mut s.details;
                out.push(self.switch("export-details", "Packet details", self.details, cx, set));
                let set: Set = |s| &mut s.bytes;
                out.push(self.switch("export-bytes", "Packet bytes", self.bytes, cx, set));
            }
            What::Text(TextFormat::Json | TextFormat::JsonLines) => {
                let set: Set = |s| &mut s.bytes;
                out.push(self.switch("export-bytes", "Packet bytes", self.bytes, cx, set));
            }
            What::Text(_) => {}
        }
        out
    }
}

impl Render for ExportPackets {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let p = palette();
        let list = |rows: Vec<AnyElement>| {
            v_flex()
                .border_1()
                .border_color(p.border)
                .bg(p.surface)
                .children(rows)
        };
        let (picks, formats) = (self.picks(cx), self.format_rows(cx));
        let narrow = self.can_narrow().then(|| {
            let set: Set = |s| &mut s.only_shown;
            self.switch(
                "export-narrow",
                "Only those displayed",
                self.only_shown,
                cx,
                set,
            )
        });
        let choices = self.choices(cx);
        let status = match (&self.writing, &self.problem) {
            (Some((name, at)), _) => {
                let part = (*at as f32 / self.total.max(1) as f32).min(1.0);
                let says = match (*at, self.d.is_busy()) {
                    (0, true) => format!("{name} is written once every packet has been read…"),
                    _ => format!("Writing {name}… {:.0}%", part * 100.0),
                };
                let bar = div()
                    .h(px(2.0))
                    .w_full()
                    .bg(p.border)
                    .child(div().h_full().w(relative(part)).bg(p.accent));
                let says = div().text_color(p.secondary).child(says);
                Some(v_flex().gap_1().child(says).child(bar))
            }
            (None, Some(e)) => Some(v_flex().text_color(p.danger).child(e.clone())),
            _ => None,
        };
        v_flex()
            .track_focus(&self.focus)
            .gap_2()
            .child(
                v_flex()
                    .gap_2()
                    .when(self.writing.is_some(), |d| d.opacity(0.5))
                    .child("Packets")
                    .child(list(picks))
                    .children(narrow)
                    .child(h_flex().mt_2().justify_between().child("Format").when(
                        self.asking,
                        |d| {
                            d.child(
                                div()
                                    .text_size(LABEL)
                                    .text_color(p.secondary)
                                    .child("Looking for more formats…"),
                            )
                        },
                    ))
                    .child(
                        div()
                            .relative()
                            .border_1()
                            .border_color(p.border)
                            .bg(p.surface)
                            .child(
                                v_flex()
                                    .id("export-formats")
                                    .max_h(px(170.0))
                                    .overflow_y_scroll()
                                    .track_scroll(&self.scroll)
                                    .children(formats),
                            )
                            .vertical_scrollbar(&self.scroll),
                    )
                    .child(v_flex().children(choices)),
            )
            .children(status)
    }
}

// --------------------------------------------------------------------- merge

/// Captures to put together.
struct Merge {
    shell: WeakEntity<Shell>,
    files: Vec<PathBuf>,
    append: bool,
    problem: Option<SharedString>,
    running: bool,
    focus: FocusHandle,
}

impl Merge {
    fn add(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let rx = cx.prompt_for_paths(PathPromptOptions {
            files: true,
            directories: false,
            multiple: true,
            prompt: Some("Add captures".into()),
        });
        cx.spawn_in(window, async move |this, cx| {
            if let Ok(Ok(Some(paths))) = rx.await {
                let _ = this.update(cx, |this, cx| {
                    this.files.extend(paths);
                    this.problem = None;
                    cx.notify();
                });
            }
        })
        .detach();
    }

    fn submit(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.running {
            return;
        }
        if self.files.len() < 2 {
            self.problem = Some("Add another capture first.".into());
            return cx.notify();
        }
        let dir = folder(&self.files[0]);
        let rx = cx.prompt_for_new_path(&dir, Some("merged.pcapng"));
        cx.spawn_in(window, async move |this, cx| {
            let Ok(Ok(Some(to))) = rx.await else { return };
            let to = with_extension(to, "pcapng");
            let job = this.update(cx, |this, cx| {
                (this.running, this.problem) = (true, None);
                cx.notify();
                (this.files.clone(), this.append)
            });
            let Ok((files, append)) = job else { return };
            let path = to.clone();
            let r = cx
                .background_spawn(async move {
                    let worker = crate::dissect::worker()?;
                    packetide_engine::merge(&worker, &to, &files, append).map_err(|e| e.to_string())
                })
                .await;
            let _ = this.update_in(cx, |this, window, cx| {
                this.running = false;
                cx.notify();
                if let Err(e) = r {
                    this.problem = Some(e.into());
                    return;
                }
                let shell = this.shell.clone();
                window.defer(cx, move |window, cx| {
                    window.close_dialog(cx);
                    let _ = shell.update(cx, |s, cx| s.open_path(path, window, cx));
                });
            });
        })
        .detach();
    }
}

impl Render for Merge {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let p = palette();
        let row = |(i, f): (usize, &PathBuf)| {
            h_flex()
                .h(px(30.0))
                .px_3()
                .gap_3()
                .child(div().flex_none().child(file_name(f)))
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .truncate()
                        .text_size(LABEL)
                        .text_color(p.secondary)
                        .child(f.parent().unwrap_or(f).display().to_string()),
                )
                .child(
                    Button::new(("merge-remove", i))
                        .ghost()
                        .small()
                        .label("Remove")
                        .on_click(cx.listener(move |this, _, _, cx| {
                            if i < this.files.len() {
                                this.files.remove(i);
                            }
                            this.problem = None;
                            cx.notify();
                        })),
                )
        };
        let rows: Vec<_> = self.files.iter().enumerate().map(row).collect();
        let order = [("By time", false), ("One file after the other", true)];
        let order = order.into_iter().enumerate().map(|(i, (says, append))| {
            picked_row(("merge-order", i), self.append == append, &p)
                .child(says)
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.append = append;
                    cx.notify();
                }))
        });
        let order: Vec<_> = order.collect();
        let list = || v_flex().border_1().border_color(p.border).bg(p.surface);
        let none = self.files.is_empty();
        v_flex()
            .track_focus(&self.focus)
            .gap_2()
            .child("Captures")
            .child(
                list()
                    .id("merge-files")
                    .max_h(px(180.0))
                    .overflow_y_scroll()
                    .when(none, |d| {
                        let none = div().px_3().py_2().text_color(p.secondary);
                        d.child(none.child("Add the captures to merge."))
                    })
                    .children(rows),
            )
            .child(
                h_flex().debug_selector(|| "merge-add".into()).child(
                    Button::new("merge-add")
                        .outline()
                        .small()
                        .label("Add captures…")
                        .on_click(cx.listener(|this, _, window, cx| this.add(window, cx))),
                ),
            )
            .child(div().mt_2().child("Order of the packets"))
            .child(list().children(order))
            .when(self.running, |d| {
                d.child(div().text_color(p.secondary).child("Merging…"))
            })
            .children(
                self.problem
                    .clone()
                    .map(|t| div().text_color(p.danger).child(t)),
            )
    }
}

// ------------------------------------------------------------------- actions

impl Shell {
    /// The analyzed capture, or why nothing can be exported from it now.
    fn exportable(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Option<(Arc<Capture>, Arc<Dissection>)> {
        let c = self.capture.clone()?;
        let why = if self.capturing() {
            "Stop the capture first."
        } else if let Some(d) = c.dissection() {
            return Some((c, d));
        } else {
            "The dissection engine isn't running."
        };
        window.push_notification(Notification::info(why), cx);
        None
    }

    /// `text`: rather to a text file.
    pub(super) fn act_export(&mut self, text: bool, window: &mut Window, cx: &mut Context<Self>) {
        let Some((c, d)) = self.exportable(window, cx) else {
            return;
        };
        if self.job.as_ref().is_some_and(|j| !j.quiet) {
            let n = "The filter is still running. Export once it is done.";
            return window.push_notification(Notification::info(n), cx);
        }
        let total = u32::try_from(c.frame_count()).unwrap_or(u32::MAX);
        if total == 0 {
            let n = "This capture has no packets.";
            return window.push_notification(Notification::info(n), cx);
        }
        let (shown, filtered, selected, marked) = {
            let s = self.table.read(cx).state.borrow();
            let shown = from_one(s.shown_runs());
            let selected = s.selected.map(|f| from_one(vec![(f, f)])[0].0);
            (shown, s.rows.is_some(), selected, from_one(s.marked.runs()))
        };
        let shell = cx.weak_entity();
        let view = cx.new(|cx| {
            let typed = cx.new(|cx| InputState::new(window, cx).placeholder("1-20, 35, 40-"));
            let sub = cx.subscribe(
                &typed,
                |this: &mut ExportPackets, _, ev: &InputEvent, cx| {
                    if let InputEvent::Change = ev {
                        this.problem = None;
                        cx.notify();
                    }
                },
            );
            let pcapng = Format {
                title: PCAPNG.into(),
                ext: "pcapng".into(),
                what: What::Capture("pcapng".into(), true),
            };
            let texts = TextFormat::ALL.map(|f| Format {
                title: text_format(f).0.into(),
                ext: text_format(f).1.into(),
                what: What::Text(f),
            });
            let mut v = ExportPackets {
                shell,
                d,
                capture: c.path.clone(),
                total,
                pick: match filtered && !shown.is_empty() {
                    true => Pick::Shown,
                    false => Pick::All,
                },
                shown,
                selected,
                marked,
                filtered,
                typed,
                only_shown: false,
                formats: if text { texts.into() } else { vec![pcapng] },
                asking: !text,
                format: 0,
                gzip: false,
                needed: true,
                keys: false,
                summary: true,
                details: true,
                bytes: false,
                problem: None,
                writing: None,
                run: None,
                _ask: None,
                scroll: ScrollHandle::new(),
                focus: cx.focus_handle(),
                _sub: sub,
            };
            if !text {
                v.ask_formats(cx);
            }
            v
        });
        let focus = view.read(cx).focus.clone();
        window.open_dialog(cx, move |dialog, _, cx| {
            let (enter, go) = (view.clone(), view.clone());
            let busy = view.read(cx).writing.is_some();
            let title = if text {
                "Export as text"
            } else {
                "Export packets"
            };
            tide_dialog(dialog, title)
                .w(px(540.0))
                .on_ok(move |_, window, cx| {
                    enter.update(cx, |v, cx| v.submit(window, cx));
                    false
                })
                .child(view.clone())
                .footer(
                    dialog_buttons().child(cancel_button()).child(
                        Button::new("export")
                            .label("Export…")
                            .primary()
                            .disabled(busy)
                            .on_click(move |_, window, cx| {
                                go.update(cx, |v, cx| v.submit(window, cx))
                            }),
                    ),
                )
        });
        window.focus(&focus, cx);
    }

    /// Lets the engine write `what` to a path chosen by the user, and says how it went.
    pub(super) fn export_to(
        &mut self,
        to: PathBuf,
        what: ExportKind,
        says: impl FnOnce(u64) -> String + 'static,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some((_, d)) = self.exportable(window, cx) else {
            return;
        };
        let (tx, rx) = async_channel::unbounded();
        let path = to.to_string_lossy().into_owned();
        d.engine.export(Export { path, what }, move |ev| {
            if let StatsEvent::Done { matched, error, .. } = ev {
                let _ = tx.try_send((matched, error));
            }
        });
        cx.spawn_in(window, async move |_, cx| {
            let Ok((n, error)) = rx.recv().await else {
                return;
            };
            let _ = cx.update(|window, cx| {
                let n = match error {
                    None => Notification::success(says(n)),
                    Some(e) => Notification::error(e),
                };
                window.push_notification(n, cx);
            });
        })
        .detach();
    }

    pub(super) fn act_export_keys(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some((c, _)) = self.exportable(window, cx) else {
            return;
        };
        let rx = cx.prompt_for_new_path(&folder(&c.path), Some("tls-keys.log"));
        cx.spawn_in(window, async move |this, cx| {
            let Ok(Ok(Some(to))) = rx.await else { return };
            let name = file_name(&to);
            let says = move |n: u64| match n {
                1 => format!("Exported 1 TLS key to {name}"),
                n => format!("Exported {} TLS keys to {name}", thousands(n)),
            };
            let _ = this.update_in(cx, |this, window, cx| {
                this.export_to(to, ExportKind::Keys, says, window, cx)
            });
        })
        .detach();
    }

    /// Saves objects by their rows in the list: one under a name of the user's, more of them
    /// into a folder.
    pub(super) fn save_objects(
        &mut self,
        displayed: bool,
        rows: Vec<u32>,
        name: Option<String>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some((c, _)) = self.exportable(window, cx) else {
            return;
        };
        let dir = folder(&c.path);
        let folder = name.is_none();
        let rx = name.map(|n| {
            // A web address's path can come with its query.
            let n = n.rsplit('/').next().unwrap_or_default();
            let n = plain_name(n.split('?').next().unwrap_or_default());
            let n = if n.is_empty() { "object".into() } else { n };
            cx.prompt_for_new_path(&dir, Some(&n))
        });
        let many = folder.then(|| {
            cx.prompt_for_paths(PathPromptOptions {
                files: false,
                directories: true,
                multiple: false,
                prompt: Some("Save here".into()),
            })
        });
        cx.spawn_in(window, async move |this, cx| {
            let to = match (rx, many) {
                (Some(rx), _) => rx.await.ok().and_then(Result::ok).flatten(),
                (_, Some(rx)) => {
                    let paths = rx.await.ok().and_then(Result::ok).flatten();
                    paths.and_then(|p| p.into_iter().next())
                }
                _ => None,
            };
            let Some(to) = to else { return };
            let name = file_name(&to);
            let says = move |n: u64| match (folder, n) {
                (false, _) => format!("Saved {name}"),
                (_, 1) => format!("Saved 1 file in {name}"),
                (_, n) => format!("Saved {} files in {name}", thousands(n)),
            };
            let what = ExportKind::Objects {
                displayed,
                rows,
                folder,
            };
            let _ = this.update_in(cx, |this, window, cx| {
                this.export_to(to, what, says, window, cx)
            });
        })
        .detach();
    }

    /// The bytes of the selected field, or all that the pane shows.
    pub(super) fn act_export_bytes(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let (Some(c), Some((data, field))) = (self.capture.clone(), self.hex.read(cx).to_copy())
        else {
            let n = "Select a packet first.";
            return window.push_notification(Notification::info(n), cx);
        };
        let range = field.unwrap_or(0..data.len());
        let rx = cx.prompt_for_new_path(&folder(&c.path), Some("bytes.bin"));
        cx.spawn_in(window, async move |_, cx| {
            let Ok(Ok(Some(to))) = rx.await else { return };
            let (name, n) = (file_name(&to), range.len() as u64);
            let r = cx
                .background_spawn(async move { std::fs::write(&to, &data[range]) })
                .await;
            let _ = cx.update(|window, cx| {
                let n = match r {
                    Ok(()) => {
                        let s = if n == 1 { "" } else { "s" };
                        let says = format!("Exported {} byte{s} to {name}", thousands(n));
                        Notification::success(says)
                    }
                    Err(e) => Notification::error(format!("{name} couldn't be written: {e}")),
                };
                window.push_notification(n, cx);
            });
        })
        .detach();
    }

    pub(super) fn act_merge(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let open = self.capture.as_ref().filter(|_| !self.capturing());
        let files: Vec<_> = open.map(|c| c.path.clone()).into_iter().collect();
        let shell = cx.weak_entity();
        let view = cx.new(|cx| Merge {
            focus: cx.focus_handle(),
            shell,
            files,
            append: false,
            problem: None,
            running: false,
        });
        let focus = view.read(cx).focus.clone();
        window.open_dialog(cx, move |dialog, _, cx| {
            let (enter, go) = (view.clone(), view.clone());
            let busy = view.read(cx).running;
            tide_dialog(dialog, "Merge captures")
                .w(px(540.0))
                .on_ok(move |_, window, cx| {
                    enter.update(cx, |v, cx| v.submit(window, cx));
                    false
                })
                .child(view.clone())
                .footer(
                    dialog_buttons().child(cancel_button()).child(
                        Button::new("merge")
                            .label("Merge…")
                            .primary()
                            .disabled(busy)
                            .on_click(move |_, window, cx| {
                                go.update(cx, |v, cx| v.submit(window, cx))
                            }),
                    ),
                )
        });
        window.focus(&focus, cx);
    }
}

#[cfg(test)]
mod tests {
    use super::{both, count, parse_numbers, plain_name, with_extension};
    use std::path::PathBuf;

    #[test]
    fn packet_numbers_are_read() {
        let runs = |t| parse_numbers(t, 50);
        assert_eq!(
            runs("1-20, 35 , 40-"),
            Ok(vec![(1, 20), (35, 35), (40, 50)])
        );
        assert_eq!(runs("9 3-4;4-6 7 -2"), Ok(vec![(1, 7), (9, 9)]));
        assert_eq!(runs("45-900"), Ok(vec![(45, 50)]));
        for bad in ["", " , ", "x", "0", "5-3", "-", "51", "1-x", "99999999999"] {
            assert!(runs(bad).is_err(), "{bad}");
        }
        assert_eq!(count(&[(1, 7), (9, 9)]), 8);
    }

    #[test]
    fn what_is_in_both() {
        let a = [(1, 5), (10, 20), (30, 30)];
        let b = [(4, 12), (15, 16), (20, 40)];
        let c = vec![(4, 5), (10, 12), (15, 16), (20, 20), (30, 30)];
        assert_eq!(both(&a, &b), c);
        assert_eq!(both(&b, &a), c);
        assert!(both(&a, &[]).is_empty());
    }

    #[test]
    fn names_fit_a_folder() {
        assert_eq!(plain_name(" a/b:c?.txt. "), "a_b_c_.txt");
        let p = |s: &str| PathBuf::from(s);
        assert_eq!(with_extension(p("/no/a"), "json"), p("/no/a.json"));
        assert_eq!(with_extension(p("/no/a.txt"), "json"), p("/no/a.txt"));
    }
}
