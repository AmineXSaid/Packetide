//! Wireshark's preferences: what the user sets here goes over what their Wireshark profile
//! says, which stays as it is.

use gpui_kit::component::menu::{DropdownMenu as _, PopupMenuItem};
use gpui_kit::component::scroll::ScrollableElement as _;
use gpui_kit::component::switch::Switch;
use packetide_engine::{Choice, Pref, PrefColumn, PrefKind, Prefs};

use super::decode::picked_row;
use super::*;
use crate::options::{self, Cell, Options, Source};

/// What people look for most, by the start of the names. Before Wireshark's own modules.
const GROUPS: [(&str, &[&str]); 2] = [
    (
        "Decryption keys",
        &[
            "tls.keylog_file",
            "uat:ssl_keys",
            "tls.psk",
            "uat:esp_sa",
            "esp.enable_encryption_decode",
            "esp.enable_authentication_check",
            "uat:ikev",
            "uat:psk_config_data",
            "uat:mka_ckn_info",
            "uat:dtlsdecrypttablefile",
            "dtls.psk",
            "ssh.keylog_file",
            "uat:wg_keys",
            "wg.keylog_file",
            "wlan.enable_decryption",
            "uat:80211_keys",
        ],
    ),
    (
        "Vehicle networks",
        &[
            "uat:DoIP_",
            "uat:SOMEIP_",
            "uat:UDS_",
            "uat:HSFZ_",
            "uat:CAN_",
            "uat:LIN_",
            "uat:FR_",
            "uat:ISO15765_",
            "uat:PDU_Transport_",
            "uat:Signal_PDU_",
            "uat:AUTOSAR_IPDUM_",
            "uat:NM_",
            "uat:TECMP_",
            "uat:ASAM_CMP_",
            "uat:XCP_",
        ],
    ),
];

/// Rows of the profile shown of one table.
const PROFILE_ROWS: usize = 6;

/// A page of the dialog.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Page {
    Group(usize),
    Module(usize),
}

/// One cell of the row being edited.
enum Edited {
    Text(Entity<InputState>),
    Choice(String),
}

/// The row being edited: the one at `row`, or a new one.
struct Editing {
    table: String,
    row: Option<usize>,
    cells: Vec<Edited>,
}

pub(super) struct Preferences {
    shell: WeakEntity<Shell>,
    worker: Option<PathBuf>,
    /// With the values of the profile alone.
    prefs: Result<Prefs, SharedString>,
    loading: bool,
    draft: Options,
    /// What of the draft Wireshark can't use, and why.
    refused: Vec<(Source, String)>,
    page: Page,
    /// The pages listed.
    pages: Vec<Page>,
    search: Entity<InputState>,
    inputs: HashMap<String, (Entity<InputState>, Subscription)>,
    /// Files chosen that aren't there, by the preference's name.
    missing: HashSet<String>,
    editing: Option<Editing>,
    applying: bool,
    scroll: ScrollHandle,
    list: UniformListScrollHandle,
    _sub: Subscription,
}

/// Which pages have `text`, and all of them without one: those named so first.
fn pages(prefs: &Prefs, text: &str) -> Vec<Page> {
    let text = text.trim().to_lowercase();
    let mut out: Vec<(u8, String, Page)> = Vec::new();
    for (i, m) in prefs.modules.iter().enumerate() {
        if m.prefs.is_empty() {
            continue;
        }
        let title = m.title.to_lowercase();
        let rank = if text.is_empty() {
            // Those about no single protocol first.
            u8::from(!m.under.is_empty())
        } else if title == text || m.name == text {
            0
        } else if title.starts_with(&text) {
            1
        } else if title.contains(&text) || m.name.to_lowercase().contains(&text) {
            2
        } else if m.prefs.iter().any(|p| has(p, &text)) {
            3
        } else {
            continue;
        };
        out.push((rank, title, Page::Module(i)));
    }
    out.sort_by(|a, b| (a.0, &a.1).cmp(&(b.0, &b.1)));
    let groups = (0..GROUPS.len())
        .filter(|i| text.is_empty() || GROUPS[*i].0.to_lowercase().contains(&text));
    groups
        .map(Page::Group)
        .chain(out.into_iter().map(|(_, _, p)| p))
        .collect()
}

/// `text` (in small letters) is in the preference's names or its explanation.
fn has(p: &Pref, text: &str) -> bool {
    [&p.title, &p.name, &p.about]
        .iter()
        .any(|t| t.to_lowercase().contains(text))
}

/// The preferences on `page`, by their module and place.
fn on_page(prefs: &Prefs, page: Page) -> Vec<(usize, usize)> {
    match page {
        Page::Module(m) => {
            let n = prefs.modules.get(m).map_or(0, |m| m.prefs.len());
            (0..n).map(|i| (m, i)).collect()
        }
        Page::Group(g) => {
            let all = prefs.modules.iter().enumerate();
            let all: Vec<_> = all
                .flat_map(|(m, x)| x.prefs.iter().enumerate().map(move |(i, p)| (m, i, p)))
                .collect();
            let start = |s: &&str| {
                let s = s.to_string();
                all.iter()
                    .filter(move |(_, _, p)| p.name.starts_with(&s))
                    .map(|(m, i, _)| (*m, *i))
            };
            GROUPS[g].1.iter().flat_map(start).collect()
        }
    }
}

/// The preference's values to choose from, for one that has some.
fn choices(kind: PrefKind, all: &[Choice]) -> Vec<Choice> {
    if kind != PrefKind::Bool {
        return all.to_vec();
    }
    let yes_no = [("TRUE", "Yes"), ("FALSE", "No")];
    let c = yes_no.map(|(value, label)| Choice {
        value: value.into(),
        label: label.into(),
    });
    c.to_vec()
}

/// A button with the value chosen, that opens the others.
fn choice_button(
    id: SharedString,
    all: Vec<Choice>,
    value: String,
    cx: &mut Context<Preferences>,
    set: impl Fn(&mut Preferences, String, &mut Context<Preferences>) + 'static,
) -> AnyElement {
    let label = all.iter().find(|c| c.value == value);
    let label = label.map_or_else(|| value.clone(), |c| c.label.clone());
    let view = cx.weak_entity();
    let set = std::rc::Rc::new(set);
    Button::new(id)
        .small()
        .outline()
        .label(if label.is_empty() {
            "Choose…".into()
        } else {
            label
        })
        .dropdown_caret(true)
        .dropdown_menu(move |m, _, _| {
            all.iter()
                .fold(m.scrollable(true).max_h(px(320.0)), |m, c| {
                    let (view, set, v) = (view.clone(), set.clone(), c.value.clone());
                    m.item(
                        PopupMenuItem::new(c.label.clone())
                            .checked(c.value == value)
                            .on_click(move |_, _, cx| {
                                let _ = view.update(cx, |this, cx| {
                                    set(this, v.clone(), cx);
                                    cx.notify();
                                });
                            }),
                    )
                })
        })
        .into_any_element()
}

/// Asks for a file or folder for `input`.
fn browse(
    folder: bool,
    input: Entity<InputState>,
    window: &mut Window,
    cx: &mut Context<Preferences>,
) {
    let rx = cx.prompt_for_paths(PathPromptOptions {
        files: !folder,
        directories: folder,
        multiple: false,
        prompt: Some("Choose".into()),
    });
    cx.spawn_in(window, async move |_, cx| {
        if let Ok(Ok(Some(paths))) = rx.await
            && let Some(p) = paths.into_iter().next()
        {
            let text = p.display().to_string();
            let _ = input.update_in(cx, |i, window, cx| i.set_value(text, window, cx));
        }
    })
    .detach();
}

fn is_path(kind: PrefKind) -> bool {
    matches!(kind, PrefKind::File | PrefKind::Folder)
}

impl Preferences {
    fn new(shell: WeakEntity<Shell>, window: &mut Window, cx: &mut Context<Self>) -> Self {
        let search = cx.new(|cx| InputState::new(window, cx).placeholder("Find a preference"));
        let sub = cx.subscribe(&search, |this, _, ev: &InputEvent, cx| {
            if let InputEvent::Change = ev {
                this.find(cx);
            }
        });
        Self {
            shell,
            worker: packetide_engine::find_worker(),
            prefs: Ok(Prefs::default()),
            loading: true,
            draft: (*options::get()).clone(),
            refused: Vec::new(),
            page: Page::Group(0),
            pages: Vec::new(),
            search,
            inputs: HashMap::new(),
            missing: HashSet::new(),
            editing: None,
            applying: false,
            scroll: ScrollHandle::new(),
            list: UniformListScrollHandle::new(),
            _sub: sub,
        }
    }

    /// Reads the profile's preferences, and which of the user's options can't be used.
    fn load(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(worker) = self.worker.clone() else {
            self.loading = false;
            self.prefs = Err("The dissection engine isn't installed.".into());
            return;
        };
        let named = self.draft.named();
        cx.spawn_in(window, async move |this, cx| {
            let r = cx
                .background_spawn(async move {
                    let prefs = packetide_engine::preferences(&worker, &[])?;
                    let refused = check(&worker, named)?;
                    Ok::<_, std::io::Error>((prefs, refused))
                })
                .await;
            let _ = this.update_in(cx, |this, window, cx| {
                this.loading = false;
                this.search.update(cx, |i, cx| i.focus(window, cx));
                match r {
                    Ok((prefs, refused)) => (this.prefs, this.refused) = (Ok(prefs), refused),
                    Err(e) => this.prefs = Err(format!("Couldn't read them: {e}").into()),
                }
                this.find(cx);
            });
        })
        .detach();
    }

    fn find(&mut self, cx: &mut Context<Self>) {
        let text = self.search.read(cx).value();
        self.pages = match &self.prefs {
            Ok(p) => pages(p, &text),
            Err(_) => Vec::new(),
        };
        let first = self.pages.first().copied().unwrap_or(Page::Group(0));
        self.list.scroll_to_item(0, ScrollStrategy::Top);
        self.show(first, cx);
    }

    fn show(&mut self, page: Page, cx: &mut Context<Self>) {
        if self.page != page {
            self.page = page;
            self.keep_row(cx);
            self.scroll.set_offset(Point::default());
        }
        cx.notify();
    }

    /// The preferences of the page that `all` has.
    fn shown(&self, all: &Prefs, cx: &App) -> Vec<(usize, usize)> {
        let page = on_page(all, self.page);
        let text = self.search.read(cx).value().trim().to_lowercase();
        let hits = page.iter();
        let hits = hits.filter(|(m, i)| has(&all.modules[*m].prefs[*i], &text));
        let hits: Vec<_> = hits.copied().collect();
        // Without any, the page was found by its own name.
        if hits.is_empty() { page } else { hits }
    }

    fn value(&self, p: &Pref) -> String {
        let set = self.draft.prefs.get(&p.name);
        set.or_else(|| self.draft.passwords.get(&p.name))
            .unwrap_or(&p.value)
            .clone()
    }

    fn is_set(&self, p: &Pref) -> bool {
        self.draft.prefs.contains_key(&p.name) || self.draft.passwords.contains_key(&p.name)
    }

    fn set(&mut self, p: &Pref, value: String, cx: &mut Context<Self>) {
        self.refused
            .retain(|(s, _)| *s != Source::Pref(p.name.clone()));
        let to = match p.kind {
            PrefKind::Password => &mut self.draft.passwords,
            _ => &mut self.draft.prefs,
        };
        if value == p.value {
            to.remove(&p.name);
        } else {
            to.insert(p.name.clone(), value.clone());
        }
        if is_path(p.kind) {
            self.look_for(p.name.clone(), value, cx);
        }
        cx.notify();
    }

    /// Says so if there is no file at `path`. In the background: it can be on a server.
    fn look_for(&mut self, name: String, path: String, cx: &mut Context<Self>) {
        cx.spawn(async move |this, cx| {
            let path2 = path.clone();
            let there = cx
                .background_spawn(async move { path2.is_empty() || Path::new(&path2).exists() })
                .await;
            let _ = this.update(cx, |this, cx| {
                // Another one may have been typed by now.
                if this.draft.prefs.get(&name).map_or("", |v| v) != path && !there {
                    return;
                }
                if there {
                    this.missing.remove(&name);
                } else {
                    this.missing.insert(name);
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn reset(&mut self, p: &Pref, window: &mut Window, cx: &mut Context<Self>) {
        self.set(p, p.value.clone(), cx);
        if let Some((i, _)) = self.inputs.get(&p.name) {
            let i = i.clone();
            i.update(cx, |i, cx| i.set_value(p.value.clone(), window, cx));
        }
    }

    /// The text box of `p`, made when it is first shown.
    fn input(
        &mut self,
        p: &Pref,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Entity<InputState> {
        if let Some((i, _)) = self.inputs.get(&p.name) {
            return i.clone();
        }
        let (value, secret) = (self.value(p), p.kind == PrefKind::Password);
        let hint = match p.kind {
            PrefKind::Range => "80,8000-8080",
            PrefKind::File => "No file",
            PrefKind::Folder => "No folder",
            _ => "",
        };
        let input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder(hint)
                .masked(secret)
                .default_value(value)
        });
        let pref = p.clone();
        let sub = cx.subscribe(&input, move |this, i, ev: &InputEvent, cx| {
            if let InputEvent::Change = ev {
                let text = i.read(cx).value().to_string();
                this.set(&pref, text, cx);
            }
        });
        self.inputs.insert(p.name.clone(), (input.clone(), sub));
        input
    }

    // ---------------------------------------------------------------- tables

    fn edit(&mut self, p: &Pref, row: Option<usize>, window: &mut Window, cx: &mut Context<Self>) {
        self.keep_row(cx);
        let was = row.and_then(|r| self.draft.tables.get(&p.name)?.get(r).cloned());
        let cell = |(i, c): (usize, &PrefColumn)| {
            let text = was.as_ref().and_then(|w| w.get(i)).map(|c| c.text.clone());
            if matches!(c.kind, PrefKind::Choice | PrefKind::Bool) {
                let first = choices(c.kind, &c.choices);
                let first = first.first().map(|c| c.value.clone());
                return Edited::Choice(text.or(first).unwrap_or_default());
            }
            let hint = if c.hex { "Bytes in hex" } else { "" };
            Edited::Text(cx.new(|cx| {
                InputState::new(window, cx)
                    .placeholder(hint)
                    .default_value(text.unwrap_or_default())
            }))
        };
        let cells: Vec<_> = p.columns.iter().enumerate().map(cell).collect();
        if let Some(Edited::Text(i)) = cells.first() {
            i.update(cx, |i, cx| i.focus(window, cx));
        }
        self.editing = Some(Editing {
            table: p.name.clone(),
            row,
            cells,
        });
        cx.notify();
    }

    /// Puts the row being edited in the draft, unless nothing was written in it.
    fn keep_row(&mut self, cx: &mut Context<Self>) {
        let Some(e) = self.editing.take() else { return };
        cx.notify();
        let Ok(prefs) = &self.prefs else { return };
        let mut all = prefs.modules.iter().flat_map(|m| &m.prefs);
        let Some(p) = all.find(|p| p.name == e.table) else {
            return;
        };
        let written = e.cells.iter().any(|c| match c {
            Edited::Text(i) => !i.read(cx).value().trim().is_empty(),
            Edited::Choice(_) => false,
        });
        if !written {
            return;
        }
        let cells = e.cells.iter().zip(&p.columns).map(|(c, col)| Cell {
            text: match c {
                Edited::Text(i) => i.read(cx).value().trim().to_string(),
                Edited::Choice(v) => v.clone(),
            },
            hex: col.hex,
        });
        let cells: Vec<_> = cells.collect();
        let rows = self.draft.tables.entry(e.table.clone()).or_default();
        match e.row.and_then(|r| rows.get_mut(r)) {
            Some(r) => *r = cells,
            None => rows.push(cells),
        }
        self.forget_refused_rows(&e.table);
    }

    fn remove_row(&mut self, table: &str, row: usize, cx: &mut Context<Self>) {
        self.keep_row(cx);
        if let Some(rows) = self.draft.tables.get_mut(table) {
            if row < rows.len() {
                rows.remove(row);
            }
            if rows.is_empty() {
                self.draft.tables.remove(table);
            }
        }
        self.forget_refused_rows(table);
        cx.notify();
    }

    fn forget_refused_rows(&mut self, table: &str) {
        self.refused
            .retain(|(s, _)| !matches!(s, Source::Row(t, _) if t == table));
    }

    // ---------------------------------------------------------------- apply

    fn submit(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.keep_row(cx);
        let Some(worker) = self.worker.clone().filter(|_| !self.applying) else {
            return;
        };
        self.applying = true;
        cx.notify();
        let named = self.draft.named();
        cx.spawn_in(window, async move |this, cx| {
            let r = cx
                .background_spawn(async move { check(&worker, named) })
                .await;
            let _ = this.update_in(cx, |this, window, cx| {
                this.applying = false;
                cx.notify();
                // An engine that can't say is asked again with the capture, which tells too.
                this.refused = r.unwrap_or_default();
                // Decode As rules have a dialog of their own.
                if this
                    .refused
                    .iter()
                    .any(|(s, _)| !matches!(s, Source::Rule(_)))
                {
                    return;
                }
                let (shell, o) = (this.shell.clone(), this.draft.clone());
                window.defer(cx, move |window, cx| {
                    window.close_dialog(cx);
                    let _ = shell.update(cx, |s, cx| {
                        s.change_options(o, window, cx);
                        window.focus(&s.table.read(cx).focus.clone(), cx);
                    });
                });
            });
        })
        .detach();
    }

    // ---------------------------------------------------------------- draw

    fn page_title(&self, page: Page) -> SharedString {
        match (page, &self.prefs) {
            (Page::Group(g), _) => GROUPS[g].0.into(),
            (Page::Module(m), Ok(p)) => p.modules[m].title.clone().into(),
            _ => "".into(),
        }
    }

    /// Where what can't be used is.
    fn refused_places(&self) -> Vec<String> {
        let Ok(prefs) = &self.prefs else {
            return Vec::new();
        };
        let mut out: Vec<String> = Vec::new();
        for (from, _) in &self.refused {
            let (Source::Pref(name) | Source::Row(name, _)) = from else {
                continue;
            };
            let on = |m: &&packetide_engine::PrefModule| m.prefs.iter().any(|p| p.name == *name);
            let at = prefs.modules.iter().find(on);
            let title = at.and_then(|m| m.prefs.iter().find(|p| p.name == *name));
            let text = match (at, title) {
                (Some(m), Some(p)) => format!("{} under {} can't be used.", p.title, m.title),
                _ => format!("{name} can't be used."),
            };
            if !out.contains(&text) {
                out.push(text);
            }
        }
        out
    }

    /// The user has set something on `page`.
    fn page_is_set(&self, page: Page) -> bool {
        let Ok(prefs) = &self.prefs else { return false };
        on_page(prefs, page).into_iter().any(|(m, i)| {
            let p = &prefs.modules[m].prefs[i];
            self.is_set(p) || self.draft.tables.contains_key(&p.name)
        })
    }

    fn page_rows(&self, range: std::ops::Range<usize>, cx: &mut Context<Self>) -> Vec<AnyElement> {
        let p = palette();
        range
            .filter_map(|i| Some((i, *self.pages.get(i)?)))
            .map(|(i, page)| {
                picked_row(("prefs-page", i), page == self.page, &p)
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .truncate()
                            .child(self.page_title(page)),
                    )
                    .when(self.page_is_set(page), |d| {
                        d.child(div().size(px(6.0)).rounded_full().bg(p.accent))
                    })
                    .on_click(cx.listener(move |this, _, _, cx| this.show(page, cx)))
                    .into_any_element()
            })
            .collect()
    }

    fn pref_row(
        &mut self,
        module: Option<&str>,
        p: &Pref,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let c = palette();
        let id = |what: &str| SharedString::from(format!("{what}-{}", p.name));
        let title = match module {
            Some(m) => format!("{m}: {}", p.title),
            None => p.title.clone(),
        };
        let heading = h_flex()
            .gap_3()
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .font_weight(FontWeight::MEDIUM)
                    .child(title),
            )
            .when(self.is_set(p), |d| {
                let pref = p.clone();
                d.child(
                    Button::new(id("reset"))
                        .ghost()
                        .xsmall()
                        .label("Reset")
                        .on_click(
                            cx.listener(move |this, _, window, cx| this.reset(&pref, window, cx)),
                        ),
                )
            });
        let pref = p.clone();
        let control = match p.kind {
            PrefKind::Bool => {
                let on = self.value(p).eq_ignore_ascii_case("true");
                Switch::new(id("switch"))
                    .checked(on)
                    .on_change(cx.listener(move |this, on: &bool, _, cx| {
                        this.set(&pref, if *on { "TRUE" } else { "FALSE" }.into(), cx)
                    }))
                    .into_any_element()
            }
            PrefKind::Choice => {
                let value = self.value(p);
                let set = move |this: &mut Self, v, cx: &mut Context<Self>| this.set(&pref, v, cx);
                h_flex()
                    .child(choice_button(
                        id("choice"),
                        p.choices.clone(),
                        value,
                        cx,
                        set,
                    ))
                    .into_any_element()
            }
            PrefKind::Table => self.table(p, cx),
            kind => {
                let input = self.input(p, window, cx);
                let short = matches!(kind, PrefKind::Number);
                h_flex()
                    .gap_2()
                    .child(
                        Input::new(&input)
                            .small()
                            .font(theme::data_font())
                            .map(|i| if short { i.w(px(140.0)) } else { i.flex_1() }),
                    )
                    .when(is_path(kind), |d| {
                        d.child(
                            Button::new(id("browse"))
                                .small()
                                .outline()
                                .label("Browse…")
                                .on_click(cx.listener(move |_, _, window, cx| {
                                    browse(kind == PrefKind::Folder, input.clone(), window, cx)
                                })),
                        )
                    })
                    .into_any_element()
            }
        };
        let about = match p.name.as_str() {
            // Wireshark describes the lines of the file at length.
            "tls.keylog_file" => "The key log a browser, curl or another TLS program writes when \
                                  SSLKEYLOGFILE names a file."
                .into(),
            _ => p.about.split_whitespace().collect::<Vec<_>>().join(" "),
        };
        let why = self.refused.iter().filter(|(s, _)| match s {
            Source::Pref(n) | Source::Row(n, _) => *n == p.name,
            Source::Rule(_) => false,
        });
        let why = why.map(|(_, w)| SharedString::from(reason(w).to_string()));
        let missing = self.missing.contains(&p.name);
        let why: Vec<_> = why
            .chain(missing.then(|| "Nothing is there.".into()))
            .collect();
        let forgotten = p.kind == PrefKind::Password && self.is_set(p);
        v_flex()
            .gap_1()
            .py_3()
            .border_b_1()
            .border_color(c.border)
            .child(heading)
            .when(!about.is_empty() && about != p.title, |d| {
                d.child(div().text_color(c.secondary).child(about))
            })
            .child(div().mt_1().child(control))
            .when(forgotten, |d| {
                let t = "Kept until Packetide closes, not saved.";
                d.child(div().text_color(c.secondary).child(t))
            })
            .children(why.into_iter().map(|w| div().text_color(c.danger).child(w)))
            .into_any_element()
    }

    /// A table: the profile's rows, the user's own, and the one being edited.
    fn table(&mut self, p: &Pref, cx: &mut Context<Self>) -> AnyElement {
        let c = palette();
        let line = |cells: Vec<String>| {
            div()
                .flex_1()
                .min_w_0()
                .truncate()
                .font(theme::data_font())
                .child(cells.join("  "))
        };
        let profile = p.rows.iter().take(PROFILE_ROWS).map(|r| {
            h_flex()
                .h(px(24.0))
                .text_color(c.secondary)
                .child(line(r.clone()))
        });
        let more = p.rows.len().saturating_sub(PROFILE_ROWS);
        let editing = self.editing.as_ref().filter(|e| e.table == p.name);
        let edited_row = editing.and_then(|e| e.row);
        let own = self.draft.tables.get(&p.name).cloned().unwrap_or_default();
        let own: Vec<_> = own
            .into_iter()
            .enumerate()
            .filter(|(i, _)| Some(*i) != edited_row)
            .map(|(i, r)| {
                let (pref, table) = (p.clone(), p.name.clone());
                let id = |what: &str| SharedString::from(format!("{what}-{}-{i}", p.name));
                h_flex()
                    .h(px(28.0))
                    .gap_2()
                    .child(line(r.into_iter().map(|c| c.text).collect()))
                    .child(
                        Button::new(id("edit-row"))
                            .ghost()
                            .xsmall()
                            .label("Edit")
                            .on_click(cx.listener(move |this, _, window, cx| {
                                this.edit(&pref, Some(i), window, cx)
                            })),
                    )
                    .child(
                        Button::new(id("remove-row"))
                            .ghost()
                            .xsmall()
                            .label("Remove")
                            .on_click(
                                cx.listener(move |this, _, _, cx| this.remove_row(&table, i, cx)),
                            ),
                    )
            })
            .collect();
        let form = self.form(p, cx);
        let pref = p.clone();
        v_flex()
            .when(!p.rows.is_empty(), |d| {
                d.child(
                    div()
                        .text_color(c.secondary)
                        .child("From your Wireshark profile:"),
                )
            })
            .children(profile)
            .when(more > 0, |d| {
                let t = format!("and {} more", thousands(more as u64));
                d.child(div().text_color(c.secondary).child(t))
            })
            .children(own)
            .map(|d| match form {
                Some(f) => d.child(f),
                None => d.child(
                    h_flex().mt_1().child(
                        Button::new(SharedString::from(format!("add-{}", p.name)))
                            .small()
                            .outline()
                            .label("Add row")
                            .on_click(cx.listener(move |this, _, window, cx| {
                                this.edit(&pref, None, window, cx)
                            })),
                    ),
                ),
            })
            .into_any_element()
    }

    fn form(&self, p: &Pref, cx: &mut Context<Self>) -> Option<Div> {
        let e = self.editing.as_ref().filter(|e| e.table == p.name)?;
        let c = palette();
        let cells = e.cells.iter().zip(&p.columns).enumerate();
        let rows: Vec<_> =
            cells
                .map(|(i, (cell, col))| {
                    let control = match cell {
                        Edited::Choice(v) => {
                            let set = move |this: &mut Self, v: String, _: &mut Context<Self>| {
                                if let Some(e) = &mut this.editing
                                    && let Some(Edited::Choice(c)) = e.cells.get_mut(i)
                                {
                                    *c = v;
                                }
                            };
                            let all = choices(col.kind, &col.choices);
                            let id = format!("cell-{}-{i}", p.name).into();
                            h_flex()
                                .child(choice_button(id, all, v.clone(), cx, set))
                                .into_any_element()
                        }
                        Edited::Text(input) => {
                            let (input2, folder) = (input.clone(), col.kind == PrefKind::Folder);
                            h_flex()
                                .gap_2()
                                .child(Input::new(input).small().flex_1().font(theme::data_font()))
                                .when(is_path(col.kind), |d| {
                                    d.child(
                                        Button::new(("browse-cell", i))
                                            .small()
                                            .outline()
                                            .label("Browse…")
                                            .on_click(cx.listener(move |_, _, window, cx| {
                                                browse(folder, input2.clone(), window, cx)
                                            })),
                                    )
                                })
                                .into_any_element()
                        }
                    };
                    let about = col.about.split_whitespace().collect::<Vec<_>>().join(" ");
                    h_flex()
                        .items_start()
                        .gap_3()
                        .child(
                            div()
                                .w(px(150.0))
                                .flex_none()
                                .pt(px(3.0))
                                .child(col.title.trim().to_string()),
                        )
                        .child(v_flex().flex_1().min_w_0().child(control).when(
                            !about.is_empty() && about != col.title.trim(),
                            |d| {
                                d.child(div().text_size(LABEL).text_color(c.secondary).child(about))
                            },
                        ))
                })
                .collect();
        let label = if e.row.is_some() {
            "Save row"
        } else {
            "Add this row"
        };
        Some(
            v_flex()
                .mt_1()
                .p_3()
                .gap_2()
                .border_1()
                .border_color(c.border)
                .bg(c.surface)
                .children(rows)
                .child(
                    h_flex()
                        .justify_end()
                        .gap_2()
                        .child(
                            Button::new("cancel-row")
                                .small()
                                .ghost()
                                .label("Cancel")
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.editing = None;
                                    cx.notify();
                                })),
                        )
                        .child(
                            Button::new("keep-row")
                                .small()
                                .outline()
                                .label(label)
                                .on_click(cx.listener(|this, _, _, cx| this.keep_row(cx))),
                        ),
                ),
        )
    }
}

/// "Invalid value" of "SOMEIP_service_identifiers:1: Invalid value".
fn reason(why: &str) -> &str {
    match why.split_once(": ") {
        Some((at, rest)) if !at.contains(' ') && !rest.is_empty() => rest,
        _ => why,
    }
}

/// Which options can't be used, and why.
fn check(
    worker: &Path,
    named: Vec<(Source, packetide_engine::Opt)>,
) -> std::io::Result<Vec<(Source, String)>> {
    if named.is_empty() {
        return Ok(Vec::new());
    }
    let (from, options): (Vec<_>, Vec<_>) = named.into_iter().unzip();
    let refused = packetide_engine::preferences(worker, &options)?.refused;
    let of = |(i, why): (u32, String)| Some((from.get(i as usize)?.clone(), why));
    Ok(refused.into_iter().filter_map(of).collect())
}

impl Render for Preferences {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let c = palette();
        let h = (window.viewport_size().height - px(300.0)).clamp(px(240.0), px(520.0));
        let says = |t: SharedString| div().text_color(c.secondary).child(t);
        if self.loading {
            return v_flex().h(h).child(says("Reading the preferences…".into()));
        }
        if let Err(e) = &self.prefs {
            return v_flex().h(h).child(says(e.clone()));
        }
        // Taken out for the time of drawing: making a text box changes `self`.
        let prefs = std::mem::replace(&mut self.prefs, Ok(Prefs::default()));
        let mut rows = Vec::new();
        if let Ok(all) = &prefs {
            for (m, i) in self.shown(all, cx) {
                let m = &all.modules[m];
                let module = matches!(self.page, Page::Group(_)).then_some(m.title.as_str());
                rows.push(self.pref_row(module, &m.prefs[i], window, cx));
            }
        }
        self.prefs = prefs;
        let view = cx.entity();
        let list = uniform_list("prefs-pages", self.pages.len(), move |range, _, cx| {
            view.update(cx, |this, cx| this.page_rows(range, cx))
        })
        .track_scroll(&self.list)
        .size_full();
        let elsewhere = self.refused_places();
        v_flex()
            .gap_3()
            .children(
                elsewhere
                    .into_iter()
                    .map(|w| div().text_color(c.danger).child(w)),
            )
            .child(
                h_flex()
                    .items_start()
                    .h(h)
                    .gap_4()
                    .child(
                        v_flex()
                            .w(px(220.0))
                            .h_full()
                            .flex_none()
                            .gap_2()
                            .child(Input::new(&self.search))
                            .child(
                                div()
                                    .relative()
                                    .flex_1()
                                    .min_h_0()
                                    .border_1()
                                    .border_color(c.border)
                                    .bg(c.surface)
                                    .child(list)
                                    .when(self.pages.is_empty(), |d| {
                                        d.child(
                                            div()
                                                .absolute()
                                                .top_2()
                                                .left_3()
                                                .text_color(c.secondary)
                                                .child("Nothing found"),
                                        )
                                    })
                                    .vertical_scrollbar(&self.list),
                            ),
                    )
                    .child(
                        div()
                            .relative()
                            .flex_1()
                            .min_w_0()
                            .h_full()
                            .child(
                                v_flex()
                                    .id("prefs-values")
                                    .size_full()
                                    .pr_4()
                                    .overflow_y_scroll()
                                    .track_scroll(&self.scroll)
                                    .when(!self.pages.is_empty(), |d| d.children(rows)),
                            )
                            .vertical_scrollbar(&self.scroll),
                    ),
            )
    }
}

impl Shell {
    pub(super) fn act_preferences(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let shell = cx.weak_entity();
        let view = cx.new(|cx| Preferences::new(shell, window, cx));
        view.update(cx, |v, cx| v.load(window, cx));
        window.open_dialog(cx, move |dialog, _, cx| {
            let (enter, go) = (view.clone(), view.clone());
            let (applying, ready) = {
                let v = view.read(cx);
                (v.applying, !v.loading && v.prefs.is_ok())
            };
            tide_dialog(dialog, "Preferences")
                .w(px(860.0))
                .on_ok(move |_, window, cx| {
                    enter.update(cx, |v, cx| v.submit(window, cx));
                    false
                })
                .child(view.clone())
                .footer(
                    dialog_buttons().child(cancel_button()).child(
                        Button::new("apply-prefs")
                            .label("Apply")
                            .primary()
                            .disabled(applying || !ready)
                            .on_click(move |_, window, cx| {
                                go.update(cx, |v, cx| v.submit(window, cx))
                            }),
                    ),
                )
        });
    }
}

#[cfg(test)]
mod tests {
    use super::{Page, Pref, Prefs, on_page, pages, reason};
    use packetide_engine::PrefModule;

    fn prefs() -> Prefs {
        let module = |name: &str, under: &str, names: &[&str]| PrefModule {
            name: name.to_lowercase(),
            title: name.into(),
            under: under.into(),
            prefs: names
                .iter()
                .map(|n| Pref {
                    name: n.to_string(),
                    title: format!("the {n}"),
                    ..Pref::default()
                })
                .collect(),
        };
        Prefs {
            refused: Vec::new(),
            modules: vec![
                module("DTLS", "Protocols", &["dtls.psk", "dtls.x"]),
                module("TLS", "Protocols", &["tls.x", "tls.keylog_file"]),
                module("Empty", "", &[]),
                module("Protocols", "", &["protocols.tls"]),
            ],
        }
    }

    #[test]
    fn pages_are_found_by_name_and_by_what_is_on_them() {
        let p = prefs();
        let (g, m) = (Page::Group, Page::Module);
        assert_eq!(pages(&p, ""), [g(0), g(1), m(3), m(0), m(1)]);
        assert_eq!(pages(&p, " TLS "), [m(1), m(0), m(3)]);
        assert_eq!(pages(&p, "keylog"), [m(1)]);
        assert!(pages(&p, "nothing").is_empty());
    }

    #[test]
    fn reasons_are_without_wiresharks_names() {
        assert_eq!(reason("SOMEIP_x:1: Invalid value"), "Invalid value");
        assert_eq!(reason("it is: odd"), "it is: odd");
    }

    #[test]
    fn a_group_has_its_preferences_in_its_own_order() {
        let p = prefs();
        assert_eq!(on_page(&p, Page::Group(0)), [(1, 1), (0, 0)]);
        assert_eq!(on_page(&p, Page::Module(1)), [(1, 0), (1, 1)]);
    }
}
