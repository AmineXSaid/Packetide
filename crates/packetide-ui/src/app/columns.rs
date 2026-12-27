//! The packet list's own columns, and what happens when the user's options change.

use gpui_kit::component::menu::PopupMenuItem;

use super::*;
use crate::options::{self, Column, MAX_COLUMNS, Options};
use crate::panes::packet_table::{OWN, title};

/// What a field's line in the details calls it: "Source Port" of "Source Port: 80".
fn name_in(label: &str) -> &str {
    // Bits of a byte: "...1 .... = Acknowledgment: Set".
    let label = match label.split_once(" = ") {
        Some((bits, rest)) if bits.chars().all(|c| "01. ".contains(c)) => rest,
        _ => label,
    };
    let end = label.find([':', ',']).unwrap_or(label.len());
    label[..end].trim().trim_start_matches('[')
}

impl Shell {
    /// Makes `o` what the user has set. The capture is dissected again if that needs it.
    pub(super) fn change_options(
        &mut self,
        o: Options,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let old = options::get();
        if *old == o {
            return;
        }
        if let Err(e) = options::set(o) {
            let n = format!("This is used now, but couldn't be saved for next time: {e}");
            window.push_notification(Notification::warning(n), cx);
        }
        let now = options::get();
        if now.columns != old.columns {
            self.table
                .update(cx, |t, _| t.state.borrow_mut().columns_changed());
            self.repaint_panes(cx);
        }
        if now.for_engine() == old.for_engine() || self.capture.is_none() {
            return;
        }
        if self.capturing() {
            self.redissect_due = true;
            let n = "The packets are dissected again with this once the capture stops.";
            window.push_notification(Notification::info(n), cx);
        } else {
            self.redissect(window, cx);
        }
    }

    /// Opens the capture again with the options of now. Marks and time references stay.
    pub(super) fn redissect(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.redissect_due = false;
        let Some(path) = self.capture.as_ref().map(|c| c.path.clone()) else {
            return;
        };
        let state = self.table.read(cx).state.clone();
        let marked = std::mem::take(&mut state.borrow_mut().marked);
        let history = std::mem::take(&mut self.history);
        self.open_now(path.clone(), window, cx);
        if self.capture.as_ref().is_some_and(|c| c.path == path) {
            state.borrow_mut().marked = marked;
            self.history = history;
            self.marks_due = true;
        }
    }

    /// Adds a column for the field, after the user's others.
    pub(super) fn add_column(
        &mut self,
        label: &str,
        field: &str,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let mut o = (*options::get()).clone();
        let say = if matches!(field, "" | "text") {
            None
        } else if let Some(c) = o.columns.iter().find(|c| c.field == field) {
            Some(format!(
                "There is a column for {field} already: {}.",
                c.title
            ))
        } else if o.columns.len() >= MAX_COLUMNS {
            Some(format!(
                "There are {MAX_COLUMNS} columns already. Remove one first."
            ))
        } else {
            let name = name_in(label);
            o.columns.push(Column {
                title: if name.is_empty() { field } else { name }.into(),
                field: field.into(),
            });
            self.change_options(o, window, cx);
            None
        };
        if let Some(n) = say {
            window.push_notification(Notification::info(n), cx);
        }
    }

    pub(super) fn act_apply_column(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let picked = self.details.read(cx).picked_field();
        let picked = picked.map(|(label, field, _)| (label.to_string(), field.to_string()));
        if let Some((label, field)) = picked {
            self.add_column(&label, &field, window, cx);
        }
    }

    /// The menu of column `col`'s title.
    pub(super) fn open_title_menu(
        &mut self,
        col: usize,
        at: Point<Pixels>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let shell = cx.weak_entity();
        let count = options::get().columns.len();
        self.open_context(at, window, cx, move |m, _, _| {
            let act = |label: &'static str, on: bool, f: fn(&mut Options, usize)| {
                let shell = shell.clone();
                PopupMenuItem::new(label)
                    .disabled(!on)
                    .on_click(move |_, window, cx| {
                        let mut o = (*options::get()).clone();
                        if col >= OWN && col - OWN < o.columns.len() {
                            f(&mut o, col - OWN);
                        }
                        let _ = shell.update(cx, |s, cx| s.change_options(o, window, cx));
                    })
            };
            let edit = |label: &'static str, own: Option<usize>| {
                let shell = shell.clone();
                PopupMenuItem::new(label).on_click(move |_, window, cx| {
                    let _ = shell.update(cx, |s, cx| s.edit_column(own, window, cx));
                })
            };
            let m = m.label(title(col));
            let m = match col.checked_sub(OWN) {
                Some(own) => m
                    .item(edit("Edit Column…", Some(own)))
                    .item(act("Move Left", own > 0, |o, i| o.columns.swap(i, i - 1)))
                    .item(act("Move Right", own + 1 < count, |o, i| {
                        o.columns.swap(i, i + 1)
                    }))
                    .item(act("Remove Column", true, |o, i| {
                        o.columns.remove(i);
                    })),
                None => m,
            };
            let shell = shell.clone();
            m.separator()
                .item(edit("Add Column…", None).disabled(count >= MAX_COLUMNS))
                .item(
                    PopupMenuItem::new("Resize Columns to Fit").on_click(move |_, _, cx| {
                        let _ = shell.update(cx, |s, cx| s.resize_columns(cx));
                    }),
                )
        });
    }

    /// Asks for a column's title and field: those of the user's column `own`, or a new one's.
    pub(super) fn edit_column(
        &mut self,
        own: Option<usize>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let was = own
            .and_then(|i| options::get().columns.get(i).cloned())
            .unwrap_or_default();
        let input = |hint: &str, text: &str, window: &mut Window, cx: &mut Context<Self>| {
            let (hint, text) = (hint.to_string(), text.to_string());
            cx.new(|cx| {
                InputState::new(window, cx)
                    .placeholder(hint)
                    .default_value(text)
            })
        };
        let field = input("tcp.port", &was.field, window, cx);
        let name = input("The field's name", &was.title, window, cx);
        field.update(cx, |i, cx| i.focus(window, cx));
        let this = cx.entity().downgrade();
        let problem = std::rc::Rc::new(std::cell::RefCell::new(None::<SharedString>));
        let submit = {
            let (field, name, problem) = (field.clone(), name.clone(), problem.clone());
            std::rc::Rc::new(move |window: &mut Window, cx: &mut App| {
                let f = field.read(cx).value().trim().to_string();
                let t = name.read(cx).value().trim().to_string();
                if f.is_empty() {
                    *problem.borrow_mut() = Some("Enter a field, such as tcp.port.".into());
                    return window.refresh();
                }
                let problem = problem.clone();
                let _ = this.update(cx, |s, cx| s.save_column(own, t, f, problem, window, cx));
            })
        };
        let heading = if own.is_some() {
            "Edit column"
        } else {
            "Add a column"
        };
        window.open_dialog(cx, move |dialog, _, _| {
            let (submit, enter) = (submit.clone(), submit.clone());
            let problem = problem.borrow().clone();
            let p = palette();
            tide_dialog(dialog, heading)
                .w(px(420.0))
                .on_ok(move |_, window, cx| {
                    enter(window, cx);
                    false
                })
                .child(
                    v_flex()
                        .gap_2()
                        .child(div().child("Field"))
                        .child(Input::new(&field).font(theme::data_font()))
                        .child(div().text_color(p.secondary).child(
                            "A field as in a filter. For the first of several that a packet has, \
                             put || between them.",
                        ))
                        .child(div().mt_2().child("Title"))
                        .child(Input::new(&name))
                        .children(problem.map(|t| div().text_color(p.danger).child(t))),
                )
                .footer(
                    dialog_buttons().child(cancel_button()).child(
                        Button::new("save-column")
                            .label(if own.is_some() {
                                "Save column"
                            } else {
                                "Add column"
                            })
                            .primary()
                            .on_click(move |_, window, cx| submit(window, cx)),
                    ),
                )
        });
    }

    /// Saves what [`Shell::edit_column`] asked for, unless there is no such field.
    fn save_column(
        &mut self,
        own: Option<usize>,
        title: String,
        field: String,
        problem: std::rc::Rc<std::cell::RefCell<Option<SharedString>>>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let d = self.dissection();
        cx.spawn_in(window, async move |this, cx| {
            let f = field.clone();
            let (check, fields) = cx
                .background_spawn(async move {
                    let wait = Duration::from_secs(10);
                    let Some(d) = d else { return (None, None) };
                    let check = d.engine.check_filter(&f, wait).ok();
                    (check, d.engine.fields(wait).ok())
                })
                .await;
            let _ = this.update_in(cx, |this, window, cx| {
                // Some columns are no filters, such as sums. What is no field is neither.
                if let Some(FilterCheck::Invalid { message, .. }) = check
                    && message.ends_with("is not a valid protocol or protocol field.")
                {
                    *problem.borrow_mut() = Some(message.into());
                    return window.refresh();
                }
                let known = fields.and_then(|all| {
                    let hit = all.iter().find(|x| x.abbrev == field)?;
                    Some(hit.name.clone())
                });
                let title = match title.is_empty() {
                    true => known
                        .filter(|n| !n.is_empty())
                        .unwrap_or_else(|| field.clone()),
                    false => title,
                };
                let column = Column { title, field };
                let mut o = (*options::get()).clone();
                match own.and_then(|i| o.columns.get_mut(i)) {
                    Some(c) => *c = column,
                    None => o.columns.push(column),
                }
                window.close_dialog(cx);
                this.change_options(o, window, cx);
                window.focus(&this.table.read(cx).focus.clone(), cx);
            });
        })
        .detach();
    }
}

#[cfg(test)]
mod tests {
    use super::name_in;

    #[test]
    fn a_column_is_called_as_its_field_is() {
        assert_eq!(name_in("Source Port: 80"), "Source Port");
        assert_eq!(name_in(".... ...1 .... = Syn: Set"), "Syn");
        assert_eq!(
            name_in("Transmission Control Protocol, Src Port: 80"),
            "Transmission Control Protocol"
        );
        assert_eq!(name_in("[Stream index: 0]"), "Stream index");
    }
}
