//! What the user does with single packets: marks, time references, copies, and steps along a
//! conversation.

use packetide_engine::{About, FindIn, MarkKind, Search};

use super::*;
use crate::options;
use crate::panes::hex_view::{self, CopyAs};
use crate::panes::order;
use crate::panes::packet_table::OWN;
use crate::settings::TimeFormat;
use crate::timefmt;

/// What is copied of the selected packet or field.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum What {
    /// The packet's row.
    Text,
    Csv,
    /// The field's line, name and value.
    Description,
    Name,
    Value,
    /// The filter for the field, or for the cell clicked last.
    Filter,
    /// Of whatever has the focus.
    Focused,
}

/// A row for a spreadsheet, as Wireshark writes it.
pub(super) fn csv(cells: &[String]) -> String {
    let quoted = cells
        .iter()
        .map(|c| format!("\"{}\"", c.replace('"', "\"\"")));
    quoted.collect::<Vec<_>>().join(",")
}

/// The conversation filter Wireshark steps along: the transport's before the network's.
fn conversation(about: &About) -> Option<&str> {
    const ORDER: [&str; 5] = ["TCP", "UDP", "IPv4", "IPv6", "Ethernet"];
    let all = &about.conversations;
    ORDER
        .iter()
        .find_map(|n| all.iter().find(|(name, _)| name.eq_ignore_ascii_case(n)))
        .or(all.first())
        .map(|(_, filter)| filter.as_str())
}

impl Shell {
    fn selected(&self, cx: &App) -> Option<u64> {
        self.table.read(cx).state.borrow().selected
    }

    /// Has the worker know of marks made before there was one.
    pub(super) fn keep_marks(&mut self, cx: &mut Context<Self>) {
        if !self.marks_due {
            return;
        }
        let Some(d) = self.dissection() else { return };
        self.marks_due = false;
        let s = self.table.read(cx).state.borrow();
        let refs: Vec<_> = s.marked.refs().map(|f| (f, f)).collect();
        d.engine.mark(MarkKind::Mark, true, &s.marked.runs());
        d.engine.mark(MarkKind::TimeReference, true, &refs);
    }

    fn tell(&mut self, kind: MarkKind, on: bool, runs: &[(u64, u64)]) {
        match self.dissection() {
            Some(d) if !self.marks_due => d.engine.mark(kind, on, runs),
            _ => self.marks_due = true,
        }
    }

    /// The details of the selected packet say so too.
    fn marks_changed(&mut self, field: &str, cx: &mut Context<Self>) {
        if self.details.read(cx).has_field(field) {
            let sel = self.selected(cx);
            self.on_select(sel, cx);
        }
        self.repaint_panes(cx);
    }

    pub(super) fn act_mark(&mut self, cx: &mut Context<Self>) {
        let Some(f) = self.selected(cx) else { return };
        let on = {
            let mut s = self.table.read(cx).state.borrow_mut();
            let on = !s.marked.has(f);
            s.marked.set(on, &[(f, f)]);
            on
        };
        self.tell(MarkKind::Mark, on, &[(f, f)]);
        self.marks_changed("frame.marked", cx);
    }

    /// Marks or unmarks every packet shown.
    pub(super) fn act_mark_shown(&mut self, on: bool, cx: &mut Context<Self>) {
        let runs = {
            let mut s = self.table.read(cx).state.borrow_mut();
            let runs = s.shown_runs();
            s.marked.set(on, &runs);
            runs
        };
        self.tell(MarkKind::Mark, on, &runs);
        self.marks_changed("frame.marked", cx);
    }

    pub(super) fn act_step_mark(&mut self, back: bool, cx: &mut Context<Self>) {
        let next = {
            let s = self.table.read(cx).state.borrow();
            s.marked.step(s.selected, back, |f| s.shows(f))
        };
        if let Some(f) = next {
            let _ = self.go_to_packet(f + 1, cx);
        }
    }

    pub(super) fn act_reference(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(f) = self.selected(cx) else { return };
        let on = !self.table.read(cx).state.borrow().marked.is_ref(f);
        let at = self
            .capture
            .as_ref()
            .and_then(|c| c.entry(f))
            .filter(|e| e.has_ts())
            .map(|e| (e.ts_secs, e.nsecs()));
        if on && at.is_none() {
            window.push_notification(
                Notification::warning("This packet has no time to count from."),
                cx,
            );
            return;
        }
        let state = self.table.read(cx).state.clone();
        state.borrow_mut().marked.set_ref(f, at.filter(|_| on));
        self.tell(MarkKind::TimeReference, on, &[(f, f)]);
        self.references_changed(cx);
    }

    pub(super) fn act_clear_references(&mut self, cx: &mut Context<Self>) {
        self.table.read(cx).state.borrow_mut().marked.clear_refs();
        match self.dissection() {
            Some(d) if !self.marks_due => d.engine.unmark_all(MarkKind::TimeReference),
            _ => {}
        }
        self.references_changed(cx);
    }

    fn references_changed(&mut self, cx: &mut Context<Self>) {
        self.table.read(cx).state.borrow_mut().time_changed();
        self.marks_changed("frame.time_relative", cx);
    }

    pub(super) fn act_step_reference(&mut self, back: bool, cx: &mut Context<Self>) {
        let next = {
            let s = self.table.read(cx).state.borrow();
            s.marked.step_ref(s.selected, back, |f| s.shows(f))
        };
        if let Some(f) = next {
            let _ = self.go_to_packet(f + 1, cx);
        }
    }

    // ---------------------------------------------------------------- conversation

    /// Goes to the next packet shown of the selected one's conversation, or the one before,
    /// and on at the other end.
    pub(super) fn act_conversation(
        &mut self,
        back: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let (Some(c), Some(f)) = (self.capture.clone(), self.selected(cx)) else {
            return;
        };
        let Some(d) = c.dissection() else {
            window.push_notification(
                Notification::warning(
                    "Conversations need the dissection worker, which isn't running.",
                ),
                cx,
            );
            return;
        };
        let peek = c.entry(f).and_then(|e| c.peek_offset(&e));
        let total = c.frame_count();
        let state = self.table.read(cx).state.clone();
        let gen_ = self.next_gen();
        // One step at a time: a second one starts from where the first one led.
        self.stepping = Some((
            gen_,
            cx.spawn_in(window, async move |this, cx| {
                let d2 = d.clone();
                let about = cx
                    .background_spawn(
                        async move { d2.engine.about(f, peek, Duration::from_secs(60)) },
                    )
                    .await;
                let filter = about.ok().as_ref().and_then(conversation).map(String::from);
                let Some(filter) = filter else {
                    let _ = this.update_in(cx, |this, window, cx| {
                        this.stepping = None;
                        let n = Notification::info("This packet isn't part of a conversation.");
                        window.push_notification(n, cx);
                    });
                    return;
                };
                let hit = next_match(&d, &filter, f, back, total, |h| state.borrow().shows(h));
                let hit = hit.await;
                let _ = this.update(cx, |this, cx| {
                    if this.stepping.as_ref().is_none_or(|(g, _)| *g != gen_) {
                        return;
                    }
                    this.stepping = None;
                    // Unless the user has gone elsewhere.
                    if let Some(h) = hit.filter(|_| this.selected(cx) == Some(f)) {
                        let _ = this.go_to_packet(h + 1, cx);
                    }
                });
            }),
        ));
    }

    // ---------------------------------------------------------------- copy

    pub(super) fn act_copy(&mut self, what: What, window: &mut Window, cx: &mut Context<Self>) {
        let put = |text: String, cx: &mut Context<Self>| {
            if !text.is_empty() {
                cx.write_to_clipboard(ClipboardItem::new_string(text));
            }
        };
        let in_details = self.details.read(cx).focus.is_focused(window);
        match what {
            What::Focused if self.hex.read(cx).focus.is_focused(window) => {
                let bytes = self.hex.read(cx).to_copy();
                if let Some((data, field)) = bytes {
                    let range = field.unwrap_or(0..data.len());
                    put(hex_view::copy_text(&data[range], CopyAs::Stream), cx);
                }
            }
            What::Focused if in_details => self.act_copy(What::Description, window, cx),
            What::Focused | What::Text | What::Csv => {
                let texts = {
                    let s = self.table.read(cx).state.borrow();
                    s.selected.map(|f| s.row_texts(f))
                };
                if let Some(t) = texts {
                    let csv_ = what == What::Csv;
                    put(if csv_ { csv(&t) } else { t.join("\t") }, cx);
                }
            }
            What::Filter if !in_details => self.copy_cell_filter(cx),
            What::Description | What::Name | What::Value | What::Filter => {
                let Some(m) = self.details.read(cx).picked_menu() else {
                    return;
                };
                match what {
                    What::Description => put(m.label, cx),
                    What::Name => put(m.abbrev, cx),
                    What::Value => self
                        .details
                        .update(cx, |d, cx| d.copy_value(m.node, m.value, cx)),
                    _ => {
                        let Some(ask) = self
                            .details
                            .read(cx)
                            .ask_value(m.node, Duration::from_secs(60))
                        else {
                            return;
                        };
                        cx.spawn(async move |this, cx| {
                            let v = cx.background_spawn(async move { ask() }).await;
                            let _ = this.update(cx, |_, cx| {
                                put(v.map(|v| v.filter).unwrap_or_default(), cx)
                            });
                        })
                        .detach();
                    }
                }
            }
        }
    }

    fn copy_cell_filter(&mut self, cx: &mut Context<Self>) {
        let (col, sel) = {
            let s = self.table.read(cx).state.borrow();
            (s.col, s.selected)
        };
        let (Some(c), Some(f)) = (self.capture.clone(), sel) else {
            return;
        };
        let peek = c.entry(f).and_then(|e| c.peek_offset(&e));
        let d = c.dissection();
        cx.spawn(async move |this, cx| {
            let about = cx
                .background_spawn(async move {
                    Some(about_cell(&*d?, f, peek, col, Duration::from_secs(60)))
                })
                .await;
            let _ = this.update(cx, |this, cx| {
                let (about, own) = about.unwrap_or_default();
                let filter = this.cell_filter(f, col, &about, own, cx);
                if !filter.is_empty() {
                    cx.write_to_clipboard(ClipboardItem::new_string(filter));
                }
            });
        })
        .detach();
    }

    /// The filter for what column `col` says of packet `f`; empty for none. `own` is the one
    /// for a column of the user's.
    pub(super) fn cell_filter(
        &self,
        f: u64,
        col: usize,
        about: &About,
        own: String,
        cx: &App,
    ) -> String {
        if col >= OWN {
            return own;
        }
        let value = self.table.read(cx).state.borrow().texts(f)[col].clone();
        let own = |field: &str| match value.as_str() {
            "" | "-" => String::new(),
            v => format!("{field} == {v}"),
        };
        match col {
            order::NO => own("frame.number"),
            order::TIME => {
                let Some((c, e)) = self.capture.as_ref().and_then(|c| Some((c, c.entry(f)?)))
                else {
                    return String::new();
                };
                let how = match settings::get().time {
                    // Without a filter that is the packet before.
                    TimeFormat::SinceDisplayed if self.applied.is_none() => {
                        TimeFormat::SinceCaptured
                    }
                    how => how,
                };
                timefmt::filter(how, &e, c.time_digits(&e), &value)
            }
            // Since the packet shown before: which one that is changes with the filter, and
            // without one it is simply the one before.
            order::DELTA if self.applied.is_some() => own("frame.time_delta_displayed"),
            order::DELTA => own("frame.time_delta"),
            order::LENGTH => own("frame.len"),
            order::SRC => about.columns[0].clone(),
            order::DST => about.columns[1].clone(),
            order::PROTOCOL => about.columns[2].clone(),
            _ => about.columns[3].clone(),
        }
    }
}

/// What the worker has to say about packet `f`, and the filter for what the user's own column
/// `col` says of it.
pub(super) fn about_cell(
    d: &Dissection,
    f: u64,
    peek: Option<u64>,
    col: usize,
    wait: Duration,
) -> (About, String) {
    let Ok(about) = d.engine.about(f, peek, wait) else {
        return Default::default();
    };
    let own = (col.checked_sub(OWN))
        .and_then(|i| options::get().columns.get(i).cloned())
        .and_then(|c| d.engine.cell_filters(f, &[c.field], wait).ok()?)
        .and_then(|mut all| all.pop());
    (about, own.unwrap_or_default())
}

/// The next packet after `f` that `filter` matches and `shown` has, or the one before it,
/// going on at the other end. Never `f` itself.
async fn next_match(
    d: &Arc<Dissection>,
    filter: &str,
    f: u64,
    back: bool,
    total: u64,
    shown: impl Fn(u64) -> bool,
) -> Option<u64> {
    use crate::search::{Found, Step};
    let mut found = Found::default();
    let mut chunk = 4096;
    loop {
        let (from, to) = match found.step(Some(f), back, total, chunk) {
            Step::Hit(h) => return (h != f).then_some(h),
            Step::Nothing => return None,
            Step::Look(from, to) => (from, to),
        };
        chunk *= 4;
        let (tx, rx) = async_channel::unbounded::<FilterEvent>();
        let search = Search {
            what: filter.into(),
            place: FindIn::Filter,
            how: Default::default(),
            from,
            to: Some(to),
            selected: None,
        };
        let req = d.engine.find(&search, move |ev| {
            let _ = tx.try_send(ev);
        });
        let mut hits = Vec::new();
        loop {
            match rx.recv().await {
                Ok(FilterEvent::Matches(m)) => {
                    hits.extend(m.into_iter().filter(|h| shown(*h)));
                    // They come in order: forward, the first one is it.
                    if !back && let Some(h) = hits.first() {
                        d.engine.cancel_filter(req);
                        return (*h != f).then_some(*h);
                    }
                }
                Ok(FilterEvent::Progress { .. }) => {}
                Ok(FilterEvent::Done {
                    cancelled: false,
                    error: None,
                    ..
                }) => break,
                _ => return None,
            }
        }
        found.add(&hits, from, to + 1);
    }
}

#[cfg(test)]
mod tests {
    use super::{About, conversation, csv};

    #[test]
    fn a_row_for_a_spreadsheet() {
        let row = ["1", "a, \"b\"", ""].map(String::from);
        assert_eq!(csv(&row), r#""1","a, ""b""","""#);
    }

    #[test]
    fn a_step_follows_the_transport() {
        let all = [("Ethernet", "e"), ("IPv4", "i"), ("TCP", "t")];
        let mut a = About {
            conversations: all.map(|(n, f)| (n.into(), f.into())).to_vec(),
            ..Default::default()
        };
        assert_eq!(conversation(&a), Some("t"));
        a.conversations = vec![("PN-IO AR".into(), "p".into())];
        assert_eq!(conversation(&a), Some("p"));
        a.conversations.clear();
        assert_eq!(conversation(&a), None);
    }
}
