//! The Statistics pane, in place of the details and the bytes, or of the packet list too.

use gpui_kit::component::menu::PopupMenu;

use super::context::{copy, filter_menus, item};
use super::*;
use crate::panes::stats_view::{Page, StatsPaneEvent, StatsView};

pub(super) struct Statistics {
    pub(super) view: Entity<StatsView>,
    _sub: Subscription,
}

impl Shell {
    pub(super) fn act_statistics(
        &mut self,
        page: Page,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(c) = self.capture.clone() else {
            return;
        };
        if self.screen != Screen::Analyzer {
            return;
        }
        if self.streaming.is_some() {
            self.close_stream(window, cx);
        }
        self.sessions = None;
        let view = match &self.statistics {
            Some(s) => s.view.clone(),
            None => {
                let path = c.path.display().to_string();
                let view = cx.new(|cx| StatsView::new(path, page.clone(), window, cx));
                let sub = cx.subscribe_in(&view, window, Self::on_statistics);
                self.statistics = Some(Statistics {
                    view: view.clone(),
                    _sub: sub,
                });
                view
            }
        };
        view.update(cx, |v, cx| v.open(page, cx));
        self.sync_statistics(cx);
        window.focus(&view.read(cx).focus.clone(), cx);
        cx.notify();
    }

    /// Tells the pane which worker answers and what is displayed.
    pub(super) fn sync_statistics(&mut self, cx: &mut Context<Self>) {
        let Some(s) = &self.statistics else { return };
        let running = self.job.as_ref().is_some_and(|j| !j.quiet);
        let filter = (!running).then(|| self.filter_shown());
        let d = self.dissection();
        s.view.update(cx, |v, cx| v.sync(d, filter, cx));
    }

    pub(super) fn close_statistics(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.statistics.take().is_some() {
            window.focus(&self.table.read(cx).focus.clone(), cx);
            cx.notify();
        }
    }

    fn on_statistics(
        &mut self,
        view: &Entity<StatsView>,
        ev: &StatsPaneEvent,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if matches!(ev, StatsPaneEvent::Packet(_) | StatsPaneEvent::Filter(_)) {
            // The packets are to be seen: the pane leaves the list its room.
            view.update(cx, |v, _| v.big = false);
        }
        match ev {
            StatsPaneEvent::Close => self.close_statistics(window, cx),
            StatsPaneEvent::Save {
                displayed,
                rows,
                name,
            } => self.save_objects(*displayed, rows.clone(), name.clone(), window, cx),
            _ => {
                let view = view.clone();
                self.on_pane_event(
                    ev,
                    move |ev, cx| view.update(cx, |_, cx| cx.emit(ev)),
                    window,
                    cx,
                )
            }
        }
    }

    /// What every such pane wants done with packets. `again` has the pane say something else.
    pub(super) fn on_pane_event(
        &mut self,
        ev: &StatsPaneEvent,
        again: impl Fn(StatsPaneEvent, &mut App) + 'static,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        match ev {
            StatsPaneEvent::Packet(n) | StatsPaneEvent::Look(n) => {
                if let Err(e) = self.go_to_packet(u64::from(*n), cx) {
                    window.push_notification(Notification::info(e), cx);
                }
            }
            StatsPaneEvent::Filter(f) => self.use_filter(f, true, window, cx),
            StatsPaneEvent::Menu {
                filter,
                frame,
                text,
                at,
            } => {
                let current = self.filter.read(cx).value().to_string();
                let shell = cx.weak_entity();
                let (filter, frame, text) = (filter.clone(), *frame, text.clone());
                self.open_context(*at, window, cx, move |m: PopupMenu, window, cx| {
                    let m = filter_menus(m, &shell, &filter, &current, window, cx);
                    let m = match frame {
                        Some(n) => m.item(item("Go to First Packet", true, move |_, cx| {
                            again(StatsPaneEvent::Packet(n), cx)
                        })),
                        None => m,
                    };
                    m.separator()
                        .item(copy("Copy Row", Some(text)))
                        .item(copy("Copy as Filter", Some(filter)))
                });
            }
            StatsPaneEvent::Close | StatsPaneEvent::Resize | StatsPaneEvent::Save { .. } => {}
        }
        cx.notify();
    }
}
