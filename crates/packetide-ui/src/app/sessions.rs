//! The pane with the DoIP and SOME/IP sessions, in the place that Statistics has.

use super::*;
use crate::panes::sessions_view::SessionsView;
use crate::panes::stats_view::StatsPaneEvent;

pub(super) struct SessionsPane {
    pub(super) view: Entity<SessionsView>,
    _sub: Subscription,
}

impl Shell {
    pub(super) fn act_sessions(
        &mut self,
        timeline: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.capture.is_none() || self.screen != Screen::Analyzer {
            return;
        }
        if self.streaming.is_some() {
            self.close_stream(window, cx);
        }
        self.statistics = None;
        let view = match &self.sessions {
            Some(s) => s.view.clone(),
            None => {
                let view = cx.new(SessionsView::new);
                let sub = cx.subscribe_in(&view, window, Self::on_sessions);
                self.sessions = Some(SessionsPane {
                    view: view.clone(),
                    _sub: sub,
                });
                view
            }
        };
        view.update(cx, |v, cx| v.set_timeline(timeline, cx));
        self.sync_sessions(cx);
        window.focus(&view.read(cx).focus.clone(), cx);
        cx.notify();
    }

    /// Tells the pane which worker answers.
    pub(super) fn sync_sessions(&mut self, cx: &mut Context<Self>) {
        let Some(s) = &self.sessions else { return };
        let d = self.dissection();
        s.view.update(cx, |v, cx| v.sync(d, cx));
    }

    fn on_sessions(
        &mut self,
        view: &Entity<SessionsView>,
        ev: &StatsPaneEvent,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        // The packets are to be seen: the pane leaves the list its room.
        if matches!(ev, StatsPaneEvent::Packet(_) | StatsPaneEvent::Filter(_)) {
            view.update(cx, |v, _| v.big = false);
        }
        match ev {
            StatsPaneEvent::Close => {
                self.sessions = None;
                window.focus(&self.table.read(cx).focus.clone(), cx);
                cx.notify();
            }
            // It may be hidden by the filter; then the list stays where it is.
            StatsPaneEvent::Look(n) => {
                let _ = self.go_to_packet(u64::from(*n), cx);
            }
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
}
