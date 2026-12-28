//! Follow stream: the pane with a stream's data, in place of the details and the bytes, while
//! the packet list shows the stream's packets.

use gpui_kit::component::menu::{PopupMenu, PopupMenuItem};
use packetide_engine::{FollowEvent, StreamOf, Which};

use super::*;
use crate::panes::stream_view::{StreamEvent, StreamView};

pub(super) struct Following {
    pub(super) view: Entity<StreamView>,
    gen_: u64,
    protocol: String,
    /// The packets are filtered for this stream by this view, and were by that before.
    filter: Option<String>,
    before: String,
    run: Option<(Arc<Dissection>, u32)>,
    _task: Option<Task<()>>,
    _sub: Subscription,
}

impl Following {
    fn stop(&mut self) {
        if let Some((d, req)) = self.run.take() {
            d.engine.cancel_filter(req);
        }
    }
}

/// Follow: one item per stream that packet `f` is in.
pub(super) fn follow_menu(
    m: PopupMenu,
    title: &'static str,
    shell: &WeakEntity<Shell>,
    f: u64,
    streams: Vec<StreamOf>,
    window: &mut Window,
    cx: &mut Context<PopupMenu>,
) -> PopupMenu {
    if streams.is_empty() {
        return m.item(PopupMenuItem::new(title).disabled(true));
    }
    let shell = shell.clone();
    m.submenu(title, window, cx, move |mut m, _, _| {
        for s in &streams {
            let (shell, s) = (shell.clone(), s.clone());
            let item = PopupMenuItem::new(format!("{} stream", s.name));
            m = m.item(item.on_click(move |_, window, cx| {
                let _ = shell.update(cx, |this, cx| this.follow_packet(&s, f, window, cx));
            }));
        }
        m
    })
}

/// `filter` without the packets of `stream`.
fn without(filter: &str, stream: &str) -> String {
    match filter.trim() {
        "" => format!("!({stream})"),
        f => format!("({f}) && !({stream})"),
    }
}

impl Shell {
    /// The streams the selected packet is in, as far as is known.
    pub(super) fn streams(&self, cx: &App) -> Option<(u64, Vec<StreamOf>)> {
        let s = self.table.read(cx).state.borrow();
        let r = s.related.as_ref().filter(|r| s.selected == Some(r.frame))?;
        Some((r.frame, r.about.streams.clone()))
    }

    /// Follows the selected packet's stream of `protocol`, or of its highest one.
    pub(super) fn act_follow(
        &mut self,
        protocol: Option<&str>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let (Some(c), Some(f)) = (
            self.capture.clone(),
            self.table.read(cx).state.borrow().selected,
        ) else {
            return;
        };
        let Some(d) = c.dissection() else {
            let why = "Following a stream needs the dissection worker, which isn't running.";
            return window.push_notification(Notification::warning(why), cx);
        };
        let peek = c.entry(f).and_then(|e| c.peek_offset(&e));
        let protocol = protocol.map(String::from);
        cx.spawn_in(window, async move |this, cx| {
            let about = cx
                .background_spawn(async move { d.engine.about(f, peek, Duration::from_secs(60)) })
                .await;
            let mut streams = about.map(|a| a.streams).unwrap_or_default();
            let _ = this.update_in(cx, |this, window, cx| {
                if this.table.read(cx).state.borrow().selected != Some(f) {
                    return;
                }
                let s = match &protocol {
                    Some(p) => streams.into_iter().find(|s| s.protocol == *p),
                    None => streams.pop(),
                };
                match s {
                    Some(s) => this.follow_packet(&s, f, window, cx),
                    None => {
                        let what =
                            protocol.map_or("a".into(), |p| format!("a {}", p.to_uppercase()));
                        let why = format!("This packet isn't part of {what} stream.");
                        window.push_notification(Notification::info(why), cx);
                    }
                }
            });
        })
        .detach();
    }

    fn follow_packet(&mut self, s: &StreamOf, f: u64, window: &mut Window, cx: &mut Context<Self>) {
        self.statistics = None;
        self.sessions = None;
        let before = match self.streaming.take() {
            Some(mut old) => {
                old.stop();
                // The one from before the first stream, if the user hasn't changed it.
                let now = self.filter_shown();
                if old.filter.as_ref() == Some(&now) {
                    old.before
                } else {
                    now
                }
            }
            None => self.filter_shown(),
        };
        let view = cx.new(|cx| StreamView::new(s.name.clone(), window, cx));
        let sub = cx.subscribe_in(&view, window, Self::on_stream);
        window.focus(&view.read(cx).focus.clone(), cx);
        self.streaming = Some(Following {
            view,
            gen_: 0,
            protocol: s.protocol.clone(),
            filter: None,
            before,
            run: None,
            _task: None,
            _sub: sub,
        });
        self.follow_stream(Which::Of(f), window, cx);
        cx.notify();
    }

    pub(super) fn filter_shown(&self) -> String {
        let a = self.applied.as_ref();
        a.map(|a| a.filter.text.clone()).unwrap_or_default()
    }

    fn follow_stream(&mut self, which: Which, window: &mut Window, cx: &mut Context<Self>) {
        let gen_ = self.next_gen();
        let d = self.dissection();
        let Some(s) = &mut self.streaming else { return };
        s.stop();
        s.gen_ = gen_;
        s.view.update(cx, |v, cx| v.restart(cx));
        let Some(d) = d else {
            let why = "The dissection worker isn't running.".to_string();
            return s.view.update(cx, |v, cx| v.done(Some(why), cx));
        };
        let (tx, rx) = async_channel::unbounded::<FollowEvent>();
        let req = d.engine.follow(&s.protocol, which, move |ev| {
            let _ = tx.try_send(ev);
        });
        s.run = Some((d, req));
        s._task = Some(cx.spawn_in(window, async move |this, cx| {
            while let Ok(ev) = rx.recv().await {
                // What has come in meanwhile is laid out and shown together.
                let mut all = vec![ev];
                while let Ok(ev) = rx.try_recv() {
                    all.push(ev);
                }
                let r = this.update_in(cx, |this, window, cx| {
                    let ours = this.streaming.as_ref().is_some_and(|s| s.gen_ == gen_);
                    for ev in all.into_iter().filter(|_| ours) {
                        this.stream_event(ev, window, cx);
                    }
                    ours
                });
                if !r.unwrap_or(false) {
                    break;
                }
            }
        }));
    }

    fn stream_event(&mut self, ev: FollowEvent, window: &mut Window, cx: &mut Context<Self>) {
        let Some(s) = &mut self.streaming else { return };
        match ev {
            FollowEvent::Stream(stream) => {
                let filter = stream.filter.clone();
                s.view.update(cx, |v, cx| v.set_stream(stream, cx));
                if s.filter.as_ref() != Some(&filter) {
                    s.filter = Some(filter.clone());
                    self.use_filter(&filter, true, window, cx);
                }
            }
            FollowEvent::Data(parts) => s.view.update(cx, |v, cx| v.push(&parts, cx)),
            FollowEvent::Progress { .. } => {}
            FollowEvent::Done {
                cancelled, error, ..
            } => {
                s.run = None;
                let why = cancelled.then(|| "Stopped by another search".to_string());
                s.view.update(cx, |v, cx| v.done(error.or(why), cx));
            }
        }
    }

    fn on_stream(
        &mut self,
        view: &Entity<StreamView>,
        ev: &StreamEvent,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        match ev {
            StreamEvent::Close => self.close_stream(window, cx),
            StreamEvent::Packet(n) => {
                if let Err(e) = self.go_to_packet(u64::from(*n), cx) {
                    window.push_notification(Notification::info(e), cx);
                }
            }
            StreamEvent::Step(n, sub) => self.follow_stream(Which::Number(*n, *sub), window, cx),
            StreamEvent::Full => {
                if let Some(s) = &mut self.streaming {
                    s.stop();
                }
            }
            StreamEvent::FilterOut => {
                let Some(mut s) = self.streaming.take() else {
                    return;
                };
                s.stop();
                let filter = without(&s.before, &view.read(cx).stream().filter);
                window.focus(&self.table.read(cx).focus.clone(), cx);
                self.use_filter(&filter, true, window, cx);
            }
            StreamEvent::Save(data) => self.save_stream(view, data.clone(), window, cx),
        }
    }

    /// Closes the pane, and goes back to the filter from before.
    pub(super) fn close_stream(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(mut s) = self.streaming.take() else {
            return;
        };
        s.stop();
        window.focus(&self.table.read(cx).focus.clone(), cx);
        let running = self.job.as_ref().map(|j| j.filter.text.clone());
        if s.filter.is_some() && s.filter == running.or_else(|| Some(self.filter_shown())) {
            self.use_filter(&s.before, true, window, cx);
        }
        cx.notify();
    }

    fn save_stream(
        &mut self,
        view: &Entity<StreamView>,
        data: Vec<u8>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let protocol = self.streaming.as_ref().map(|s| s.protocol.clone());
        let number = view.read(cx).stream().number;
        let name = format!("{}-stream-{number}.txt", protocol.unwrap_or_default());
        let dir = std::env::home_dir().unwrap_or_default();
        let rx = cx.prompt_for_new_path(&dir, Some(&name));
        cx.spawn_in(window, async move |_, cx| {
            let Ok(Ok(Some(to))) = rx.await else { return };
            let name = to.file_name().unwrap_or_default();
            let name = name.to_string_lossy().into_owned();
            let r = cx
                .background_spawn(async move { std::fs::write(&to, data) })
                .await;
            let _ = cx.update(|window, cx| {
                let n = match r {
                    Ok(()) => Notification::success(format!("Saved {name}")),
                    Err(e) => Notification::error(format!("{name} couldn't be saved: {e}")),
                };
                window.push_notification(n, cx);
            });
        })
        .detach();
    }
}

#[cfg(test)]
mod tests {
    use super::without;

    #[test]
    fn a_stream_is_filtered_out() {
        assert_eq!(without(" ", "tcp.stream eq 0"), "!(tcp.stream eq 0)");
        assert_eq!(
            without("ip || arp", "tcp.stream eq 0"),
            "(ip || arp) && !(tcp.stream eq 0)"
        );
    }
}
