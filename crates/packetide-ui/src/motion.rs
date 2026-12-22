//! Tide's motion: 80 ms for things that answer the pointer, 120 ms for panels and dialogs,
//! nothing else. Selection, scrolling, typing and row changes are instant, and nothing moves
//! in the packet panes. With animations off in the OS (read by `gpui_kit::init`) every
//! duration is zero.

use std::time::Duration;

use gpui_kit::component::theme::Theme;
use gpui_kit::{Animation, App};

use crate::theme::tide;

/// What a transition is for. Pick by intent, never by duration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Motion {
    /// Menus, tooltips, popovers, tree expand, things leaving.
    Quick,
    /// A screen, panel, dialog or badge arrives.
    Calm,
}

/// Pure spec, kept separate from GPUI so it can be unit-tested.
pub fn spec(m: Motion, reduce_motion: bool) -> Duration {
    Duration::from_millis(match m {
        _ if reduce_motion => tide::motion::INSTANT,
        Motion::Quick => tide::motion::QUICK,
        Motion::Calm => tide::motion::CALM,
    })
}

pub fn duration(m: Motion, cx: &App) -> Duration {
    spec(m, cx.reduce_motion())
}

/// A GPUI [`Animation`] for `m`, easing out. Under reduced motion it lasts 1 ms, so the end
/// state is drawn on the next frame.
pub fn animation(m: Motion, cx: &App) -> Animation {
    let easing = Theme::global(cx).motion_tokens().easing_enter.clone();
    Animation::new(duration(m, cx).max(Duration::from_millis(1)))
        .with_easing(move |t| easing.sample(t))
}

/// Gives gpui-kit's own components (menus, dialogs, tooltips) the same durations.
pub fn install(theme: &mut Theme) {
    theme.motion.duration_fast = spec(Motion::Quick, false);
    theme.motion.duration_normal = spec(Motion::Calm, false);
    theme.motion.duration_slow = spec(Motion::Calm, false);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn durations_follow_the_design_system() {
        assert_eq!(spec(Motion::Quick, false), Duration::from_millis(80));
        assert_eq!(spec(Motion::Calm, false), Duration::from_millis(120));
        for m in [Motion::Quick, Motion::Calm] {
            assert_eq!(spec(m, true), Duration::ZERO, "{m:?}");
        }
    }
}
