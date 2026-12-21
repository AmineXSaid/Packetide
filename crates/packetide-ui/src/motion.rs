//! One table for every transition in the app (see the M1 UI plan's transition catalogue).
//!
//! Durations and curves come from gpui-kit's `MotionTokens`; reduced motion (read from the OS by
//! `gpui_kit::init`) turns every transition into an instant change.

use std::time::Duration;

use gpui_kit::component::theme::Theme;
use gpui_kit::{Animation, App};

/// What a transition is for. Pick by intent, never by duration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Motion {
    /// Something arrives: a view, dialog, popover, chip. Normal duration, enter curve.
    Enter,
    /// Something leaves. Fast, exit curve, so departures never hold the user up.
    Exit,
    /// A state swap in place: colours, crossfades, dimming. Fast, move curve.
    Swap,
    /// Something changes position or size: tab indicator, scroll, pane split. Normal, move curve.
    Move,
    /// A one-off "look here" pulse (go-to target, new Recent entry). Slow, move curve.
    Emphasis,
    /// A popover that must keep up with typing. Fast, enter curve.
    Popover,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Curve {
    Enter,
    Exit,
    Move,
}

/// Pure spec, kept separate from GPUI so it can be unit-tested.
pub fn spec(m: Motion, reduce_motion: bool) -> (Duration, Curve) {
    if reduce_motion {
        return (Duration::ZERO, Curve::Move);
    }
    let fast = Duration::from_millis(120);
    let normal = Duration::from_millis(180);
    let slow = Duration::from_millis(280);
    match m {
        Motion::Enter => (normal, Curve::Enter),
        Motion::Exit => (fast, Curve::Exit),
        Motion::Swap => (fast, Curve::Move),
        Motion::Move => (normal, Curve::Move),
        Motion::Emphasis => (slow, Curve::Move),
        Motion::Popover => (fast, Curve::Enter),
    }
}

pub fn duration(m: Motion, cx: &App) -> Duration {
    spec(m, cx.reduce_motion()).0
}

/// A GPUI [`Animation`] for `m` using the theme's curves. Under reduced motion it lasts 1 ms,
/// so the end state is drawn on the next frame.
pub fn animation(m: Motion, cx: &App) -> Animation {
    let (dur, curve) = spec(m, cx.reduce_motion());
    let tokens = Theme::global(cx).motion_tokens();
    let easing = match curve {
        Curve::Enter => tokens.easing_enter.clone(),
        Curve::Exit => tokens.easing_exit.clone(),
        Curve::Move => tokens.easing_move.clone(),
    };
    Animation::new(dur.max(Duration::from_millis(1))).with_easing(move |t| easing.sample(t))
}

/// Duration plus an owned easing function, for elements that drive their own animation
/// (smooth scroll, row flash) inside `paint`.
pub fn curve(m: Motion, cx: &App) -> (Duration, std::rc::Rc<dyn Fn(f32) -> f32>) {
    let (dur, curve) = spec(m, cx.reduce_motion());
    let tokens = Theme::global(cx).motion_tokens();
    let easing = match curve {
        Curve::Enter => tokens.easing_enter.clone(),
        Curve::Exit => tokens.easing_exit.clone(),
        Curve::Move => tokens.easing_move.clone(),
    };
    (dur, std::rc::Rc::new(move |t| easing.sample(t)))
}

/// Colour crossfade in RGB space (no hue swing between unrelated colours).
pub fn mix(a: gpui_kit::Hsla, b: gpui_kit::Hsla, t: f32) -> gpui_kit::Hsla {
    let (a, b) = (a.to_rgb(), b.to_rgb());
    gpui_kit::Rgba {
        r: lerp(a.r, b.r, t),
        g: lerp(a.g, b.g, t),
        b: lerp(a.b, b.b, t),
        a: lerp(a.a, b.a, t),
    }
    .into()
}

/// Linear interpolation helper for animators.
pub fn lerp(a: f32, b: f32, t: f32) -> f32 {
    a + (b - a) * t
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reduced_motion_makes_everything_instant() {
        for m in [
            Motion::Enter,
            Motion::Exit,
            Motion::Swap,
            Motion::Move,
            Motion::Emphasis,
            Motion::Popover,
        ] {
            assert_eq!(spec(m, true).0, Duration::ZERO, "{m:?}");
        }
    }

    #[test]
    fn exits_are_never_slower_than_enters() {
        assert!(spec(Motion::Exit, false).0 < spec(Motion::Enter, false).0);
        assert_eq!(spec(Motion::Exit, false).1, Curve::Exit);
        assert_eq!(spec(Motion::Enter, false).1, Curve::Enter);
    }

    #[test]
    fn nothing_exceeds_the_slow_token() {
        for m in [
            Motion::Enter,
            Motion::Exit,
            Motion::Swap,
            Motion::Move,
            Motion::Emphasis,
            Motion::Popover,
        ] {
            assert!(spec(m, false).0 <= Duration::from_millis(280), "{m:?}");
        }
    }
}
