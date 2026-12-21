//! Tokyo Night theme for gpui-kit plus Packetide's own palette for the custom panes.
//!
//! Chrome colours come from `themes/tokyonight.json` through gpui-kit's theme system. The packet
//! panes paint themselves, so they read [`Palette`], which mirrors the same values.

use std::borrow::Cow;
use std::rc::Rc;

use gpui_kit::component::theme::{Theme, ThemeConfig, ThemeMode, ThemeSet};
use gpui_kit::{App, Hsla, rgb, rgba};

const THEME_JSON: &str = include_str!("../themes/tokyonight.json");

const FONTS: [&[u8]; 5] = [
    include_bytes!("../assets/fonts/Geist-Regular.ttf"),
    include_bytes!("../assets/fonts/Geist-Medium.ttf"),
    include_bytes!("../assets/fonts/Geist-SemiBold.ttf"),
    include_bytes!("../assets/fonts/GeistMono-Regular.ttf"),
    include_bytes!("../assets/fonts/GeistMono-Medium.ttf"),
];

pub const UI_FONT: &str = "Geist";
pub const MONO_FONT: &str = "Geist Mono";

/// Embeds Geist, then makes Tokyo Night the active dark theme.
pub fn install(cx: &mut App) {
    let fonts = FONTS.iter().map(|b| Cow::Borrowed(*b)).collect();
    if let Err(err) = cx.text_system().add_fonts(fonts) {
        eprintln!("packetide: could not load embedded fonts, using system fonts: {err:#}");
    }
    let set: ThemeSet = serde_json::from_str(THEME_JSON).expect("bundled theme JSON is valid");
    let config: Rc<ThemeConfig> = Rc::new(set.themes.into_iter().next().expect("one theme"));
    Theme::global_mut(cx).apply_config(&config);
    Theme::change(ThemeMode::Dark, None, cx);
}

/// Colours the custom-painted panes use. Same values as `tokyonight.json`.
#[derive(Clone, Copy)]
#[allow(dead_code)] // full palette mirrors the theme JSON
pub struct Palette {
    pub bg: Hsla,
    pub bg_dark: Hsla,
    pub surface: Hsla,
    pub border: Hsla,
    pub row_border: Hsla,
    pub fg: Hsla,
    pub muted: Hsla,
    pub subtle: Hsla,
    pub selection: Hsla,
    pub accent: Hsla,
    pub accent_soft: Hsla,
    pub red: Hsla,
    pub orange: Hsla,
    pub yellow: Hsla,
    pub green: Hsla,
    pub cyan: Hsla,
    pub magenta: Hsla,
    pub highlight: Hsla,
    pub on_accent: Hsla,
}

pub const PALETTE: fn() -> Palette = || Palette {
    bg: rgb(0x1a1b26).into(),
    bg_dark: rgb(0x16161e).into(),
    surface: rgb(0x1f2335).into(),
    border: rgb(0x292e42).into(),
    row_border: rgba(0x292e4280).into(),
    fg: rgb(0xc0caf5).into(),
    muted: rgb(0x8f98c4).into(),
    subtle: rgb(0x565f89).into(),
    selection: rgb(0x283457).into(),
    accent: rgb(0x7aa2f7).into(),
    accent_soft: rgba(0x7aa2f733).into(),
    red: rgb(0xf7768e).into(),
    orange: rgb(0xff9e64).into(),
    yellow: rgb(0xe0af68).into(),
    green: rgb(0x9ece6a).into(),
    cyan: rgb(0x7dcfff).into(),
    magenta: rgb(0xbb9af7).into(),
    highlight: rgb(0x7aa2f7).into(),
    on_accent: rgb(0x16161e).into(),
};
