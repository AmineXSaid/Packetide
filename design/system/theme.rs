//! Tide theme tokens for GPUI. Values mirror `tokens.json`; edit `tokens.py`, not this file by hand.
//! Colours are 0xRRGGBB, convert with `gpui::rgb(value)` at the call site.

#[derive(Clone, Copy, Debug)]
pub struct Colors {
    pub bg_app: u32,
    pub bg_surface: u32,
    pub bg_raised: u32,
    pub bg_row_alt: u32,
    pub bg_hover: u32,
    pub bg_selected: u32,
    pub bg_selected_unfocused: u32,
    pub bg_input: u32,
    pub border_subtle: u32,
    pub border_strong: u32,
    pub text_primary: u32,
    pub text_secondary: u32,
    pub text_disabled: u32,
    pub accent: u32,
    pub accent_text: u32,
    pub on_accent: u32,
    pub focus: u32,
    pub success: u32,
    pub danger: u32,
    pub info: u32,
    pub filter_valid: u32,
    pub filter_invalid: u32,
    pub filter_warn: u32,
    pub hex_highlight: u32,
    pub hex_hover: u32,
}

pub const DARK: Colors = Colors {
    bg_app: 0x15181D,
    bg_surface: 0x1A1E24,
    bg_raised: 0x20252C,
    bg_row_alt: 0x181B21,
    bg_hover: 0x242A32,
    bg_selected: 0x3A311E,
    bg_selected_unfocused: 0x2A2F37,
    bg_input: 0x111418,
    border_subtle: 0x262B33,
    border_strong: 0x363C46,
    text_primary: 0xE6E8EB,
    text_secondary: 0xA0A7B1,
    text_disabled: 0x6E7580,
    accent: 0xF2B22E,
    accent_text: 0xF2B22E,
    on_accent: 0x1A1408,
    focus: 0xF2B22E,
    success: 0x86B092,
    danger: 0xDE8573,
    info: 0x8EAACB,
    filter_valid: 0x1C2A21,
    filter_invalid: 0x36201C,
    filter_warn: 0x33291A,
    hex_highlight: 0x4A3C1E,
    hex_hover: 0x2C3440,
};

pub const LIGHT: Colors = Colors {
    bg_app: 0xE7EAEE,
    bg_surface: 0xFFFFFF,
    bg_raised: 0xF6F7F9,
    bg_row_alt: 0xF7F8FA,
    bg_hover: 0xECEFF3,
    bg_selected: 0xFBE8BC,
    bg_selected_unfocused: 0xE3E6EB,
    bg_input: 0xFFFFFF,
    border_subtle: 0xE1E4E9,
    border_strong: 0xC6CBD3,
    text_primary: 0x1A1408,
    text_secondary: 0x545C66,
    text_disabled: 0x868D97,
    accent: 0xF2B22E,
    accent_text: 0x8A5A00,
    on_accent: 0x1A1408,
    focus: 0xA87400,
    success: 0x2F6E44,
    danger: 0xA8402E,
    info: 0x3A6390,
    filter_valid: 0xE3F3E7,
    filter_invalid: 0xFBE3DE,
    filter_warn: 0xFCF0D2,
    hex_highlight: 0xF8DE9E,
    hex_hover: 0xE4EAF2,
};

/// Spacing on a 4 px grid.
pub mod space {
    pub const S1: f32 = 4.0;
    pub const S2: f32 = 8.0;
    pub const S3: f32 = 12.0;
    pub const S4: f32 = 16.0;
    pub const S6: f32 = 24.0;
    pub const S8: f32 = 32.0;
}

pub mod radius {
    pub const NONE: f32 = 0.0;
    pub const SM: f32 = 3.0;
    pub const MD: f32 = 5.0;
    pub const LG: f32 = 8.0;
}

/// Motion in milliseconds. All become 0 when Windows animations are off.
pub mod motion {
    pub const INSTANT: u64 = 0;
    pub const QUICK: u64 = 80;
    pub const CALM: u64 = 120;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Density {
    Compact,
    Default,
    Comfortable,
}

impl Density {
    /// Row height for the packet list and tree, in logical px. Snap to device pixels at paint time.
    pub fn row_height(self) -> f32 {
        match self {
            Density::Compact => 18.0,
            Density::Default => 20.0,
            Density::Comfortable => 24.0,
        }
    }
}

pub mod font {
    pub const UI: &str = "Inter";
    pub const DATA: &str = "JetBrains Mono";
    pub const DISPLAY: &str = "Martian Mono";
    pub const UI_BODY: f32 = 13.0;
    pub const UI_LABEL: f32 = 12.0;
    pub const UI_CAPTION: f32 = 11.0;
    pub const UI_TITLE: f32 = 15.0;
    pub const DATA_DEFAULT: f32 = 12.5;
}
