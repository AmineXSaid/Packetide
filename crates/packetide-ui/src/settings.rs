//! How the app looks (theme, density, layout, data text size) and how much memory the analysis
//! may use. Kept as a small JSON file
//! next to the recent files, and readable from anywhere in the UI.

use std::path::{Path, PathBuf};
use std::sync::RwLock;

use serde::{Deserialize, Serialize};

use crate::theme::tide;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ThemeChoice {
    System,
    Dark,
    Light,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Density {
    Compact,
    Default,
    Comfortable,
}

/// How much the analysis keeps in memory (`packetide_engine::MemoryMode`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Memory {
    /// Full, until the computer runs out of memory.
    Auto,
    Full,
    Bounded,
}

impl From<Memory> for packetide_engine::MemoryMode {
    fn from(m: Memory) -> Self {
        match m {
            Memory::Auto => Self::Auto,
            Memory::Full => Self::Full,
            Memory::Bounded => Self::Bounded,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Layout {
    /// List, details, bytes, top to bottom.
    Stacked,
    /// List on the left, details above bytes on the right.
    Side,
}

/// What the Time column says, as in Wireshark's View, Time display format.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TimeFormat {
    DateTime,
    TimeOfDay,
    UtcDateTime,
    UtcTimeOfDay,
    /// Seconds since 1970.
    Epoch,
    /// Since the first packet, or the last time reference.
    SinceStart,
    SinceCaptured,
    SinceDisplayed,
}

pub const MIN_DATA: f32 = 10.0;
pub const MAX_DATA: f32 = 20.0;
const STEP: f32 = 0.5;

#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    pub theme: ThemeChoice,
    pub density: Density,
    pub layout: Layout,
    /// Data text size in px (packet list, details, bytes).
    pub data_px: f32,
    pub colorize: bool,
    pub memory: Memory,
    pub time: TimeFormat,
}

impl Default for Settings {
    fn default() -> Self {
        Self::DEFAULT
    }
}

impl Settings {
    const DEFAULT: Self = Self {
        theme: ThemeChoice::Dark,
        density: Density::Default,
        layout: Layout::Stacked,
        data_px: tide::font::DATA_DEFAULT,
        colorize: true,
        memory: Memory::Auto,
        time: TimeFormat::SinceStart,
    };

    fn sane(mut self) -> Self {
        if !self.data_px.is_finite() {
            self.data_px = tide::font::DATA_DEFAULT;
        }
        self.data_px = self.data_px.clamp(MIN_DATA, MAX_DATA);
        self
    }

    /// `steps` 0.5 px steps larger or smaller.
    pub fn zoomed(mut self, steps: i32) -> Self {
        self.data_px += steps as f32 * STEP;
        self.sane()
    }

    fn by<T>(&self, compact: T, default: T, comfortable: T) -> T {
        match self.density {
            Density::Compact => compact,
            Density::Default => default,
            Density::Comfortable => comfortable,
        }
    }

    /// Row height of the packet list and tree: the density's, or taller for zoomed text.
    pub fn row_h(&self) -> f32 {
        let d = self.by(
            tide::Density::Compact,
            tide::Density::Default,
            tide::Density::Comfortable,
        );
        d.row_height().max((self.data_px * 1.44).ceil())
    }

    pub fn hex_row_h(&self) -> f32 {
        self.by(18.0_f32, 20.0, 22.0)
            .max((self.data_px * 1.44).ceil())
    }

    pub fn menu_item_h(&self) -> f32 {
        self.by(24.0, 28.0, 32.0)
    }

    pub fn toolbar_h(&self) -> f32 {
        self.by(32.0, 36.0, 40.0)
    }

    pub fn filter_h(&self) -> f32 {
        self.by(28.0, 32.0, 36.0)
    }

    pub fn status_h(&self) -> f32 {
        self.by(22.0, 24.0, 28.0)
    }
}

static CURRENT: RwLock<Settings> = RwLock::new(Settings::DEFAULT);

pub fn get() -> Settings {
    *CURRENT.read().unwrap()
}

fn store_path() -> PathBuf {
    packetide_core::cache::default_cache_root().with_file_name("settings.json")
}

fn read(p: &Path) -> Settings {
    std::fs::read(p)
        .ok()
        .and_then(|b| serde_json::from_slice::<Settings>(&b).ok())
        .unwrap_or_default()
        .sane()
}

pub fn load() {
    *CURRENT.write().unwrap() = read(&store_path());
}

/// Makes `s` current and saves it; failing to save only loses the choice at exit.
pub fn set(s: Settings) {
    *CURRENT.write().unwrap() = s;
    let p = store_path();
    if let Some(dir) = p.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    if let Ok(json) = serde_json::to_vec_pretty(&s) {
        let tmp = p.with_extension("json.tmp");
        if std::fs::write(&tmp, json).is_ok() {
            let _ = packetide_core::cache::replace_file(&tmp, &p);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zoom_moves_in_half_steps_and_stays_in_range() {
        let s = Settings::default();
        assert_eq!(s.zoomed(1).data_px, 13.0);
        assert_eq!(s.zoomed(-100).data_px, MIN_DATA);
        assert_eq!(s.zoomed(100).data_px, MAX_DATA);
    }

    #[test]
    fn rows_follow_density_and_grow_with_zoomed_text() {
        let mut s = Settings::default();
        let h = |s: &Settings, d| Settings { density: d, ..*s }.row_h();
        assert_eq!(h(&s, Density::Compact), 18.0);
        assert_eq!(h(&s, Density::Default), 20.0);
        assert_eq!(h(&s, Density::Comfortable), 24.0);
        s.data_px = 20.0;
        assert!(h(&s, Density::Compact) >= 28.0);
    }

    #[test]
    fn a_damaged_or_partial_file_still_loads() {
        let dir = std::env::temp_dir().join(format!("packetide-settings-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("settings.json");
        assert_eq!(read(&p), Settings::default());
        std::fs::write(&p, "{\"theme\":\"light\",\"data_px\":900}").unwrap();
        let s = read(&p);
        assert_eq!((s.theme, s.data_px), (ThemeChoice::Light, MAX_DATA));
        std::fs::write(&p, "{\"theme\":").unwrap();
        assert_eq!(read(&p), Settings::default());
        std::fs::remove_dir_all(dir).unwrap();
    }
}
