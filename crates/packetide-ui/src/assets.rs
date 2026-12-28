//! Tide's own icons (1.5 px strokes, butt caps, from `design/mockups`) and the app icon, on top
//! of gpui-kit's catalog, which its components draw their inner icons from.

use std::borrow::Cow;

use gpui_kit::component::Icon;
use gpui_kit::{AssetSource, Result, SharedString};

macro_rules! assets {
    ($($name:literal),* $(,)?) => {
        const ICONS: &[(&str, &[u8])] = &[
            $((concat!("tide/", $name, ".svg"),
               include_bytes!(concat!("../assets/icons/", $name, ".svg")))),*
        ];
    };
}

assets!(
    "auto", "back", "check", "chev", "close", "color", "cols", "find", "first", "fwd", "goto",
    "last", "mark", "open", "rec", "reload", "restart", "save", "stop", "warn", "zin", "zout",
);

/// "Packetide" as the logo sets it, in outlines.
pub const WORDMARK: &str = "tide/wordmark.svg";
pub const APP_ICON: &str = "tide/icon.png";

pub struct Assets;

impl AssetSource for Assets {
    fn load(&self, path: &str) -> Result<Option<Cow<'static, [u8]>>> {
        if path == APP_ICON {
            return Ok(Some(Cow::Borrowed(include_bytes!("../assets/icon-64.png"))));
        }
        if path == WORDMARK {
            return Ok(Some(Cow::Borrowed(include_bytes!(
                "../assets/wordmark.svg"
            ))));
        }
        if let Some((_, data)) = ICONS.iter().find(|(p, _)| *p == path) {
            return Ok(Some(Cow::Borrowed(data)));
        }
        gpui_kit::assets::AllAssets.load(path)
    }

    fn list(&self, path: &str) -> Result<Vec<SharedString>> {
        gpui_kit::assets::AllAssets.list(path)
    }
}

/// Icon `name` of the Tide set.
pub fn icon(name: &'static str) -> Icon {
    debug_assert!(
        ICONS
            .iter()
            .any(|(p, _)| p.strip_prefix("tide/") == Some(&format!("{name}.svg"))),
        "no icon {name}"
    );
    Icon::empty().path(format!("tide/{name}.svg"))
}
