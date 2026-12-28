# Packetide design

- `logo/final/`: the 0x7E logo. SVG icon (standard and small), lockups, one-colour marks, PNG exports, favicon and usage rules.
- `system/`: Tide, the app's design system. `README.md` is the spec, `tokens.py` is the single source for colours and generates `tokens.json`, `theme.rs` and `contrast.txt`.
- `mockups/`: three main-window mockups built from the Tide tokens, as HTML and PNG.
- `mockups/sessions/`: three ways to show DoIP and SOME/IP sessions (table, timeline, ladder). Made by `node mock.js` there; the data in them is made up.

Regenerate tokens with `python3 system/tokens.py` (run from `system/`), and mockups with `python3 build.py && node shot.js` (run from `mockups/`).
