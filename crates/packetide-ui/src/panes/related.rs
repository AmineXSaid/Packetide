//! The marks left of the packet numbers, as in Wireshark: the selected packet's conversation
//! as a line from its first packet to its last (dashed past packets that aren't in it), and
//! the packets the selected one refers to.

use std::collections::{HashMap, HashSet};

use gpui_kit::*;
use packetide_engine::{About, Relation};

/// Where the marks are, from the row's left edge, and half their width.
const MID: f32 = 11.0;
const HALF: f32 = 5.0;

/// What the selected packet belongs to.
pub struct Related {
    pub frame: u64,
    pub about: About,
    frames: HashMap<u64, Relation>,
    /// The conversation's packets, while the rows don't say so yet.
    members: HashSet<u32>,
}

/// A row's part of the conversation's line.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Line {
    Start,
    Through,
    Past,
    End,
}

impl Related {
    pub fn new(frame: u64, about: About) -> Self {
        let mut frames = HashMap::new();
        for (f, r) in &about.related {
            // Of several relations the last counts, as in Wireshark.
            if let Some(f) = f.checked_sub(1) {
                frames.insert(u64::from(f), *r);
            }
            match r {
                Relation::Request => frames.insert(frame, Relation::Response),
                Relation::Response => frames.insert(frame, Relation::Request),
                _ => None,
            };
        }
        Self {
            frame,
            members: about.members.iter().copied().collect(),
            about,
            frames,
        }
    }

    pub fn relation(&self, frame: u64) -> Option<Relation> {
        self.frames.get(&frame).copied()
    }

    /// `conversation`: the row's, None until it is known.
    pub fn line(&self, frame: u64, conversation: Option<u32>) -> Option<Line> {
        let a = &self.about;
        let n = frame + 1;
        let (first, last) = (u64::from(a.first), u64::from(a.last));
        if first == 0 || first >= last || !(first..=last).contains(&n) {
            return None;
        }
        Some(if n == first {
            Line::Start
        } else if n == last {
            Line::End
        } else if match conversation {
            Some(c) => c == a.conversation,
            None if self.members.is_empty() => return None,
            None => self.members.contains(&u32::try_from(n).ok()?),
        } {
            Line::Through
        } else {
            Line::Past
        })
    }
}

pub fn paint_line(line: Line, row: Bounds<Pixels>, color: Hsla, window: &mut Window) {
    let x = row.origin.x + px(MID);
    let (top, h) = (row.origin.y, row.size.height);
    let mid = top + (h / 2.0).floor();
    let mut bar = |x: Pixels, y: Pixels, w: Pixels, h: Pixels| {
        window.paint_quad(fill(Bounds::new(point(x, y), size(w, h)), color));
    };
    let one = px(1.0);
    match line {
        Line::Start => {
            bar(x, mid, px(HALF), one);
            bar(x, mid, one, top + h - mid);
        }
        Line::End => {
            bar(x, mid, px(HALF), one);
            bar(x, top, one, mid - top);
        }
        Line::Through => bar(x, top, one, h),
        Line::Past => {
            let mut y = px(1.0);
            while y < h {
                bar(x, top + y, one, px(3.0).min(h - y));
                y += px(6.0);
            }
        }
    }
}

/// An arrow to the right for a request, to the left for a response, a check for what is
/// acknowledged, chevrons for a retransmission, a dot for anything else.
pub fn paint_relation(r: Relation, row: Bounds<Pixels>, color: Hsla, window: &mut Window) {
    let mid = point(
        row.origin.x + px(MID + 0.5),
        row.origin.y + (row.size.height / 2.0).floor() + px(0.5),
    );
    let at = |x: f32, y: f32| point(mid.x + px(x), mid.y + px(y));
    let shape = |points: &[(f32, f32)], filled: bool, window: &mut Window| {
        let mut b = if filled {
            PathBuilder::fill()
        } else {
            PathBuilder::stroke(px(1.5))
        };
        b.move_to(at(points[0].0, points[0].1));
        for p in &points[1..] {
            b.line_to(at(p.0, p.1));
        }
        if filled {
            b.close();
        }
        if let Ok(path) = b.build() {
            window.paint_path(path, color);
        }
    };
    let head = |tip: f32, dir: f32, window: &mut Window| {
        let back = tip - 4.0 * dir;
        shape(&[(tip, 0.0), (back, -3.5), (back, 3.5)], true, window);
    };
    match r {
        Relation::Request | Relation::Response => {
            let dir = if r == Relation::Request { 1.0 } else { -1.0 };
            head(HALF * dir, dir, window);
            let from = if dir > 0.0 { -HALF } else { -1.0 };
            let tail = Bounds::new(at(from, -0.75), size(px(HALF + 1.0), px(1.5)));
            window.paint_quad(fill(tail, color));
        }
        Relation::RetransPrev | Relation::RetransNext => {
            let dir = if r == Relation::RetransPrev {
                1.0
            } else {
                -1.0
            };
            head(HALF * dir, dir, window);
            head(0.5 * dir, dir, window);
        }
        Relation::Ack => shape(&[(-4.0, 0.0), (-1.0, 3.0), (4.5, -3.5)], false, window),
        Relation::DupAck => {
            shape(&[(-4.0, -2.0), (-1.0, 1.0), (4.5, -5.5)], false, window);
            shape(&[(-4.0, 2.0), (-1.0, 5.0), (4.5, -1.5)], false, window);
        }
        Relation::Other => {
            let dot = Bounds::new(at(-2.5, -2.5), size(px(5.0), px(5.0)));
            window.paint_quad(fill(dot, color).corner_radii(px(2.5)));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Line, Related};
    use packetide_engine::{About, Relation};

    #[test]
    fn the_line_runs_from_the_first_packet_to_the_last() {
        let about = About {
            conversation: 4,
            first: 2,
            last: 5,
            related: vec![(3, Relation::Response), (0, Relation::Other)],
            ..Default::default()
        };
        let r = Related::new(1, about);
        let at = |f, c| r.line(f, c);
        assert_eq!(at(0, Some(4)), None);
        assert_eq!(at(1, None), Some(Line::Start));
        assert_eq!(at(2, Some(4)), Some(Line::Through));
        assert_eq!(at(3, Some(9)), Some(Line::Past));
        assert_eq!(at(3, None), None);
        assert_eq!(at(4, None), Some(Line::End));
        // While capturing, the worker names the conversation's packets instead.
        let live = Related::new(
            1,
            About {
                members: vec![2, 4, 5],
                ..r.about.clone()
            },
        );
        assert_eq!(live.line(2, None), Some(Line::Past));
        assert_eq!(live.line(3, None), Some(Line::Through));
        assert_eq!(at(5, Some(4)), None);
        // The one it names is the response, so the selected one is the request.
        assert_eq!(r.relation(2), Some(Relation::Response));
        assert_eq!(r.relation(1), Some(Relation::Request));
        assert_eq!(r.relation(3), None);
    }
}
