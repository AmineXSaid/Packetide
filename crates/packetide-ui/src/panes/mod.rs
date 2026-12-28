pub mod detail_tree;
pub mod hex_view;
pub mod io_graph;
pub mod marked;
pub mod order;
pub mod packet_table;
pub mod related;
pub mod sessions_timeline;
pub mod sessions_view;
pub mod stats_table;
pub mod stats_view;
pub mod stream_view;

use gpui_kit::*;

/// The focused pane's mark: a 1 px line along its top edge, below the splitter's.
pub fn focus_line() -> impl IntoElement {
    div()
        .absolute()
        .top(px(1.0))
        .left_0()
        .right_0()
        .h(px(1.0))
        .bg(crate::theme::palette().focus)
}
