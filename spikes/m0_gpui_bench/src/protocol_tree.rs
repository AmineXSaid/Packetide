//! Lazy depth-0 100,000-node protocol dissector tree with O(depth * log K) visible-row indexing.
//!
//! - `new(frame_no)` and `set_selected_frame(frame_no)` allocate **only the 5 depth-0 protocol roots**
//!   (`allocated_nodes() == 5`); children are materialized lazily on `toggle_expand`.
//! - Each materialized internal node maintains `child_prefix_sums: Vec<u32>` so
//!   `node_at_visible_row()` uses binary search (`partition_point`) and descends even a 50,000-child
//!   flat node in `O(depth * log K)`.

use crate::hex_view::HEX_TOTAL_BYTES;
use crate::packet_store::PacketSummaryRow;

pub const TREE_TOTAL_NODES: usize = 100_000;

const NUM_GROUPS: u32 = 10;
const BATCHES_PER_GROUP: u32 = 10;
const PDUS_PER_BATCH: u32 = 10;
const TOTAL_PDUS: u32 = NUM_GROUPS * BATCHES_PER_GROUP * PDUS_PER_BATCH; // 1000
const REMAINING_APP_LEAVES: u32 = 98_835; // 5 + 10 + 8 + 14 + 18 + 10 + 100 + 1000 + 98835 = 100_000

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TreeNodeKind {
    FrameRoot,
    FrameField(u8),
    EthRoot,
    EthField(u8),
    Ipv4Root,
    Ipv4Field(u8),
    TcpRoot,
    TcpField(u8),
    AppRoot,
    AppGroup(u16),
    AppBatch(u16, u16),
    AppPdu(u16, u16, u16),
    AppField(u32),
}

#[derive(Debug, Clone)]
pub struct TreeNode {
    pub id: u32,
    pub parent: Option<u32>,
    pub children_start: u32,
    pub children_count: u32,
    pub children_materialized: bool,
    pub has_children: bool,
    pub depth: u8,
    pub expanded: bool,
    /// Number of visible rows in this subtree (1 if collapsed or leaf; 1 + sum(children) if expanded).
    pub subtree_visible: u32,
    /// Inclusive cumulative sum of direct children's `subtree_visible` for O(log K) binary search.
    pub child_prefix_sums: Vec<u32>,
    pub byte_offset: u32,
    pub byte_len: u16,
    pub kind: TreeNodeKind,
}

#[derive(Debug, Clone, Copy)]
pub struct VisibleTreeRow {
    pub node_id: u32,
    pub depth: u8,
    pub has_children: bool,
    pub expanded: bool,
    pub byte_offset: u32,
    pub byte_len: u16,
    pub kind: TreeNodeKind,
}

pub struct LazyProtocolTree {
    nodes: Vec<TreeNode>,
    root_ids: [u32; 5],
    selected_frame: u64,
    selected_pkt_snapshot: Option<PacketSummaryRow>,
    selected_node: Option<u32>,
    scroll_row: f64,
    flat_stress_mode: bool,
}

impl LazyProtocolTree {
    /// Constructs a lazy protocol tree allocating **only the 5 depth-0 roots** (`allocated_nodes() == 5`).
    pub fn new(frame_no: u64) -> Self {
        let mut tree = Self {
            nodes: Vec::with_capacity(64),
            root_ids: [0, 1, 2, 3, 4],
            selected_frame: frame_no,
            selected_pkt_snapshot: None,
            selected_node: Some(0),
            scroll_row: 0.0,
            flat_stress_mode: false,
        };
        tree.reset_to_depth0_roots();
        tree
    }

    /// Constructs a tree with a single 50,000-child flat node under Root 4 to test O(depth * log K) lookup.
    pub fn new_flat_stress(frame_no: u64, num_children: u32) -> Self {
        let mut tree = Self::new(frame_no);
        tree.flat_stress_mode = true;
        let start = tree.nodes.len() as u32;
        tree.nodes.reserve(num_children as usize);
        let mut prefix = Vec::with_capacity(num_children as usize);
        for i in 0..num_children {
            let id = tree.nodes.len() as u32;
            let byte_offset = (64 + i.wrapping_mul(16)) % (HEX_TOTAL_BYTES as u32 - 8);
            tree.nodes.push(TreeNode {
                id,
                parent: Some(4),
                children_start: 0,
                children_count: 0,
                children_materialized: true,
                has_children: false,
                depth: 1,
                expanded: false,
                subtree_visible: 1,
                child_prefix_sums: Vec::new(),
                byte_offset,
                byte_len: 8,
                kind: TreeNodeKind::AppField(i),
            });
            prefix.push(i + 1);
        }
        tree.nodes[4].children_start = start;
        tree.nodes[4].children_count = num_children;
        tree.nodes[4].children_materialized = true;
        tree.nodes[4].expanded = true;
        tree.nodes[4].subtree_visible = 1 + num_children;
        tree.nodes[4].child_prefix_sums = prefix;
        tree
    }

    fn reset_to_depth0_roots(&mut self) {
        self.nodes.clear();
        self.flat_stress_mode = false;
        let root_defs = [
            (TreeNodeKind::FrameRoot, 0u32, 66u16),
            (TreeNodeKind::EthRoot, 0, 14),
            (TreeNodeKind::Ipv4Root, 14, 20),
            (TreeNodeKind::TcpRoot, 34, 32),
            (TreeNodeKind::AppRoot, 66, 1354),
        ];
        for (i, &(kind, off, len)) in root_defs.iter().enumerate() {
            self.nodes.push(TreeNode {
                id: i as u32,
                parent: None,
                children_start: 0,
                children_count: 0,
                children_materialized: false,
                has_children: true,
                depth: 0,
                expanded: false,
                subtree_visible: 1,
                child_prefix_sums: Vec::new(),
                byte_offset: off,
                byte_len: len,
                kind,
            });
        }
        self.selected_node = Some(0);
        self.scroll_row = 0.0;
    }

    fn materialize_children(&mut self, parent_id: u32) {
        let p_idx = parent_id as usize;
        if p_idx >= self.nodes.len()
            || !self.nodes[p_idx].has_children
            || self.nodes[p_idx].children_materialized
        {
            return;
        }
        let parent_kind = self.nodes[p_idx].kind;
        let parent_depth = self.nodes[p_idx].depth;
        let child_depth = parent_depth.saturating_add(1);
        let start = self.nodes.len() as u32;

        let mut push_child =
            |kind: TreeNodeKind, has_children: bool, byte_offset: u32, byte_len: u16| {
                let id = self.nodes.len() as u32;
                self.nodes.push(TreeNode {
                    id,
                    parent: Some(parent_id),
                    children_start: 0,
                    children_count: 0,
                    children_materialized: !has_children,
                    has_children,
                    depth: child_depth,
                    expanded: false,
                    subtree_visible: 1,
                    child_prefix_sums: Vec::new(),
                    byte_offset,
                    byte_len,
                    kind,
                });
            };

        let count: u32 = match parent_kind {
            TreeNodeKind::FrameRoot => {
                for i in 0..10u32 {
                    push_child(TreeNodeKind::FrameField(i as u8), false, i * 2, 4);
                }
                10
            }
            TreeNodeKind::EthRoot => {
                for i in 0..8u32 {
                    push_child(TreeNodeKind::EthField(i as u8), false, i * 2, 4);
                }
                8
            }
            TreeNodeKind::Ipv4Root => {
                for i in 0..14u32 {
                    push_child(TreeNodeKind::Ipv4Field(i as u8), false, 14 + i * 2, 4);
                }
                14
            }
            TreeNodeKind::TcpRoot => {
                for i in 0..18u32 {
                    push_child(TreeNodeKind::TcpField(i as u8), false, 34 + i * 2, 4);
                }
                18
            }
            TreeNodeKind::AppRoot => {
                for g in 0..NUM_GROUPS {
                    let off = (66 + g * 1024) % (HEX_TOTAL_BYTES as u32 - 64);
                    push_child(TreeNodeKind::AppGroup(g as u16), true, off, 64);
                }
                NUM_GROUPS
            }
            TreeNodeKind::AppGroup(g) => {
                for b in 0..BATCHES_PER_GROUP {
                    let off = (128 + ((g as u32) * 10 + b) * 512) % (HEX_TOTAL_BYTES as u32 - 32);
                    push_child(TreeNodeKind::AppBatch(g, b as u16), true, off, 32);
                }
                BATCHES_PER_GROUP
            }
            TreeNodeKind::AppBatch(g, b) => {
                for p in 0..PDUS_PER_BATCH {
                    let pdu_linear = (g as u32) * 100 + (b as u32) * 10 + p;
                    let off = (256 + pdu_linear * 256) % (HEX_TOTAL_BYTES as u32 - 16);
                    push_child(TreeNodeKind::AppPdu(g, b, p as u16), true, off, 16);
                }
                PDUS_PER_BATCH
            }
            TreeNodeKind::AppPdu(g, b, p) => {
                let pdu_idx = (g as u32) * 100 + (b as u32) * 10 + (p as u32);
                let base_leaves = REMAINING_APP_LEAVES / TOTAL_PDUS;
                let extra = REMAINING_APP_LEAVES % TOTAL_PDUS;
                let leaf_count = base_leaves + u32::from(pdu_idx < extra);
                let base_seq = pdu_idx * base_leaves + pdu_idx.min(extra);
                for l in 0..leaf_count {
                    let field_seq = base_seq + l;
                    let byte_offset =
                        (64 + field_seq.wrapping_mul(16)) % (HEX_TOTAL_BYTES as u32 - 8);
                    push_child(
                        TreeNodeKind::AppField(field_seq),
                        false,
                        byte_offset,
                        4 + ((l & 3) as u16) * 2,
                    );
                }
                leaf_count
            }
            _ => 0,
        };

        let mut prefix = Vec::with_capacity(count as usize);
        for i in 1..=count {
            prefix.push(i);
        }

        let parent = &mut self.nodes[p_idx];
        parent.children_start = start;
        parent.children_count = count;
        parent.children_materialized = true;
        parent.child_prefix_sums = prefix;
    }

    fn rebuild_prefix_sums_and_vis(&mut self, idx: usize) {
        let node = &self.nodes[idx];
        if !node.expanded || node.children_count == 0 {
            self.nodes[idx].subtree_visible = 1;
            return;
        }
        let start = node.children_start as usize;
        let count = node.children_count as usize;
        let mut prefix = std::mem::take(&mut self.nodes[idx].child_prefix_sums);
        prefix.clear();
        prefix.reserve(count);
        let mut running = 0u32;
        for c in 0..count {
            running += self.nodes[start + c].subtree_visible;
            prefix.push(running);
        }
        self.nodes[idx].child_prefix_sums = prefix;
        self.nodes[idx].subtree_visible = 1 + running;
    }

    fn recompute_all_subtree_visible(&mut self) {
        // Every child has a strictly greater index than its parent, so reverse order is bottom-up.
        for idx in (0..self.nodes.len()).rev() {
            self.rebuild_prefix_sums_and_vis(idx);
        }
    }

    #[inline]
    pub fn allocated_nodes(&self) -> usize {
        self.nodes.len()
    }

    #[inline]
    pub fn total_nodes(&self) -> usize {
        if self.flat_stress_mode {
            self.nodes.len()
        } else {
            TREE_TOTAL_NODES
        }
    }

    #[inline]
    pub fn visible_row_count(&self) -> usize {
        self.root_ids
            .iter()
            .map(|&r| self.nodes[r as usize].subtree_visible as usize)
            .sum()
    }

    #[inline]
    pub fn selected_frame(&self) -> u64 {
        self.selected_frame
    }

    #[inline]
    pub fn selected_pkt_snapshot(&self) -> Option<&PacketSummaryRow> {
        self.selected_pkt_snapshot.as_ref()
    }

    pub fn set_selected_pkt_snapshot(&mut self, pkt: Option<PacketSummaryRow>) {
        self.selected_pkt_snapshot = pkt;
    }

    /// Resets the tree for `frame_no`, allocating **only the 5 depth-0 protocol roots**.
    /// Selecting the already-selected frame preserves the existing expanded tree state.
    pub fn set_selected_frame(&mut self, frame_no: u64) {
        if self.selected_frame == frame_no {
            return;
        }
        self.selected_frame = frame_no;
        self.selected_pkt_snapshot = None;
        self.reset_to_depth0_roots();
    }

    #[inline]
    pub fn selected_node(&self) -> Option<u32> {
        self.selected_node
    }

    pub fn select_node(&mut self, node_id: u32) {
        if (node_id as usize) < self.nodes.len() {
            self.selected_node = Some(node_id);
        }
    }

    pub fn clear_selection(&mut self) {
        self.selected_node = None;
    }

    pub fn selected_byte_range(&self) -> Option<(usize, usize)> {
        let id = self.selected_node?;
        let n = self.nodes.get(id as usize)?;
        Some((n.byte_offset as usize, n.byte_len as usize))
    }

    #[inline]
    pub fn scroll_row(&self) -> f64 {
        self.scroll_row
    }

    pub fn set_scroll_row(&mut self, row: f64) {
        let max_row = self.visible_row_count().saturating_sub(1) as f64;
        self.scroll_row = if row.is_finite() {
            row.clamp(0.0, max_row)
        } else {
            0.0
        };
    }

    /// Toggles expand/collapse on `node_id`, lazily materializing direct children on first expand
    /// and updating ancestor `subtree_visible` + `child_prefix_sums`.
    pub fn toggle_expand(&mut self, node_id: u32) -> bool {
        let idx = node_id as usize;
        if idx >= self.nodes.len() || !self.nodes[idx].has_children {
            return false;
        }
        if !self.nodes[idx].children_materialized {
            self.materialize_children(node_id);
        }
        if self.nodes[idx].children_count == 0 {
            return false;
        }

        let now_expanded = !self.nodes[idx].expanded;
        let old_vis = self.nodes[idx].subtree_visible;
        self.nodes[idx].expanded = now_expanded;
        self.rebuild_prefix_sums_and_vis(idx);
        let new_vis = self.nodes[idx].subtree_visible;
        let delta = (new_vis as i64) - (old_vis as i64);

        let mut cur_id = node_id;
        let mut parent_opt = self.nodes[idx].parent;
        while let Some(pid) = parent_opt {
            let p_idx = pid as usize;
            if self.nodes[p_idx].expanded {
                self.nodes[p_idx].subtree_visible =
                    ((self.nodes[p_idx].subtree_visible as i64) + delta).max(1) as u32;
                let local_idx = (cur_id - self.nodes[p_idx].children_start) as usize;
                for v in &mut self.nodes[p_idx].child_prefix_sums[local_idx..] {
                    *v = ((*v as i64) + delta).max(1) as u32;
                }
                cur_id = pid;
                parent_opt = self.nodes[p_idx].parent;
            } else {
                break;
            }
        }
        self.set_scroll_row(self.scroll_row);
        true
    }

    /// Materializes and expands all 100,000 nodes for the M0 stress benchmark phase.
    pub fn expand_stress_100k(&mut self) {
        self.nodes.reserve(TREE_TOTAL_NODES.saturating_sub(self.nodes.len()));
        let mut i = 0usize;
        while i < self.nodes.len() {
            if self.nodes[i].has_children {
                if !self.nodes[i].children_materialized {
                    self.materialize_children(i as u32);
                }
                if self.nodes[i].children_count > 0 {
                    self.nodes[i].expanded = true;
                }
            }
            i += 1;
        }
        self.recompute_all_subtree_visible();
        self.set_scroll_row(self.scroll_row);
    }

    pub fn expand_all_dissectors(&mut self) {
        self.expand_stress_100k();
    }

    /// Collapses Root 4 back down while keeping Roots 0..=3 expanded (if materialized).
    pub fn collapse_app_dissector(&mut self) {
        if self.nodes.len() > 4 {
            for node in &mut self.nodes[4..] {
                node.expanded = false;
            }
            self.recompute_all_subtree_visible();
            self.set_scroll_row(self.scroll_row);
        }
    }

    pub fn node(&self, node_id: u32) -> Option<&TreeNode> {
        self.nodes.get(node_id as usize)
    }

    /// Maps a flattened `visible_row` in `0..visible_row_count()` to its `VisibleTreeRow`
    /// in `O(depth * log K)` using `child_prefix_sums` binary search (`partition_point`).
    pub fn node_at_visible_row(&self, visible_row: usize) -> Option<VisibleTreeRow> {
        let mut remaining = visible_row as u32;
        for &root_id in &self.root_ids {
            let root = &self.nodes[root_id as usize];
            if remaining < root.subtree_visible {
                return Some(self.descend(root_id, remaining));
            }
            remaining -= root.subtree_visible;
        }
        None
    }

    fn descend(&self, mut node_id: u32, mut remaining: u32) -> VisibleTreeRow {
        loop {
            let node = &self.nodes[node_id as usize];
            if remaining == 0 || !node.expanded || node.children_count == 0 {
                return VisibleTreeRow {
                    node_id: node.id,
                    depth: node.depth,
                    has_children: node.has_children,
                    expanded: node.expanded,
                    byte_offset: node.byte_offset,
                    byte_len: node.byte_len,
                    kind: node.kind,
                };
            }
            remaining -= 1;
            let idx = node.child_prefix_sums.partition_point(|&cum| cum <= remaining);
            if idx >= node.child_prefix_sums.len() {
                return VisibleTreeRow {
                    node_id: node.id,
                    depth: node.depth,
                    has_children: node.has_children,
                    expanded: node.expanded,
                    byte_offset: node.byte_offset,
                    byte_len: node.byte_len,
                    kind: node.kind,
                };
            }
            let prev_cum = if idx == 0 {
                0
            } else {
                node.child_prefix_sums[idx - 1]
            };
            remaining -= prev_cum;
            node_id = node.children_start + (idx as u32);
        }
    }

    pub fn format_node_label(
        &self,
        row: &VisibleTreeRow,
        pkt: Option<&PacketSummaryRow>,
        out: &mut String,
    ) {
        let mut src_buf = String::new();
        let mut dst_buf = String::new();
        self.format_node_label_into(row, pkt, out, &mut src_buf, &mut dst_buf);
    }

    pub fn format_node_label_into(
        &self,
        row: &VisibleTreeRow,
        pkt: Option<&PacketSummaryRow>,
        out: &mut String,
        src_scratch: &mut String,
        dst_scratch: &mut String,
    ) {
        use std::fmt::Write;
        out.clear();
        let pkt = pkt.or(self.selected_pkt_snapshot.as_ref());
        let frame_no = pkt.map_or(self.selected_frame, |p| p.frame_no);
        let len = pkt.map_or(0u16, |p| p.length);
        let sp = pkt.map_or(0u16, |p| p.src_port);
        let dp = pkt.map_or(0u16, |p| p.dst_port);
        let seq = pkt.map_or(0u32, |p| p.seq_tag);
        let proto = pkt.map_or("Pending", |p| p.proto.as_str());

        let format_src = |buf: &mut String| {
            buf.clear();
            if let Some(p) = pkt {
                p.format_src_addr(buf);
            } else {
                buf.push_str("<loading>");
            }
        };
        let format_dst = |buf: &mut String| {
            buf.clear();
            if let Some(p) = pkt {
                p.format_dst_addr(buf);
            } else {
                buf.push_str("<loading>");
            }
        };

        match row.kind {
            TreeNodeKind::FrameRoot => {
                if pkt.is_some() {
                    let _ = write!(
                        out,
                        "Frame {}: {} bytes on wire ({} bits), {} bytes captured (100k-node lazy tree)",
                        frame_no,
                        len,
                        u32::from(len) * 8,
                        len
                    );
                } else {
                    let _ = write!(
                        out,
                        "Frame {}: awaiting LZ4 chunk decode (100k-node lazy tree)",
                        frame_no
                    );
                }
            }
            TreeNodeKind::FrameField(i) => match i {
                0 => {
                    let _ = write!(out, "Interface id: 0 (eth0)");
                }
                1 => {
                    let _ = write!(out, "Encapsulation type: Ethernet (1)");
                }
                2 => {
                    let _ = write!(out, "Arrival Time: Dec 19, 2026 15:13:14.418920 UTC");
                }
                3 => {
                    let _ = write!(out, "Frame Number: {}", frame_no);
                }
                4 => {
                    let _ = write!(
                        out,
                        "Frame Length: {} bytes ({} bits)",
                        len,
                        u32::from(len) * 8
                    );
                }
                5 => {
                    let _ = write!(out, "Capture Length: {} bytes", len);
                }
                6 => {
                    let _ = write!(out, "Frame is marked: False");
                }
                7 => {
                    let _ = write!(out, "Frame is ignored: False");
                }
                8 => {
                    let _ = write!(out, "Protocols in frame: eth:ethertype:ip:tcp:tls");
                }
                _ => {
                    let _ = write!(out, "Coloring Rule Name: {}", proto);
                }
            },
            TreeNodeKind::EthRoot => {
                let _ = write!(
                    out,
                    "Ethernet II, Src: 00:1b:21:bb:{:02x}:{:02x}, Dst: 52:54:00:12:{:02x}:{:02x}",
                    (frame_no >> 8) as u8,
                    frame_no as u8,
                    (seq >> 8) as u8,
                    seq as u8
                );
            }
            TreeNodeKind::EthField(i) => match i {
                0 => {
                    let _ = write!(
                        out,
                        "Destination: 52:54:00:12:{:02x}:{:02x}",
                        (seq >> 8) as u8,
                        seq as u8
                    );
                }
                1 => {
                    let _ = write!(
                        out,
                        "Source: 00:1b:21:bb:{:02x}:{:02x}",
                        (frame_no >> 8) as u8,
                        frame_no as u8
                    );
                }
                2 => {
                    let _ = write!(out, "Type: IPv4 (0x0800)");
                }
                _ => {
                    let _ = write!(out, "Ethernet Metadata Field #{}", i);
                }
            },
            TreeNodeKind::Ipv4Root => {
                format_src(src_scratch);
                format_dst(dst_scratch);
                let _ = write!(
                    out,
                    "Internet Protocol, Src: {}, Dst: {}",
                    src_scratch, dst_scratch
                );
            }
            TreeNodeKind::Ipv4Field(i) => match i {
                0 => {
                    let _ = write!(out, "0100 .... = Version: 4");
                }
                1 => {
                    let _ = write!(out, ".... 0101 = Header Length: 20 bytes (5)");
                }
                2 => {
                    let _ = write!(
                        out,
                        "Differentiated Services Field: 0x00 (DSCP: CS0, ECN: Not-ECT)"
                    );
                }
                3 => {
                    let _ = write!(out, "Total Length: {}", len.saturating_sub(14));
                }
                4 => {
                    let _ = write!(
                        out,
                        "Identification: 0x{:04x} ({})",
                        seq & 0xFFFF,
                        seq & 0xFFFF
                    );
                }
                5 => {
                    let _ = write!(out, "010. .... = Flags: 0x2, Don't fragment");
                }
                6 => {
                    let _ = write!(out, "Time to Live: 64");
                }
                7 => {
                    let _ = write!(out, "Protocol: TCP (6)");
                }
                8 => {
                    let _ = write!(out, "Header Checksum: 0x7ce1 [validation disabled]");
                }
                9 => {
                    format_src(src_scratch);
                    let _ = write!(out, "Source Address: {}", src_scratch);
                }
                10 => {
                    format_dst(dst_scratch);
                    let _ = write!(out, "Destination Address: {}", dst_scratch);
                }
                _ => {
                    let _ = write!(out, "IPv4 Option/Attribute #{}", i);
                }
            },
            TreeNodeKind::TcpRoot => {
                let _ = write!(
                    out,
                    "Transmission Control Protocol, Src Port: {}, Dst Port: {}, Seq: {}, Len: {}",
                    sp,
                    dp,
                    seq,
                    len.saturating_sub(54)
                );
            }
            TreeNodeKind::TcpField(i) => match i {
                0 => {
                    let _ = write!(out, "Source Port: {}", sp);
                }
                1 => {
                    let _ = write!(out, "Destination Port: {}", dp);
                }
                2 => {
                    let _ = write!(out, "[Stream index: {}]", frame_no % 4096);
                }
                3 => {
                    let _ = write!(out, "Sequence Number (raw): {}", seq);
                }
                4 => {
                    let _ = write!(
                        out,
                        "Acknowledgment Number (raw): {}",
                        seq.wrapping_add(1460)
                    );
                }
                5 => {
                    let _ = write!(out, "1000 .... = Header Length: 32 bytes (8)");
                }
                6 => {
                    let _ = write!(out, "Flags: 0x018 (PSH, ACK)");
                }
                7 => {
                    let _ = write!(out, "Window: 65535");
                }
                8 => {
                    let _ = write!(
                        out,
                        "Checksum: 0x{:04x} [unverified]",
                        (seq ^ 0xA55A) & 0xFFFF
                    );
                }
                9 => {
                    let _ = write!(out, "Options: (12 bytes), No-Operation (NOP), Timestamps");
                }
                _ => {
                    let _ = write!(out, "TCP Analysis Field #{}", i);
                }
            },
            TreeNodeKind::AppRoot => {
                let _ = write!(
                    out,
                    "{} Dissected Payload Tree (99,945 nested dissector nodes, click to expand)",
                    proto
                );
            }
            TreeNodeKind::AppGroup(g) => {
                let _ = write!(out, "Stream Segment Group #{} (10 record batches)", g);
            }
            TreeNodeKind::AppBatch(g, b) => {
                let _ = write!(out, "Record Batch #{}.{} (10 PDU frames)", g, b);
            }
            TreeNodeKind::AppPdu(g, b, p) => {
                let _ = write!(out, "Dissected PDU #{}.{}.{} (~99 TLV fields)", g, b, p);
            }
            TreeNodeKind::AppField(idx) => {
                let _ = write!(
                    out,
                    "TLV Field[{idx:05}]: tag=0x{:04x}, off=0x{:06x}, val=0x{:08x}",
                    idx & 0xFFFF,
                    row.byte_offset,
                    seq.wrapping_add(idx)
                );
            }
        }
    }
}
