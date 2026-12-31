use std::collections::HashMap;

use gpui::{
    AnyElement, App, Entity, InteractiveElement, IntoElement, MouseButton, ParentElement,
    SharedString, Styled, Window, div, px,
};
use tc_core::{HighlightRule, Host, TerminalPrefs};
use tc_ssh::HostMonitor;
use tc_terminal::{TerminalColorScheme, TerminalView};

use crate::sftp_view::SftpTabView;
use crate::theme::ThemePalette;

/// Unique identifier for a pane inside a [`TerminalTab`].
pub type PaneId = usize;

/// Split orientation for recursive split panes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SplitAxis {
    /// Side-by-side (`Cmd+D`).
    Horizontal,
    /// Stacked top-and-bottom (`Cmd+Shift+D`).
    Vertical,
}

/// Recursive binary tree representing the split-pane layout of a terminal tab.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SplitNode {
    Leaf(PaneId),
    Split {
        axis: SplitAxis,
        first: Box<SplitNode>,
        second: Box<SplitNode>,
    },
}

impl SplitNode {
    /// Replace `target` leaf with a `Split` containing `target` and `new_pane`.
    pub fn split_leaf(&mut self, target: PaneId, axis: SplitAxis, new_pane: PaneId) -> bool {
        match self {
            SplitNode::Leaf(id) if *id == target => {
                *self = SplitNode::Split {
                    axis,
                    first: Box::new(SplitNode::Leaf(target)),
                    second: Box::new(SplitNode::Leaf(new_pane)),
                };
                true
            }
            SplitNode::Leaf(_) => false,
            SplitNode::Split { first, second, .. } => {
                first.split_leaf(target, axis, new_pane)
                    || second.split_leaf(target, axis, new_pane)
            }
        }
    }

    /// Remove `target` leaf from the tree, collapsing its parent split if needed.
    /// Returns `None` if `self` itself was the removed leaf.
    pub fn remove_leaf(self, target: PaneId) -> Option<SplitNode> {
        match self {
            SplitNode::Leaf(id) => {
                if id == target {
                    None
                } else {
                    Some(SplitNode::Leaf(id))
                }
            }
            SplitNode::Split {
                axis,
                first,
                second,
            } => {
                let first_res = first.remove_leaf(target);
                let second_res = second.remove_leaf(target);
                match (first_res, second_res) {
                    (None, None) => None,
                    (Some(node), None) | (None, Some(node)) => Some(node),
                    (Some(f), Some(s)) => Some(SplitNode::Split {
                        axis,
                        first: Box::new(f),
                        second: Box::new(s),
                    }),
                }
            }
        }
    }

    /// Return the first (leftmost/topmost) leaf in the tree.
    pub fn first_leaf(&self) -> PaneId {
        match self {
            SplitNode::Leaf(id) => *id,
            SplitNode::Split { first, .. } => first.first_leaf(),
        }
    }

    /// Total number of leaf panes in this tree.
    pub fn leaf_count(&self) -> usize {
        match self {
            SplitNode::Leaf(_) => 1,
            SplitNode::Split { first, second, .. } => first.leaf_count() + second.leaf_count(),
        }
    }
}

/// Terminal tab holding a recursive split-pane tree of `TerminalView` entities
/// with optional Broadcast Input mode.
pub struct TerminalTab {
    pub root: SplitNode,
    pub panes: HashMap<PaneId, Entity<TerminalView>>,
    pub pane_titles: HashMap<PaneId, SharedString>,
    pub active_pane: PaneId,
    next_pane_id: PaneId,
    pub broadcast_input: bool,
    pub ssh_host: Option<Host>,
    pub host_monitor: Option<HostMonitor>,
    pub show_monitor: bool,
    pub sftp_view: Option<Entity<SftpTabView>>,
    pub show_sftp: bool,
}

impl TerminalTab {
    pub fn new(title: SharedString, view: Entity<TerminalView>) -> Self {
        let mut panes = HashMap::new();
        panes.insert(0, view);
        let mut pane_titles = HashMap::new();
        pane_titles.insert(0, title);
        Self {
            root: SplitNode::Leaf(0),
            panes,
            pane_titles,
            active_pane: 0,
            next_pane_id: 1,
            broadcast_input: false,
            ssh_host: None,
            host_monitor: None,
            show_monitor: false,
            sftp_view: None,
            show_sftp: false,
        }
    }

    /// Attach SSH host metadata and a live [`HostMonitor`] to this terminal tab.
    pub fn with_ssh(mut self, host: Host, monitor: HostMonitor) -> Self {
        self.ssh_host = Some(host);
        self.host_monitor = Some(monitor);
        self.show_monitor = true;
        self
    }

    pub fn toggle_monitor(&mut self) {
        self.show_monitor = !self.show_monitor;
    }

    /// Replace the active pane's terminal view (closing its previous session).
    pub fn replace_active_pane(
        &mut self,
        title: SharedString,
        new_view: Entity<TerminalView>,
        cx: &App,
    ) {
        if let Some(old_view) = self.panes.insert(self.active_pane, new_view) {
            old_view.read(cx).close_session();
        }
        self.pane_titles.insert(self.active_pane, title);
    }

    /// Split the currently active pane along `axis` and focus the new pane.
    pub fn split_active(
        &mut self,
        axis: SplitAxis,
        title: SharedString,
        new_view: Entity<TerminalView>,
    ) -> PaneId {
        let id = self.next_pane_id;
        self.next_pane_id += 1;
        if self.root.split_leaf(self.active_pane, axis, id) {
            self.panes.insert(id, new_view);
            self.pane_titles.insert(id, title);
            self.active_pane = id;
        }
        id
    }

    /// Close a specific pane. Returns `true` if no panes remain (tab should be closed).
    pub fn close_pane(&mut self, id: PaneId, cx: &App) -> bool {
        if let Some(view) = self.panes.remove(&id) {
            view.read(cx).close_session();
        }
        self.pane_titles.remove(&id);

        let root = std::mem::replace(&mut self.root, SplitNode::Leaf(0));
        match root.remove_leaf(id) {
            Some(new_root) => {
                self.root = new_root;
                if self.active_pane == id || !self.panes.contains_key(&self.active_pane) {
                    self.active_pane = self.root.first_leaf();
                }
                false
            }
            None => true,
        }
    }

    /// Close the active pane. Returns `true` if the entire tab is now empty.
    pub fn close_active_pane(&mut self, cx: &App) -> bool {
        self.close_pane(self.active_pane, cx)
    }

    pub fn set_active_pane(&mut self, id: PaneId) {
        if self.panes.contains_key(&id) {
            self.active_pane = id;
        }
    }

    pub fn toggle_broadcast(&mut self) {
        self.broadcast_input = !self.broadcast_input;
    }

    pub fn pane_count(&self) -> usize {
        self.panes.len()
    }

    pub fn active_view(&self) -> Option<Entity<TerminalView>> {
        self.panes.get(&self.active_pane).cloned()
    }

    /// Send raw bytes to all panes if `broadcast_input` is ON, else only the active pane.
    pub fn send_to_targets(&self, bytes: Vec<u8>, cx: &App) {
        if bytes.is_empty() {
            return;
        }
        if self.broadcast_input {
            for view in self.panes.values() {
                view.read(cx).send_bytes(bytes.clone());
            }
        } else if let Some(view) = self.panes.get(&self.active_pane) {
            view.read(cx).send_bytes(bytes);
        }
    }

    /// Update the color scheme of every open terminal pane in this tab.
    pub fn set_color_scheme(&self, scheme: TerminalColorScheme, cx: &mut App) {
        for view in self.panes.values() {
            view.update(cx, |v, cx| v.set_color_scheme(scheme, cx));
        }
    }

    /// Update terminal behavior preferences of every open terminal pane in this tab.
    pub fn set_prefs(&self, prefs: TerminalPrefs, cx: &mut App) {
        for view in self.panes.values() {
            view.update(cx, |v, cx| v.set_prefs(prefs.clone(), cx));
        }
    }

    /// Update keyword highlight rules of every open terminal pane in this tab.
    pub fn set_highlight_rules(&self, rules: Vec<HighlightRule>, cx: &mut App) {
        for view in self.panes.values() {
            view.update(cx, |v, cx| v.set_highlight_rules(rules.clone(), cx));
        }
    }

    /// Gracefully close all terminal sessions in this tab.
    pub fn close_all(&self, cx: &App) {
        for view in self.panes.values() {
            view.read(cx).close_session();
        }
    }

    /// Render the recursive split-pane tree with active/broadcast borders and pane headers.
    pub fn render_node<FSelect, FClose>(
        &self,
        node: &SplitNode,
        tab_id: usize,
        palette: ThemePalette,
        on_select: &FSelect,
        on_close: &FClose,
    ) -> AnyElement
    where
        FSelect: Fn(PaneId, &mut Window, &mut App) + Clone + 'static,
        FClose: Fn(PaneId, &mut Window, &mut App) + Clone + 'static,
    {
        match node {
            SplitNode::Leaf(pane_id) => {
                let id = *pane_id;
                let is_active = self.active_pane == id;
                let broadcast = self.broadcast_input;
                let show_header = self.panes.len() > 1 || broadcast;
                let title = self
                    .pane_titles
                    .get(&id)
                    .cloned()
                    .unwrap_or_else(|| SharedString::from("Terminal"));

                let border_color = if broadcast {
                    palette.warning
                } else if is_active && self.panes.len() > 1 {
                    palette.accent
                } else {
                    palette.border
                };

                let select_cb = on_select.clone();
                let close_cb = on_close.clone();

                let mut pane_div = div()
                    .id(("split-pane", tab_id * 1000 + id))
                    .flex()
                    .flex_col()
                    .flex_1()
                    .size_full()
                    .min_w(px(120.0))
                    .min_h(px(80.0))
                    .overflow_hidden()
                    .border_1()
                    .border_color(border_color)
                    .on_mouse_down(MouseButton::Left, move |_, window, cx| {
                        select_cb(id, window, cx);
                    });

                if show_header {
                    pane_div = pane_div.child(
                        div()
                            .flex()
                            .flex_row()
                            .items_center()
                            .justify_between()
                            .h(px(24.0))
                            .px(px(8.0))
                            .bg(if broadcast {
                                palette.warning_soft
                            } else if is_active {
                                palette.tab_active
                            } else {
                                palette.titlebar
                            })
                            .border_b_1()
                            .border_color(palette.border)
                            .text_xs()
                            .child(
                                div()
                                    .flex()
                                    .flex_row()
                                    .items_center()
                                    .gap(px(6.0))
                                    .text_color(if broadcast {
                                        palette.warning
                                    } else if is_active {
                                        palette.text
                                    } else {
                                        palette.text_muted
                                    })
                                    .child(title)
                                    .child(if broadcast {
                                        div()
                                            .px(px(4.0))
                                            .rounded(px(3.0))
                                            .bg(palette.warning)
                                            .text_color(gpui::rgb(0x111318))
                                            .child("BROADCAST")
                                    } else {
                                        div()
                                    }),
                            )
                            .child(
                                div()
                                    .id(("close-pane", tab_id * 1000 + id))
                                    .px(px(4.0))
                                    .rounded(px(3.0))
                                    .text_color(palette.text_muted)
                                    .hover(|s| s.bg(palette.hover).text_color(palette.text))
                                    .cursor_pointer()
                                    .on_mouse_down(MouseButton::Left, move |_, window, cx| {
                                        cx.stop_propagation();
                                        close_cb(id, window, cx);
                                    })
                                    .child("×"),
                            ),
                    );
                }

                if let Some(view) = self.panes.get(&id) {
                    pane_div = pane_div.child(
                        div()
                            .flex_1()
                            .size_full()
                            .overflow_hidden()
                            .child(view.clone()),
                    );
                }

                pane_div.into_any_element()
            }
            SplitNode::Split {
                axis,
                first,
                second,
            } => {
                let container = match axis {
                    SplitAxis::Horizontal => div().flex().flex_row().flex_1().size_full().gap(px(2.0)),
                    SplitAxis::Vertical => div().flex().flex_col().flex_1().size_full().gap(px(2.0)),
                };
                container
                    .overflow_hidden()
                    .child(self.render_node(first, tab_id, palette, on_select, on_close))
                    .child(self.render_node(second, tab_id, palette, on_select, on_close))
                    .into_any_element()
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_node_tree_operations() {
        let mut root = SplitNode::Leaf(0);
        assert_eq!(root.leaf_count(), 1);
        assert_eq!(root.first_leaf(), 0);

        // Split 0 horizontally -> Split(0, 1)
        assert!(root.split_leaf(0, SplitAxis::Horizontal, 1));
        assert_eq!(root.leaf_count(), 2);

        // Split 1 vertically -> Split(0, Split(1, 2))
        assert!(root.split_leaf(1, SplitAxis::Vertical, 2));
        assert_eq!(root.leaf_count(), 3);

        // Remove 1 -> Split(0, 2)
        let root = root.remove_leaf(1).expect("tree should remain");
        assert_eq!(root.leaf_count(), 2);
        assert_eq!(root.first_leaf(), 0);

        // Remove 0 -> Leaf(2)
        let root = root.remove_leaf(0).expect("leaf 2 should remain");
        assert_eq!(root, SplitNode::Leaf(2));

        // Remove 2 -> None
        assert!(root.remove_leaf(2).is_none());
    }
}
