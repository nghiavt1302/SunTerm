use std::cell::RefCell;
use std::rc::Rc;

use gpui::{
    App, Bounds, ClipboardItem, Context, FocusHandle, Focusable, Hsla, InteractiveElement,
    IntoElement, KeyDownEvent, MouseButton, MouseDownEvent, MouseMoveEvent, MouseUpEvent,
    ParentElement, Pixels, Render, SharedString, StatefulInteractiveElement, Styled, Window,
    canvas, div, prelude::FluentBuilder, px,
};

use crate::actions::{Copy, Cut, Paste, Redo, SelectAll, Undo};
use crate::theme::SharedTheme;

type EditorCallback = Rc<dyn Fn(&mut Window, &mut App) + 'static>;

const MAX_UNDO_ENTRIES: usize = 100;
const GUTTER_WIDTH: f32 = 46.0;
const CODE_PAD_LEFT: f32 = 10.0;
const LINE_HEIGHT: f32 = 19.0;
const CHAR_WIDTH: f32 = 7.5;
const FONT_SIZE: f32 = 12.5;

/// Pure UTF-8-safe multiline text buffer with cursor, selection anchor, and undo history.
/// Kept independent of GPUI `Window` so all text/cursor logic is unit-testable.
#[derive(Debug, Clone)]
struct EditorBuffer {
    text: String,
    /// Byte index in `text`, always on a valid UTF-8 char boundary and `<= text.len()`.
    cursor: usize,
    /// Optional selection anchor byte index, always on a valid UTF-8 char boundary.
    anchor: Option<usize>,
    /// Undo snapshots `(text, cursor)`, capped at `MAX_UNDO_ENTRIES`.
    undo_stack: Vec<(String, usize)>,
    /// Redo snapshots `(text, cursor)`, capped at `MAX_UNDO_ENTRIES`.
    redo_stack: Vec<(String, usize)>,
}

impl EditorBuffer {
    fn new(initial_text: String) -> Self {
        let text = normalize_line_endings(&initial_text);
        Self {
            text,
            cursor: 0,
            anchor: None,
            undo_stack: Vec::new(),
            redo_stack: Vec::new(),
        }
    }

    fn text(&self) -> &str {
        &self.text
    }

    fn set_text(&mut self, text: String) {
        self.text = normalize_line_endings(&text);
        self.cursor = 0;
        self.anchor = None;
        self.undo_stack.clear();
        self.redo_stack.clear();
    }

    fn cursor(&self) -> usize {
        self.cursor
    }

    fn clamp_boundary(&self, idx: usize) -> usize {
        clamp_char_boundary(&self.text, idx)
    }

    fn push_undo(&mut self) {
        if self.undo_stack.len() >= MAX_UNDO_ENTRIES {
            self.undo_stack.remove(0);
        }
        self.undo_stack.push((self.text.clone(), self.cursor));
        self.redo_stack.clear();
    }

    fn undo(&mut self) -> bool {
        let Some((prev_text, prev_cursor)) = self.undo_stack.pop() else {
            return false;
        };
        if self.redo_stack.len() >= MAX_UNDO_ENTRIES {
            self.redo_stack.remove(0);
        }
        self.redo_stack.push((self.text.clone(), self.cursor));
        self.text = prev_text;
        self.cursor = clamp_char_boundary(&self.text, prev_cursor);
        self.anchor = None;
        true
    }

    pub(crate) fn redo(&mut self) -> bool {
        let Some((next_text, next_cursor)) = self.redo_stack.pop() else {
            return false;
        };
        if self.undo_stack.len() >= MAX_UNDO_ENTRIES {
            self.undo_stack.remove(0);
        }
        self.undo_stack.push((self.text.clone(), self.cursor));
        self.text = next_text;
        self.cursor = clamp_char_boundary(&self.text, next_cursor);
        self.anchor = None;
        true
    }

    /// Normalized `(start, end)` selection byte range where `start < end`, or `None`.
    fn selection_range(&self) -> Option<(usize, usize)> {
        let anchor = self.clamp_boundary(self.anchor?);
        let cursor = self.clamp_boundary(self.cursor);
        if anchor == cursor {
            None
        } else if anchor < cursor {
            Some((anchor, cursor))
        } else {
            Some((cursor, anchor))
        }
    }

    fn selected_text(&self) -> Option<&str> {
        let (start, end) = self.selection_range()?;
        self.text.get(start..end)
    }

    fn collapse_empty_selection(&mut self) {
        if self.anchor == Some(self.cursor) {
            self.anchor = None;
        }
    }

    fn select_all(&mut self) {
        if self.text.is_empty() {
            self.cursor = 0;
            self.anchor = None;
        } else {
            self.anchor = Some(0);
            self.cursor = self.text.len();
        }
    }

    fn set_cursor_with_anchor(&mut self, idx: usize) {
        let idx = self.clamp_boundary(idx);
        self.cursor = idx;
        self.anchor = Some(idx);
    }

    fn set_cursor_keep_anchor(&mut self, idx: usize) {
        self.cursor = self.clamp_boundary(idx);
    }

    fn move_cursor_to(&mut self, target: usize, extend_selection: bool) {
        let target = self.clamp_boundary(target);
        if extend_selection {
            if self.anchor.is_none() {
                self.anchor = Some(self.cursor);
            }
            self.cursor = target;
            if self.anchor == Some(self.cursor) {
                self.anchor = None;
            }
        } else {
            self.cursor = target;
            self.anchor = None;
        }
    }

    fn line_count(&self) -> usize {
        self.text.bytes().filter(|&b| b == b'\n').count() + 1
    }

    /// 1-based `(line, col)` in Unicode scalar values (`char`s).
    fn cursor_line_col(&self) -> (usize, usize) {
        let cursor = self.clamp_boundary(self.cursor);
        let before = &self.text[..cursor];
        let line = before.bytes().filter(|&b| b == b'\n').count() + 1;
        let line_start = line_start_byte(&self.text, cursor);
        let col = self.text[line_start..cursor].chars().count() + 1;
        (line, col)
    }

    /// Returns `(start_byte, end_byte)` for each line (excluding the trailing `\n`).
    fn line_ranges(&self) -> Vec<(usize, usize)> {
        let mut ranges = Vec::new();
        let mut start = 0;
        for (idx, b) in self.text.bytes().enumerate() {
            if b == b'\n' {
                ranges.push((start, idx));
                start = idx + 1;
            }
        }
        ranges.push((start, self.text.len()));
        ranges
    }

    /// Converts a 0-based `(line_idx, col_chars)` pair to a valid byte offset.
    fn byte_offset_for_line_col(&self, line_idx: usize, col_chars: usize) -> usize {
        let ranges = self.line_ranges();
        let clamped_line = line_idx.min(ranges.len().saturating_sub(1));
        let (start, end) = ranges[clamped_line];
        let line_str = &self.text[start..end];
        let offset_in_line = line_str
            .char_indices()
            .nth(col_chars)
            .map(|(i, _)| i)
            .unwrap_or(line_str.len());
        start + offset_in_line
    }

    fn insert_str(&mut self, s: &str) {
        let normalized = normalize_line_endings(s);
        self.push_undo();
        if let Some((start, end)) = self.selection_range() {
            self.text.drain(start..end);
            self.cursor = start;
        }
        self.cursor = self.clamp_boundary(self.cursor);
        self.text.insert_str(self.cursor, &normalized);
        self.cursor += normalized.len();
        self.anchor = None;
    }

    fn insert_tab(&mut self) {
        self.insert_str("  ");
    }

    fn insert_newline_auto_indent(&mut self) {
        self.push_undo();
        if let Some((start, end)) = self.selection_range() {
            self.text.drain(start..end);
            self.cursor = start;
        }
        self.cursor = self.clamp_boundary(self.cursor);
        let line_start = line_start_byte(&self.text, self.cursor);
        let indent: String = self.text[line_start..self.cursor]
            .chars()
            .take_while(|&c| c == ' ' || c == '\t')
            .collect();
        let mut to_insert = String::with_capacity(1 + indent.len());
        to_insert.push('\n');
        to_insert.push_str(&indent);
        self.text.insert_str(self.cursor, &to_insert);
        self.cursor += to_insert.len();
        self.anchor = None;
    }

    fn delete_backward(&mut self) -> bool {
        if let Some((start, end)) = self.selection_range() {
            self.push_undo();
            self.text.drain(start..end);
            self.cursor = start;
            self.anchor = None;
            return true;
        }
        if self.cursor == 0 {
            return false;
        }
        self.push_undo();
        let prev = prev_char_boundary(&self.text, self.cursor);
        self.text.drain(prev..self.cursor);
        self.cursor = prev;
        self.anchor = None;
        true
    }

    fn delete_forward(&mut self) -> bool {
        if let Some((start, end)) = self.selection_range() {
            self.push_undo();
            self.text.drain(start..end);
            self.cursor = start;
            self.anchor = None;
            return true;
        }
        if self.cursor >= self.text.len() {
            return false;
        }
        self.push_undo();
        let next = next_char_boundary(&self.text, self.cursor);
        self.text.drain(self.cursor..next);
        self.anchor = None;
        true
    }

    fn move_left(&mut self, extend_selection: bool) {
        if !extend_selection {
            if let Some((start, _)) = self.selection_range() {
                self.cursor = start;
                self.anchor = None;
                return;
            }
        }
        let target = prev_char_boundary(&self.text, self.cursor);
        self.move_cursor_to(target, extend_selection);
    }

    fn move_right(&mut self, extend_selection: bool) {
        if !extend_selection {
            if let Some((_, end)) = self.selection_range() {
                self.cursor = end;
                self.anchor = None;
                return;
            }
        }
        let target = next_char_boundary(&self.text, self.cursor);
        self.move_cursor_to(target, extend_selection);
    }

    fn move_up(&mut self, extend_selection: bool) {
        let base = if !extend_selection {
            self.selection_range()
                .map(|(s, _)| s)
                .unwrap_or(self.cursor)
        } else {
            self.cursor
        };
        let base = self.clamp_boundary(base);
        let line_idx = self.text[..base].bytes().filter(|&b| b == b'\n').count();
        let line_start = line_start_byte(&self.text, base);
        let col_chars = self.text[line_start..base].chars().count();
        let target = if line_idx == 0 {
            0
        } else {
            self.byte_offset_for_line_col(line_idx - 1, col_chars)
        };
        self.move_cursor_to(target, extend_selection);
    }

    fn move_down(&mut self, extend_selection: bool) {
        let base = if !extend_selection {
            self.selection_range()
                .map(|(_, e)| e)
                .unwrap_or(self.cursor)
        } else {
            self.cursor
        };
        let base = self.clamp_boundary(base);
        let line_idx = self.text[..base].bytes().filter(|&b| b == b'\n').count();
        let line_start = line_start_byte(&self.text, base);
        let col_chars = self.text[line_start..base].chars().count();
        let target = if line_idx + 1 >= self.line_count() {
            self.text.len()
        } else {
            self.byte_offset_for_line_col(line_idx + 1, col_chars)
        };
        self.move_cursor_to(target, extend_selection);
    }

    fn move_line_start(&mut self, extend_selection: bool) {
        let target = line_start_byte(&self.text, self.cursor);
        self.move_cursor_to(target, extend_selection);
    }

    fn move_line_end(&mut self, extend_selection: bool) {
        let target = line_end_byte(&self.text, self.cursor);
        self.move_cursor_to(target, extend_selection);
    }

    fn move_file_start(&mut self, extend_selection: bool) {
        self.move_cursor_to(0, extend_selection);
    }

    fn move_file_end(&mut self, extend_selection: bool) {
        self.move_cursor_to(self.text.len(), extend_selection);
    }
}

fn normalize_line_endings(s: &str) -> String {
    if !s.contains('\r') {
        return s.to_string();
    }
    s.replace("\r\n", "\n").replace('\r', "\n")
}

fn clamp_char_boundary(s: &str, idx: usize) -> usize {
    let mut i = idx.min(s.len());
    while i > 0 && !s.is_char_boundary(i) {
        i -= 1;
    }
    i
}

fn prev_char_boundary(s: &str, idx: usize) -> usize {
    let clamped = clamp_char_boundary(s, idx);
    if clamped == 0 {
        return 0;
    }
    let mut i = clamped - 1;
    while i > 0 && !s.is_char_boundary(i) {
        i -= 1;
    }
    i
}

fn next_char_boundary(s: &str, idx: usize) -> usize {
    let clamped = clamp_char_boundary(s, idx);
    if clamped >= s.len() {
        return s.len();
    }
    let mut i = clamped + 1;
    while i < s.len() && !s.is_char_boundary(i) {
        i += 1;
    }
    i
}

fn line_start_byte(s: &str, byte_idx: usize) -> usize {
    let clamped = clamp_char_boundary(s, byte_idx);
    s[..clamped].rfind('\n').map(|pos| pos + 1).unwrap_or(0)
}

fn line_end_byte(s: &str, byte_idx: usize) -> usize {
    let clamped = clamp_char_boundary(s, byte_idx);
    s[clamped..]
        .find('\n')
        .map(|rel| clamped + rel)
        .unwrap_or(s.len())
}

/// UTF-8-safe case-insensitive search returning non-overlapping byte ranges `(start, end)` in `text`.
pub(crate) fn find_matches_case_insensitive(text: &str, query: &str) -> Vec<(usize, usize)> {
    if query.is_empty() || text.is_empty() {
        return Vec::new();
    }
    let query_lower: Vec<char> = query.chars().flat_map(char::to_lowercase).collect();
    if query_lower.is_empty() {
        return Vec::new();
    }
    let text_lower: Vec<(usize, usize, char)> = text
        .char_indices()
        .flat_map(|(byte_idx, ch)| {
            let end_idx = byte_idx + ch.len_utf8();
            ch.to_lowercase().map(move |lc| (byte_idx, end_idx, lc))
        })
        .collect();

    let qlen = query_lower.len();
    if text_lower.len() < qlen {
        return Vec::new();
    }

    let mut matches = Vec::new();
    let mut i = 0;
    while i + qlen <= text_lower.len() {
        let mut matched = true;
        for j in 0..qlen {
            if text_lower[i + j].2 != query_lower[j] {
                matched = false;
                break;
            }
        }
        if matched {
            let start = text_lower[i].0;
            let end = text_lower[i + qlen - 1].1;
            matches.push((start, end));
            i += qlen;
            while i < text_lower.len() && text_lower[i].0 < end {
                i += 1;
            }
        } else {
            i += 1;
        }
    }
    matches
}

#[derive(Default)]
struct EditorLayoutState {
    content_origin_x: Pixels,
    content_origin_y: Pixels,
}

/// Built-in multiline code editor with line numbers, auto-indent, multi-line selection,
/// clipboard integration, undo/redo history, and in-file search.
pub struct CodeEditor {
    focus_handle: FocusHandle,
    theme: SharedTheme,
    buffer: EditorBuffer,
    dragging: bool,
    layout_state: Rc<RefCell<EditorLayoutState>>,
    search_open: bool,
    search_query: String,
    search_matches: Vec<(usize, usize)>,
    active_match_idx: usize,
    on_save: Option<EditorCallback>,
    on_escape: Option<EditorCallback>,
    on_change: Option<EditorCallback>,
}

impl CodeEditor {
    pub fn new(initial_text: String, theme: SharedTheme, cx: &mut Context<Self>) -> Self {
        Self {
            focus_handle: cx.focus_handle(),
            theme,
            buffer: EditorBuffer::new(initial_text),
            dragging: false,
            layout_state: Rc::new(RefCell::new(EditorLayoutState::default())),
            search_open: false,
            search_query: String::new(),
            search_matches: Vec::new(),
            active_match_idx: 0,
            on_save: None,
            on_escape: None,
            on_change: None,
        }
    }

    pub fn on_save(mut self, cb: impl Fn(&mut Window, &mut App) + 'static) -> Self {
        self.on_save = Some(Rc::new(cb));
        self
    }

    pub fn on_escape(mut self, cb: impl Fn(&mut Window, &mut App) + 'static) -> Self {
        self.on_escape = Some(Rc::new(cb));
        self
    }

    pub fn on_change(mut self, cb: impl Fn(&mut Window, &mut App) + 'static) -> Self {
        self.on_change = Some(Rc::new(cb));
        self
    }

    pub fn text(&self) -> &str {
        self.buffer.text()
    }

    pub fn set_text(&mut self, text: String, cx: &mut Context<Self>) {
        self.buffer.set_text(text);
        if self.search_open {
            self.recompute_search_matches(true);
        } else {
            self.search_matches.clear();
            self.active_match_idx = 0;
        }
        cx.notify();
    }

    pub fn cursor_line_col(&self) -> (usize, usize) {
        self.buffer.cursor_line_col()
    }

    pub fn line_count(&self) -> usize {
        self.buffer.line_count()
    }

    pub fn focus(&self, window: &mut Window, cx: &mut App) {
        window.focus(&self.focus_handle, cx);
    }

    fn invoke_deferred(
        cb: &Option<EditorCallback>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if let Some(cb) = cb.clone() {
            window.defer(cx, move |window, cx| {
                cb(window, cx);
            });
        }
    }

    fn notify_change(&self, window: &mut Window, cx: &mut Context<Self>) {
        Self::invoke_deferred(&self.on_change, window, cx);
    }

    fn byte_offset_for_mouse(&self, pos_x: Pixels, pos_y: Pixels) -> usize {
        let layout = self.layout_state.borrow();
        let code_origin_x = layout.content_origin_x + px(GUTTER_WIDTH + CODE_PAD_LEFT);
        let local_x = (pos_x - code_origin_x).max(px(0.0));
        let local_y = (pos_y - layout.content_origin_y).max(px(0.0));

        let line_idx = (local_y / px(LINE_HEIGHT)).floor().max(0.0) as usize;
        let col_chars = (local_x / px(CHAR_WIDTH)).round().max(0.0) as usize;
        self.buffer.byte_offset_for_line_col(line_idx, col_chars)
    }

    fn do_select_all(&mut self, cx: &mut Context<Self>) {
        self.buffer.select_all();
        cx.notify();
    }

    fn do_copy(&self, cx: &mut Context<Self>) {
        if let Some(selected) = self.buffer.selected_text() {
            if !selected.is_empty() {
                cx.write_to_clipboard(ClipboardItem::new_string(selected.to_string()));
            }
        }
    }

    fn do_cut(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(selected) = self.buffer.selected_text().map(str::to_string) {
            if !selected.is_empty() {
                cx.write_to_clipboard(ClipboardItem::new_string(selected));
                if self.buffer.delete_backward() {
                    self.notify_change(window, cx);
                    cx.notify();
                }
            }
        }
    }

    fn do_paste(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(text) = cx.read_from_clipboard().and_then(|item| item.text()) {
            if !text.is_empty() {
                self.buffer.insert_str(&text);
                self.notify_change(window, cx);
                cx.notify();
            }
        }
    }

    fn do_undo(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.buffer.undo() {
            self.notify_change(window, cx);
            cx.notify();
        }
    }

    fn do_redo(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.buffer.redo() {
            self.notify_change(window, cx);
            cx.notify();
        }
    }

    fn select_active_match(&mut self) {
        if let Some(&(start, end)) = self.search_matches.get(self.active_match_idx) {
            self.buffer.set_cursor_with_anchor(start);
            self.buffer.set_cursor_keep_anchor(end);
        }
    }

    fn recompute_search_matches(&mut self, jump_to_first: bool) {
        self.search_matches =
            find_matches_case_insensitive(self.buffer.text(), &self.search_query);
        if self.search_matches.is_empty() {
            self.active_match_idx = 0;
            return;
        }
        if jump_to_first {
            self.active_match_idx = 0;
        } else {
            let anchor_pos = self
                .buffer
                .selection_range()
                .map(|(s, _)| s)
                .unwrap_or_else(|| self.buffer.cursor());
            self.active_match_idx = self
                .search_matches
                .iter()
                .position(|&(s, _)| s >= anchor_pos)
                .unwrap_or(0);
        }
        self.select_active_match();
    }

    fn open_search(&mut self, cx: &mut Context<Self>) {
        self.search_open = true;
        if let Some(selected) = self.buffer.selected_text() {
            if !selected.is_empty() && selected.len() <= 100 && !selected.contains('\n') {
                self.search_query = selected.to_string();
            }
        }
        self.recompute_search_matches(true);
        cx.notify();
    }

    fn close_search(&mut self, cx: &mut Context<Self>) {
        self.search_open = false;
        cx.notify();
    }

    fn next_match(&mut self, cx: &mut Context<Self>) {
        if self.search_matches.is_empty() {
            return;
        }
        self.active_match_idx = (self.active_match_idx + 1) % self.search_matches.len();
        self.select_active_match();
        cx.notify();
    }

    fn prev_match(&mut self, cx: &mut Context<Self>) {
        if self.search_matches.is_empty() {
            return;
        }
        let len = self.search_matches.len();
        self.active_match_idx = (self.active_match_idx + len - 1) % len;
        self.select_active_match();
        cx.notify();
    }

    fn paste_into_search(&mut self, cx: &mut Context<Self>) {
        if let Some(text) = cx.read_from_clipboard().and_then(|item| item.text()) {
            let single_line = text.lines().next().unwrap_or("");
            if !single_line.is_empty() {
                self.search_query.push_str(single_line);
                self.recompute_search_matches(false);
                cx.notify();
            }
        }
    }

    fn action_select_all(&mut self, _: &SelectAll, _window: &mut Window, cx: &mut Context<Self>) {
        if !self.search_open {
            self.do_select_all(cx);
        }
        cx.stop_propagation();
    }

    fn action_copy(&mut self, _: &Copy, _window: &mut Window, cx: &mut Context<Self>) {
        self.do_copy(cx);
        cx.stop_propagation();
    }

    fn action_cut(&mut self, _: &Cut, window: &mut Window, cx: &mut Context<Self>) {
        if !self.search_open {
            self.do_cut(window, cx);
        }
        cx.stop_propagation();
    }

    fn action_paste(&mut self, _: &Paste, window: &mut Window, cx: &mut Context<Self>) {
        if self.search_open {
            self.paste_into_search(cx);
        } else {
            self.do_paste(window, cx);
        }
        cx.stop_propagation();
    }

    fn action_undo(&mut self, _: &Undo, window: &mut Window, cx: &mut Context<Self>) {
        if !self.search_open {
            self.do_undo(window, cx);
        }
        cx.stop_propagation();
    }

    fn action_redo(&mut self, _: &Redo, window: &mut Window, cx: &mut Context<Self>) {
        if !self.search_open {
            self.do_redo(window, cx);
        }
        cx.stop_propagation();
    }

    fn handle_mouse_down(
        &mut self,
        event: &MouseDownEvent,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        window.focus(&self.focus_handle, cx);
        let idx = self.byte_offset_for_mouse(event.position.x, event.position.y);
        if event.modifiers.shift {
            self.buffer.move_cursor_to(idx, true);
        } else {
            self.buffer.set_cursor_with_anchor(idx);
        }
        self.dragging = true;
        cx.stop_propagation();
        cx.notify();
    }

    fn handle_mouse_move(
        &mut self,
        event: &MouseMoveEvent,
        _window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if !self.dragging {
            return;
        }
        let idx = self.byte_offset_for_mouse(event.position.x, event.position.y);
        if idx != self.buffer.cursor() {
            self.buffer.set_cursor_keep_anchor(idx);
            cx.notify();
        }
    }

    fn handle_mouse_up(
        &mut self,
        _event: &MouseUpEvent,
        _window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.dragging {
            self.dragging = false;
            self.buffer.collapse_empty_selection();
            cx.notify();
        }
    }

    fn handle_key_down(
        &mut self,
        event: &KeyDownEvent,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let ks = &event.keystroke;
        let mods = ks.modifiers;

        if mods.platform && ks.key.eq_ignore_ascii_case("f") {
            self.open_search(cx);
            cx.stop_propagation();
            return;
        }

        if self.search_open {
            if mods.platform {
                if ks.key.eq_ignore_ascii_case("v") {
                    self.paste_into_search(cx);
                }
                cx.stop_propagation();
                return;
            }
            match ks.key.as_str() {
                "escape" => {
                    self.close_search(cx);
                }
                "enter" => {
                    if mods.shift {
                        self.prev_match(cx);
                    } else {
                        self.next_match(cx);
                    }
                }
                "backspace" => {
                    if self.search_query.pop().is_some() {
                        self.recompute_search_matches(false);
                        cx.notify();
                    }
                }
                _ if !mods.control => {
                    let ch = ks
                        .key_char
                        .as_deref()
                        .filter(|s| !s.is_empty() && !s.chars().all(|c| c.is_control()))
                        .or_else(|| {
                            if ks.key == "space" {
                                Some(" ")
                            } else if ks.key.chars().count() == 1 {
                                Some(ks.key.as_str())
                            } else {
                                None
                            }
                        });
                    if let Some(text) = ch {
                        self.search_query.push_str(text);
                        self.recompute_search_matches(false);
                        cx.notify();
                    }
                }
                _ => {}
            }
            cx.stop_propagation();
            return;
        }

        if mods.platform {
            if ks.key.eq_ignore_ascii_case("a") {
                self.do_select_all(cx);
                cx.stop_propagation();
                return;
            }
            if ks.key.eq_ignore_ascii_case("c") {
                self.do_copy(cx);
                cx.stop_propagation();
                return;
            }
            if ks.key.eq_ignore_ascii_case("x") {
                self.do_cut(window, cx);
                cx.stop_propagation();
                return;
            }
            if ks.key.eq_ignore_ascii_case("v") {
                self.do_paste(window, cx);
                cx.stop_propagation();
                return;
            }
            if ks.key.eq_ignore_ascii_case("z") {
                if mods.shift {
                    self.do_redo(window, cx);
                } else {
                    self.do_undo(window, cx);
                }
                cx.stop_propagation();
                return;
            }
            if ks.key.eq_ignore_ascii_case("s") {
                Self::invoke_deferred(&self.on_save, window, cx);
                cx.stop_propagation();
                return;
            }
            match ks.key.as_str() {
                "left" => {
                    self.buffer.move_line_start(mods.shift);
                    cx.stop_propagation();
                    cx.notify();
                    return;
                }
                "right" => {
                    self.buffer.move_line_end(mods.shift);
                    cx.stop_propagation();
                    cx.notify();
                    return;
                }
                "up" => {
                    self.buffer.move_file_start(mods.shift);
                    cx.stop_propagation();
                    cx.notify();
                    return;
                }
                "down" => {
                    self.buffer.move_file_end(mods.shift);
                    cx.stop_propagation();
                    cx.notify();
                    return;
                }
                _ => return,
            }
        }

        match ks.key.as_str() {
            "left" => {
                self.buffer.move_left(mods.shift);
                cx.stop_propagation();
                cx.notify();
            }
            "right" => {
                self.buffer.move_right(mods.shift);
                cx.stop_propagation();
                cx.notify();
            }
            "up" => {
                self.buffer.move_up(mods.shift);
                cx.stop_propagation();
                cx.notify();
            }
            "down" => {
                self.buffer.move_down(mods.shift);
                cx.stop_propagation();
                cx.notify();
            }
            "home" => {
                self.buffer.move_line_start(mods.shift);
                cx.stop_propagation();
                cx.notify();
            }
            "end" => {
                self.buffer.move_line_end(mods.shift);
                cx.stop_propagation();
                cx.notify();
            }
            "enter" => {
                self.buffer.insert_newline_auto_indent();
                self.notify_change(window, cx);
                cx.stop_propagation();
                cx.notify();
            }
            "tab" => {
                self.buffer.insert_tab();
                self.notify_change(window, cx);
                cx.stop_propagation();
                cx.notify();
            }
            "backspace" => {
                if self.buffer.delete_backward() {
                    self.notify_change(window, cx);
                    cx.notify();
                }
                cx.stop_propagation();
            }
            "delete" => {
                if self.buffer.delete_forward() {
                    self.notify_change(window, cx);
                    cx.notify();
                }
                cx.stop_propagation();
            }
            "escape" => {
                Self::invoke_deferred(&self.on_escape, window, cx);
                cx.stop_propagation();
            }
            _ if !mods.control => {
                let ch = ks
                    .key_char
                    .as_deref()
                    .filter(|s| !s.is_empty() && !s.chars().all(|c| c.is_control()))
                    .or_else(|| {
                        if ks.key == "space" {
                            Some(" ")
                        } else if ks.key.chars().count() == 1 {
                            Some(ks.key.as_str())
                        } else {
                            None
                        }
                    });

                if let Some(text) = ch {
                    self.buffer.insert_str(text);
                    self.notify_change(window, cx);
                    cx.stop_propagation();
                    cx.notify();
                }
            }
            _ => {}
        }
    }
}

impl Focusable for CodeEditor {
    fn focus_handle(&self, _cx: &App) -> FocusHandle {
        self.focus_handle.clone()
    }
}

fn render_caret(color: Hsla) -> gpui::Div {
    div()
        .w(px(0.0))
        .h(px(LINE_HEIGHT - 3.0))
        .relative()
        .flex_shrink_0()
        .child(
            div()
                .absolute()
                .left(px(0.0))
                .top(px(0.0))
                .w(px(2.0))
                .h(px(LINE_HEIGHT - 3.0))
                .bg(color),
        )
}

impl Render for CodeEditor {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let palette = self.theme.palette();
        let focused = self.focus_handle.is_focused(window);
        let text = self.buffer.text();
        let cursor = self.buffer.cursor();
        let selection = self.buffer.selection_range();
        let (cursor_line_1based, _) = self.buffer.cursor_line_col();
        let active_line_idx = cursor_line_1based.saturating_sub(1);
        let active_line_bg = Hsla {
            a: 0.45,
            ..palette.hover
        };

        let ranges = self.buffer.line_ranges();
        let mut line_rows = Vec::with_capacity(ranges.len());

        for (line_idx, &(line_start, line_end)) in ranges.iter().enumerate() {
            let is_active = line_idx == active_line_idx;
            let line_str = &text[line_start..line_end];

            // Compute selection overlap on this line (in line-local byte offsets)
            let line_sel: Option<(usize, usize, bool)> = selection.and_then(|(s, e)| {
                if e < line_start || s > line_end {
                    return None;
                }
                if e == line_start && s == line_start {
                    return None;
                }
                let local_s = s.saturating_sub(line_start).min(line_str.len());
                let local_e = e.saturating_sub(line_start).min(line_str.len());
                let covers_newline = e > line_end;
                if local_s == local_e && !covers_newline {
                    None
                } else {
                    Some((local_s, local_e, covers_newline))
                }
            });

            let cursor_local = if focused && is_active {
                Some(cursor.saturating_sub(line_start).min(line_str.len()))
            } else {
                None
            };

            // Collect sorted unique split points within `0..=line_str.len()`
            let mut cuts = vec![0usize, line_str.len()];
            if let Some((ls, le, _)) = line_sel {
                cuts.push(ls);
                cuts.push(le);
            }
            if let Some(c) = cursor_local {
                cuts.push(c);
            }
            cuts.sort_unstable();
            cuts.dedup();

            let mut code_line = div()
                .flex_1()
                .min_w_0()
                .h(px(LINE_HEIGHT))
                .pl(px(CODE_PAD_LEFT))
                .pr(px(12.0))
                .flex()
                .flex_row()
                .items_center()
                .whitespace_nowrap()
                .text_color(palette.text)
                .when(is_active, |el| el.bg(active_line_bg));

            if cursor_local == Some(0) {
                code_line = code_line.child(render_caret(palette.accent));
            }

            for pair in cuts.windows(2) {
                let seg_start = pair[0];
                let seg_end = pair[1];
                if seg_start < seg_end {
                    let slice = &line_str[seg_start..seg_end];
                    let is_selected = line_sel
                        .map(|(ls, le, _)| seg_start >= ls && seg_end <= le)
                        .unwrap_or(false);
                    let seg_text: SharedString = slice.to_string().into();
                    if is_selected {
                        code_line = code_line.child(
                            div()
                                .h(px(LINE_HEIGHT))
                                .flex()
                                .items_center()
                                .bg(palette.accent_soft)
                                .child(seg_text),
                        );
                    } else {
                        code_line = code_line.child(seg_text);
                    }
                }
                if cursor_local == Some(seg_end) && seg_end > 0 {
                    code_line = code_line.child(render_caret(palette.accent));
                }
            }

            // Show selection extending across the newline at the end of this line
            if let Some((_, _, true)) = line_sel {
                code_line = code_line.child(
                    div()
                        .w(px(CHAR_WIDTH))
                        .h(px(LINE_HEIGHT))
                        .bg(palette.accent_soft),
                );
            }

            let line_num: SharedString = (line_idx + 1).to_string().into();
            let row = div()
                .w_full()
                .h(px(LINE_HEIGHT))
                .flex()
                .flex_row()
                .items_center()
                .child(
                    div()
                        .w(px(GUTTER_WIDTH))
                        .flex_shrink_0()
                        .h(px(LINE_HEIGHT))
                        .pr(px(8.0))
                        .flex()
                        .items_center()
                        .justify_end()
                        .bg(palette.sidebar)
                        .border_r_1()
                        .border_color(palette.border)
                        .text_color(if is_active {
                            palette.text
                        } else {
                            palette.text_muted
                        })
                        .child(line_num),
                )
                .child(code_line);

            line_rows.push(row);
        }

        let layout_state = self.layout_state.clone();
        let search_open = self.search_open;
        let search_query = self.search_query.clone();
        let match_counter: SharedString = if self.search_matches.is_empty() {
            "0/0".into()
        } else {
            format!("{}/{}", self.active_match_idx + 1, self.search_matches.len()).into()
        };

        div()
            .id(("code-editor", cx.entity_id().as_u64() as usize))
            .track_focus(&self.focus_handle)
            .flex_1()
            .min_h_0()
            .w_full()
            .flex()
            .flex_col()
            .bg(palette.input_bg)
            .on_action(cx.listener(Self::action_select_all))
            .on_action(cx.listener(Self::action_copy))
            .on_action(cx.listener(Self::action_cut))
            .on_action(cx.listener(Self::action_paste))
            .on_action(cx.listener(Self::action_undo))
            .on_action(cx.listener(Self::action_redo))
            .on_key_down(cx.listener(Self::handle_key_down))
            .when(search_open, |el| {
                let query_display = if search_query.is_empty() {
                    div()
                        .flex()
                        .flex_row()
                        .items_center()
                        .gap(px(2.0))
                        .child(div().w(px(1.5)).h(px(13.0)).bg(palette.accent))
                        .child(
                            div()
                                .text_color(palette.text_muted)
                                .child("Type to search..."),
                        )
                } else {
                    div()
                        .flex()
                        .flex_row()
                        .items_center()
                        .child(
                            div()
                                .text_color(palette.text)
                                .child(SharedString::from(search_query.clone())),
                        )
                        .child(div().w(px(1.5)).h(px(13.0)).bg(palette.accent))
                };

                el.child(
                    div()
                        .w_full()
                        .h(px(32.0))
                        .flex_shrink_0()
                        .px(px(10.0))
                        .bg(palette.surface)
                        .border_b_1()
                        .border_color(palette.border)
                        .flex()
                        .flex_row()
                        .items_center()
                        .gap(px(8.0))
                        .text_size(px(12.0))
                        .on_mouse_down(MouseButton::Left, |_, _, cx| {
                            cx.stop_propagation();
                        })
                        .child(
                            div()
                                .flex_shrink_0()
                                .text_color(palette.text_muted)
                                .child("Find:"),
                        )
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .h(px(22.0))
                                .px(px(6.0))
                                .rounded(px(4.0))
                                .bg(palette.input_bg)
                                .border_1()
                                .border_color(palette.border)
                                .flex()
                                .flex_row()
                                .items_center()
                                .overflow_hidden()
                                .whitespace_nowrap()
                                .child(query_display),
                        )
                        .child(
                            div()
                                .flex_shrink_0()
                                .px(px(6.0))
                                .py(px(2.0))
                                .rounded(px(4.0))
                                .bg(palette.input_bg)
                                .text_color(palette.text_muted)
                                .text_size(px(11.0))
                                .child(match_counter),
                        )
                        .child(
                            div()
                                .id("editor-search-prev")
                                .flex_shrink_0()
                                .px(px(5.0))
                                .py(px(2.0))
                                .rounded(px(4.0))
                                .cursor_pointer()
                                .text_color(palette.text_muted)
                                .hover(|s| s.bg(palette.hover).text_color(palette.text))
                                .on_mouse_down(
                                    MouseButton::Left,
                                    cx.listener(|this, _, _, cx| {
                                        cx.stop_propagation();
                                        this.prev_match(cx);
                                    }),
                                )
                                .child("▲"),
                        )
                        .child(
                            div()
                                .id("editor-search-next")
                                .flex_shrink_0()
                                .px(px(5.0))
                                .py(px(2.0))
                                .rounded(px(4.0))
                                .cursor_pointer()
                                .text_color(palette.text_muted)
                                .hover(|s| s.bg(palette.hover).text_color(palette.text))
                                .on_mouse_down(
                                    MouseButton::Left,
                                    cx.listener(|this, _, _, cx| {
                                        cx.stop_propagation();
                                        this.next_match(cx);
                                    }),
                                )
                                .child("▼"),
                        )
                        .child(
                            div()
                                .id("editor-search-close")
                                .flex_shrink_0()
                                .px(px(5.0))
                                .py(px(2.0))
                                .rounded(px(4.0))
                                .cursor_pointer()
                                .text_color(palette.text_muted)
                                .hover(|s| s.bg(palette.hover).text_color(palette.text))
                                .on_mouse_down(
                                    MouseButton::Left,
                                    cx.listener(|this, _, _, cx| {
                                        cx.stop_propagation();
                                        this.close_search(cx);
                                    }),
                                )
                                .child("✕"),
                        ),
                )
            })
            .child(
                div()
                    .id(("code-editor-scroll", cx.entity_id().as_u64() as usize))
                    .flex_1()
                    .min_h_0()
                    .w_full()
                    .overflow_y_scroll()
                    .font_family("Menlo")
                    .text_size(px(FONT_SIZE))
                    .line_height(px(LINE_HEIGHT))
                    .cursor_text()
                    .on_mouse_down(MouseButton::Left, cx.listener(Self::handle_mouse_down))
                    .on_mouse_move(cx.listener(Self::handle_mouse_move))
                    .on_mouse_up(MouseButton::Left, cx.listener(Self::handle_mouse_up))
                    .on_mouse_up_out(MouseButton::Left, cx.listener(Self::handle_mouse_up))
                    .child(
                        div()
                            .relative()
                            .w_full()
                            .min_h_full()
                            .flex()
                            .flex_col()
                            .child(
                                canvas(
                                    move |bounds: Bounds<Pixels>,
                                          _window: &mut Window,
                                          _cx: &mut App| {
                                        let mut state = layout_state.borrow_mut();
                                        state.content_origin_x = bounds.origin.x;
                                        state.content_origin_y = bounds.origin.y;
                                    },
                                    |_bounds, _prepaint, _window, _cx| {},
                                )
                                .absolute()
                                .inset_0(),
                            )
                            .children(line_rows),
                    ),
            )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn editor_insert_enter_auto_indent_and_utf8() {
        let mut buf = EditorBuffer::new("  fn main() {\r\n    let s = \"héllo🚀\";".to_string());
        // Line endings normalized on construction
        assert_eq!(buf.text(), "  fn main() {\n    let s = \"héllo🚀\";");

        // Move to end of file and press Enter -> auto-indents with 4 spaces
        buf.move_file_end(false);
        buf.insert_newline_auto_indent();
        assert_eq!(buf.text(), "  fn main() {\n    let s = \"héllo🚀\";\n    ");

        // Insert UTF-8 text and Tab (2 spaces)
        buf.insert_tab();
        buf.insert_str("println!(\"xin chào\");");
        assert_eq!(
            buf.text(),
            "  fn main() {\n    let s = \"héllo🚀\";\n      println!(\"xin chào\");"
        );

        // Delete backward over UTF-8 char
        buf.move_left(false); // before ';'
        buf.move_left(false); // before ')'
        buf.move_left(false); // before '"'
        buf.move_left(false); // before 'o'
        assert!(buf.delete_backward()); // deletes 'à'
        assert!(buf.text().contains("xin cho"));
        assert!(buf.text().is_char_boundary(buf.cursor()));
    }

    #[test]
    fn editor_navigation_selection_replace_and_undo() {
        let mut buf = EditorBuffer::new("alpha\nbeta\ngamma".to_string());

        // Down to "beta", select to end of line
        buf.move_down(false);
        assert_eq!(buf.cursor_line_col(), (2, 1));
        buf.move_line_end(true);
        assert_eq!(buf.selected_text(), Some("beta"));

        // Replace selection
        buf.insert_str("BETA_2");
        assert_eq!(buf.text(), "alpha\nBETA_2\ngamma");
        assert_eq!(buf.selection_range(), None);

        // Select all & delete
        buf.select_all();
        assert_eq!(buf.selected_text(), Some("alpha\nBETA_2\ngamma"));
        assert!(buf.delete_forward());
        assert_eq!(buf.text(), "");

        // Undo restores deleted text, second undo restores "beta"
        assert!(buf.undo());
        assert_eq!(buf.text(), "alpha\nBETA_2\ngamma");
        assert!(buf.undo());
        assert_eq!(buf.text(), "alpha\nbeta\ngamma");
        assert!(!buf.undo());

        // Home / End / Cmd+Up / Cmd+Down with Shift selection
        buf.move_file_end(false);
        assert_eq!(buf.cursor_line_col(), (3, 6));
        buf.move_line_start(true);
        assert_eq!(buf.selected_text(), Some("gamma"));
        buf.move_file_start(true);
        assert_eq!(buf.selected_text(), Some("alpha\nbeta\ngamma"));

        // Undo stack cap at 100 entries
        for i in 0..120 {
            buf.insert_str(&format!("{i}"));
        }
        assert_eq!(buf.undo_stack.len(), MAX_UNDO_ENTRIES);
    }

    #[test]
    fn editor_cursor_line_col_and_line_count() {
        let mut buf = EditorBuffer::new(String::new());
        assert_eq!(buf.line_count(), 1);
        assert_eq!(buf.cursor_line_col(), (1, 1));

        buf.set_text("héllo\r\nworld\r\n🚀end".to_string());
        assert_eq!(buf.line_count(), 3);
        assert_eq!(buf.cursor_line_col(), (1, 1));

        // Move right 2 chars: 'h', 'é' -> col 3 (1-based)
        buf.move_right(false);
        buf.move_right(false);
        assert_eq!(buf.cursor_line_col(), (1, 3));

        // Move down to line 2, preserves col 3
        buf.move_down(false);
        assert_eq!(buf.cursor_line_col(), (2, 3));

        // Move down to line 3 ("🚀end"), col 3 -> after "🚀e"
        buf.move_down(false);
        assert_eq!(buf.cursor_line_col(), (3, 3));

        // Move to end of line 3 ("🚀end" has 4 chars -> col 5)
        buf.move_line_end(false);
        assert_eq!(buf.cursor_line_col(), (3, 5));

        // Move up to line 2 ("world" has 5 chars -> col 5)
        buf.move_up(false);
        assert_eq!(buf.cursor_line_col(), (2, 5));
    }

    #[test]
    fn editor_redo_restores_undone_changes_and_clears_on_edit() {
        let mut buf = EditorBuffer::new("hello".to_string());
        buf.move_file_end(false);
        buf.insert_str(" world");
        buf.insert_str("!");
        assert_eq!(buf.text(), "hello world!");
        assert!(!buf.redo());

        // Undo twice
        assert!(buf.undo());
        assert_eq!(buf.text(), "hello world");
        assert!(buf.undo());
        assert_eq!(buf.text(), "hello");

        // Redo restores both changes in order
        assert!(buf.redo());
        assert_eq!(buf.text(), "hello world");
        assert_eq!(buf.cursor(), "hello world".len());
        assert!(buf.redo());
        assert_eq!(buf.text(), "hello world!");
        assert_eq!(buf.cursor(), "hello world!".len());
        assert!(!buf.redo());

        // Undo once then perform a new edit -> redo stack must be cleared
        assert!(buf.undo());
        assert_eq!(buf.text(), "hello world");
        buf.insert_str("?");
        assert_eq!(buf.text(), "hello world?");
        assert!(!buf.redo());

        // set_text clears redo stack
        assert!(buf.undo());
        assert!(!buf.redo_stack.is_empty());
        buf.set_text("fresh".to_string());
        assert!(!buf.redo());
    }

    #[test]
    fn find_matches_case_insensitive_ascii_and_empty() {
        assert!(find_matches_case_insensitive("", "foo").is_empty());
        assert!(find_matches_case_insensitive("hello world", "").is_empty());
        assert!(find_matches_case_insensitive("", "").is_empty());
        assert!(find_matches_case_insensitive("abc", "abcd").is_empty());

        let text = "Foo bar FOO\nbaz foo";
        let matches = find_matches_case_insensitive(text, "foo");
        assert_eq!(matches, vec![(0, 3), (8, 11), (16, 19)]);
        for &(s, e) in &matches {
            assert!(text[s..e].eq_ignore_ascii_case("foo"));
        }

        // Non-overlapping matches
        assert_eq!(find_matches_case_insensitive("aaaaa", "aa"), vec![(0, 2), (2, 4)]);

        // UTF-8 safe matching with accented & multi-byte chars
        let utf8_text = "🚀 Café and CAFÉ";
        let utf8_matches = find_matches_case_insensitive(utf8_text, "café");
        assert_eq!(utf8_matches.len(), 2);
        assert_eq!(&utf8_text[utf8_matches[0].0..utf8_matches[0].1], "Café");
        assert_eq!(&utf8_text[utf8_matches[1].0..utf8_matches[1].1], "CAFÉ");
    }
}
