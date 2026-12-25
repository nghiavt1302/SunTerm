use std::cell::RefCell;
use std::rc::Rc;

use gpui::{
    App, Bounds, ClipboardItem, ContentMask, Context, FocusHandle, Focusable, Hsla,
    InteractiveElement, IntoElement, KeyDownEvent, MouseButton, MouseDownEvent, MouseMoveEvent,
    MouseUpEvent, ParentElement, Pixels, Render, ShapedLine, SharedString, Styled, TextAlign,
    TextRun, Window, canvas, div, fill, point, prelude::FluentBuilder, px, size,
};

use crate::actions::{Copy, Cut, Paste, SelectAll};
use crate::theme::SharedTheme;

type SubmitCallback = Rc<dyn Fn(String, &mut Window, &mut App) + 'static>;
type ChangeCallback = Rc<dyn Fn(&str, &mut Window, &mut App) + 'static>;
type EscapeCallback = Rc<dyn Fn(&mut Window, &mut App) + 'static>;

const BULLET_CHAR: char = '•';
const BULLET_UTF8_LEN: usize = BULLET_CHAR.len_utf8();

/// Pure UTF-8-safe single-line text buffer with cursor and selection anchor.
#[derive(Debug, Clone, Default)]
struct TextBuffer {
    value: String,
    /// Byte offset in `value` (always a valid UTF-8 char boundary).
    cursor: usize,
    /// Optional selection anchor byte offset in `value` (always a valid UTF-8 char boundary).
    selection_anchor: Option<usize>,
}

impl TextBuffer {
    fn new() -> Self {
        Self::default()
    }

    fn with_value(value: String) -> Self {
        let cursor = value.len();
        Self {
            value,
            cursor,
            selection_anchor: None,
        }
    }

    fn value(&self) -> &str {
        &self.value
    }

    fn is_empty(&self) -> bool {
        self.value.is_empty()
    }

    fn len(&self) -> usize {
        self.value.len()
    }

    fn cursor(&self) -> usize {
        self.cursor
    }

    fn set_value(&mut self, value: String) {
        self.value = value;
        self.cursor = self.value.len();
        self.selection_anchor = None;
    }

    fn clear(&mut self) {
        self.value.clear();
        self.cursor = 0;
        self.selection_anchor = None;
    }

    fn clamp_boundary(&self, idx: usize) -> usize {
        clamp_char_boundary(&self.value, idx)
    }

    /// Normalized `(start, end)` selection range where `start < end`, or `None` if no active selection.
    fn selection_range(&self) -> Option<(usize, usize)> {
        let anchor = self.clamp_boundary(self.selection_anchor?);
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
        let (s, e) = self.selection_range()?;
        self.value.get(s..e)
    }

    fn clear_selection(&mut self) {
        self.selection_anchor = None;
    }

    fn collapse_empty_selection(&mut self) {
        if self.selection_anchor == Some(self.cursor) {
            self.selection_anchor = None;
        }
    }

    fn select_all(&mut self) {
        if self.value.is_empty() {
            self.cursor = 0;
            self.selection_anchor = None;
        } else {
            self.selection_anchor = Some(0);
            self.cursor = self.value.len();
        }
    }

    fn set_cursor_with_anchor(&mut self, idx: usize) {
        let idx = self.clamp_boundary(idx);
        self.cursor = idx;
        self.selection_anchor = Some(idx);
    }

    fn set_cursor_keep_anchor(&mut self, idx: usize) {
        self.cursor = self.clamp_boundary(idx);
    }

    fn move_cursor_to(&mut self, target: usize, extend_selection: bool) {
        let target = self.clamp_boundary(target);
        if extend_selection {
            if self.selection_anchor.is_none() {
                self.selection_anchor = Some(self.cursor);
            }
            self.cursor = target;
            if self.selection_anchor == Some(self.cursor) {
                self.selection_anchor = None;
            }
        } else {
            self.cursor = target;
            self.selection_anchor = None;
        }
    }

    /// Replace the active selection (if any) with `text`, inserting at `cursor` and clearing selection.
    fn replace_selection(&mut self, text: &str) {
        if let Some((start, end)) = self.selection_range() {
            self.value.drain(start..end);
            self.cursor = start;
        }
        self.cursor = self.clamp_boundary(self.cursor);
        self.value.insert_str(self.cursor, text);
        self.cursor += text.len();
        self.selection_anchor = None;
    }

    /// Delete active selection if present, else delete the character before the cursor.
    /// Returns `true` if the buffer changed.
    fn delete_backward(&mut self) -> bool {
        if let Some((start, end)) = self.selection_range() {
            self.value.drain(start..end);
            self.cursor = start;
            self.selection_anchor = None;
            return true;
        }
        if self.cursor == 0 {
            return false;
        }
        let prev = prev_char_boundary(&self.value, self.cursor);
        self.value.drain(prev..self.cursor);
        self.cursor = prev;
        self.selection_anchor = None;
        true
    }

    /// Delete active selection if present, else delete the previous word (`Option+Backspace`).
    fn delete_word_backward(&mut self) -> bool {
        if let Some((start, end)) = self.selection_range() {
            self.value.drain(start..end);
            self.cursor = start;
            self.selection_anchor = None;
            return true;
        }
        if self.cursor == 0 {
            return false;
        }
        let prev = prev_word_boundary(&self.value, self.cursor);
        self.value.drain(prev..self.cursor);
        self.cursor = prev;
        self.selection_anchor = None;
        true
    }

    /// Delete active selection if present, else delete from start of line to cursor (`Cmd+Backspace`).
    fn delete_to_line_start(&mut self) -> bool {
        if let Some((start, end)) = self.selection_range() {
            self.value.drain(start..end);
            self.cursor = start;
            self.selection_anchor = None;
            return true;
        }
        if self.cursor == 0 {
            return false;
        }
        self.value.drain(0..self.cursor);
        self.cursor = 0;
        self.selection_anchor = None;
        true
    }

    /// Delete active selection if present, else delete the character after the cursor (`Delete`).
    fn delete_forward(&mut self) -> bool {
        if let Some((start, end)) = self.selection_range() {
            self.value.drain(start..end);
            self.cursor = start;
            self.selection_anchor = None;
            return true;
        }
        if self.cursor >= self.value.len() {
            return false;
        }
        let next = next_char_boundary(&self.value, self.cursor);
        self.value.drain(self.cursor..next);
        self.selection_anchor = None;
        true
    }

    /// Select the word (alphanumeric / `_` / `-` / `.` run) under `byte_idx`.
    fn select_word_at(&mut self, byte_idx: usize) {
        if self.value.is_empty() {
            self.cursor = 0;
            self.selection_anchor = None;
            return;
        }

        let mut idx = self.clamp_boundary(byte_idx);
        if idx == self.value.len() {
            idx = prev_char_boundary(&self.value, idx);
        }

        let Some(ch) = self.value[idx..].chars().next() else {
            return;
        };
        let target_is_word = is_word_char(ch);

        let mut start = idx;
        while start > 0 {
            let prev = prev_char_boundary(&self.value, start);
            let Some(prev_ch) = self.value.get(prev..start).and_then(|s| s.chars().next()) else {
                break;
            };
            if is_word_char(prev_ch) == target_is_word {
                start = prev;
            } else {
                break;
            }
        }

        let mut end = next_char_boundary(&self.value, idx);
        while end < self.value.len() {
            let next = next_char_boundary(&self.value, end);
            let Some(next_ch) = self.value.get(end..next).and_then(|s| s.chars().next()) else {
                break;
            };
            if is_word_char(next_ch) == target_is_word {
                end = next;
            } else {
                break;
            }
        }

        self.selection_anchor = Some(start);
        self.cursor = end;
    }

    fn move_left(&mut self, extend_selection: bool, by_word: bool, to_line_start: bool) {
        if to_line_start {
            self.move_cursor_to(0, extend_selection);
            return;
        }
        if !extend_selection && !by_word {
            if let Some((start, _)) = self.selection_range() {
                self.cursor = start;
                self.selection_anchor = None;
                return;
            }
        }
        let target = if by_word {
            prev_word_boundary(&self.value, self.cursor)
        } else {
            prev_char_boundary(&self.value, self.cursor)
        };
        self.move_cursor_to(target, extend_selection);
    }

    fn move_right(&mut self, extend_selection: bool, by_word: bool, to_line_end: bool) {
        if to_line_end {
            self.move_cursor_to(self.value.len(), extend_selection);
            return;
        }
        if !extend_selection && !by_word {
            if let Some((_, end)) = self.selection_range() {
                self.cursor = end;
                self.selection_anchor = None;
                return;
            }
        }
        let target = if by_word {
            next_word_boundary(&self.value, self.cursor)
        } else {
            next_char_boundary(&self.value, self.cursor)
        };
        self.move_cursor_to(target, extend_selection);
    }

    fn display_index_for_value_index(&self, value_byte_idx: usize, password: bool) -> usize {
        let idx = self.clamp_boundary(value_byte_idx);
        if !password {
            idx
        } else {
            self.value[..idx].chars().count() * BULLET_UTF8_LEN
        }
    }

    fn value_index_for_display_index(&self, display_byte_idx: usize, password: bool) -> usize {
        if !password {
            self.clamp_boundary(display_byte_idx)
        } else {
            let char_idx = display_byte_idx / BULLET_UTF8_LEN;
            self.value
                .char_indices()
                .nth(char_idx)
                .map(|(i, _)| i)
                .unwrap_or(self.value.len())
        }
    }
}

fn is_word_char(c: char) -> bool {
    c.is_alphanumeric() || matches!(c, '_' | '-' | '.')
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

fn prev_word_boundary(s: &str, idx: usize) -> usize {
    let mut i = clamp_char_boundary(s, idx);
    // Skip non-word chars immediately before cursor
    while i > 0 {
        let prev = prev_char_boundary(s, i);
        let Some(ch) = s.get(prev..i).and_then(|seg| seg.chars().next()) else {
            break;
        };
        if is_word_char(ch) {
            break;
        }
        i = prev;
    }
    // Skip word chars
    while i > 0 {
        let prev = prev_char_boundary(s, i);
        let Some(ch) = s.get(prev..i).and_then(|seg| seg.chars().next()) else {
            break;
        };
        if !is_word_char(ch) {
            break;
        }
        i = prev;
    }
    i
}

fn next_word_boundary(s: &str, idx: usize) -> usize {
    let mut i = clamp_char_boundary(s, idx);
    // Skip non-word chars immediately after cursor
    while i < s.len() {
        let next = next_char_boundary(s, i);
        let Some(ch) = s.get(i..next).and_then(|seg| seg.chars().next()) else {
            break;
        };
        if is_word_char(ch) {
            break;
        }
        i = next;
    }
    // Skip word chars
    while i < s.len() {
        let next = next_char_boundary(s, i);
        let Some(ch) = s.get(i..next).and_then(|seg| seg.chars().next()) else {
            break;
        };
        if !is_word_char(ch) {
            break;
        }
        i = next;
    }
    i
}

/// Cached layout state from the most recent `canvas` paint so mouse events can map
/// window X coordinates to exact character offsets.
#[derive(Default)]
struct TextLayoutState {
    shaped_line: Option<ShapedLine>,
    text_origin_x: Pixels,
    scroll_offset_x: Pixels,
}

struct PrepaintText {
    shaped: ShapedLine,
    line_height: Pixels,
    scroll_offset_x: Pixels,
    cursor_x: Pixels,
    selection_x: Option<(Pixels, Pixels)>,
    selection_color: Hsla,
    caret_color: Hsla,
    focused: bool,
}

/// Reusable single-line GPUI text input supporting full text selection (mouse drag,
/// double/triple-click, Shift+Arrow), word/line navigation, replace-on-type/delete/paste,
/// macOS Edit menu actions (`SelectAll`/`Copy`/`Cut`/`Paste`), password masking,
/// horizontal scrolling, placeholder text, and submit/change callbacks.
pub struct TextInput {
    focus_handle: FocusHandle,
    theme: SharedTheme,
    placeholder: SharedString,
    buffer: TextBuffer,
    password: bool,
    reveal_password: bool,
    dragging: bool,
    layout_state: Rc<RefCell<TextLayoutState>>,
    on_submit: Option<SubmitCallback>,
    on_change: Option<ChangeCallback>,
    on_escape: Option<EscapeCallback>,
    on_tab: Option<EscapeCallback>,
    on_shift_tab: Option<EscapeCallback>,
    on_cmd_enter: Option<EscapeCallback>,
    on_arrow_up: Option<EscapeCallback>,
    on_arrow_down: Option<EscapeCallback>,
}

impl TextInput {
    pub fn new(
        placeholder: impl Into<SharedString>,
        password: bool,
        theme: SharedTheme,
        cx: &mut Context<Self>,
    ) -> Self {
        Self {
            focus_handle: cx.focus_handle(),
            theme,
            placeholder: placeholder.into(),
            buffer: TextBuffer::new(),
            password,
            reveal_password: false,
            dragging: false,
            layout_state: Rc::new(RefCell::new(TextLayoutState::default())),
            on_submit: None,
            on_change: None,
            on_escape: None,
            on_tab: None,
            on_shift_tab: None,
            on_cmd_enter: None,
            on_arrow_up: None,
            on_arrow_down: None,
        }
    }

    pub fn with_value(mut self, value: impl Into<String>) -> Self {
        self.buffer = TextBuffer::with_value(value.into());
        self
    }

    pub fn on_submit(
        mut self,
        cb: impl Fn(String, &mut Window, &mut App) + 'static,
    ) -> Self {
        self.on_submit = Some(Rc::new(cb));
        self
    }

    pub fn on_change(
        mut self,
        cb: impl Fn(&str, &mut Window, &mut App) + 'static,
    ) -> Self {
        self.on_change = Some(Rc::new(cb));
        self
    }

    pub fn on_escape(mut self, cb: impl Fn(&mut Window, &mut App) + 'static) -> Self {
        self.on_escape = Some(Rc::new(cb));
        self
    }

    pub fn on_tab(mut self, cb: impl Fn(&mut Window, &mut App) + 'static) -> Self {
        self.on_tab = Some(Rc::new(cb));
        self
    }

    pub fn on_shift_tab(mut self, cb: impl Fn(&mut Window, &mut App) + 'static) -> Self {
        self.on_shift_tab = Some(Rc::new(cb));
        self
    }

    pub fn on_cmd_enter(mut self, cb: impl Fn(&mut Window, &mut App) + 'static) -> Self {
        self.on_cmd_enter = Some(Rc::new(cb));
        self
    }

    pub fn on_arrow_up(mut self, cb: impl Fn(&mut Window, &mut App) + 'static) -> Self {
        self.on_arrow_up = Some(Rc::new(cb));
        self
    }

    pub fn on_arrow_down(mut self, cb: impl Fn(&mut Window, &mut App) + 'static) -> Self {
        self.on_arrow_down = Some(Rc::new(cb));
        self
    }

    pub fn value(&self) -> &str {
        self.buffer.value()
    }

    pub fn selection_range(&self) -> Option<(usize, usize)> {
        self.buffer.selection_range()
    }

    pub fn replace_selection(&mut self, text: &str) {
        self.buffer.replace_selection(text);
    }

    pub fn delete_backward(&mut self) {
        self.buffer.delete_backward();
    }

    pub fn delete_forward(&mut self) {
        self.buffer.delete_forward();
    }

    pub fn set_value(&mut self, value: impl Into<String>, cx: &mut Context<Self>) {
        self.buffer.set_value(value.into());
        cx.notify();
    }

    pub fn clear(&mut self, cx: &mut Context<Self>) {
        self.buffer.clear();
        cx.notify();
    }

    pub fn focus(&self, window: &mut Window, cx: &mut App) {
        window.focus(&self.focus_handle, cx);
    }

    fn notify_change(&self, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(cb) = self.on_change.clone() {
            let val = self.buffer.value().to_string();
            window.defer(cx, move |window, cx| {
                cb(&val, window, cx);
            });
        }
    }

    fn mask_password(&self) -> bool {
        self.password && !self.reveal_password
    }

    fn index_for_mouse_x(&self, mouse_x: Pixels) -> usize {
        if self.buffer.is_empty() {
            return 0;
        }
        let layout = self.layout_state.borrow();
        let Some(shaped) = &layout.shaped_line else {
            return self.buffer.len();
        };
        let local_x = (mouse_x - layout.text_origin_x + layout.scroll_offset_x).max(px(0.0));
        let display_idx = shaped.closest_index_for_x(local_x);
        self.buffer
            .value_index_for_display_index(display_idx, self.mask_password())
    }

    fn do_select_all(&mut self, cx: &mut Context<Self>) {
        self.buffer.select_all();
        cx.notify();
    }

    fn do_copy(&mut self, cx: &mut Context<Self>) {
        if self.password || self.buffer.is_empty() {
            return;
        }
        let to_copy = self
            .buffer
            .selected_text()
            .unwrap_or_else(|| self.buffer.value())
            .to_string();
        if !to_copy.is_empty() {
            cx.write_to_clipboard(ClipboardItem::new_string(to_copy));
        }
    }

    fn do_cut(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.password || self.buffer.is_empty() {
            return;
        }
        if let Some(text) = self.buffer.selected_text().map(str::to_string) {
            cx.write_to_clipboard(ClipboardItem::new_string(text));
            self.buffer.delete_backward();
        } else {
            let text = self.buffer.value().to_string();
            cx.write_to_clipboard(ClipboardItem::new_string(text));
            self.buffer.clear();
        }
        self.notify_change(window, cx);
        cx.notify();
    }

    fn do_paste(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(text) = cx.read_from_clipboard().and_then(|item| item.text()) {
            let sanitized = text.replace(['\r', '\n'], "");
            self.buffer.replace_selection(&sanitized);
            self.notify_change(window, cx);
            cx.notify();
        }
    }

    fn action_select_all(&mut self, _: &SelectAll, _window: &mut Window, cx: &mut Context<Self>) {
        self.do_select_all(cx);
        cx.stop_propagation();
    }

    fn action_copy(&mut self, _: &Copy, _window: &mut Window, cx: &mut Context<Self>) {
        self.do_copy(cx);
        cx.stop_propagation();
    }

    fn action_cut(&mut self, _: &Cut, window: &mut Window, cx: &mut Context<Self>) {
        self.do_cut(window, cx);
        cx.stop_propagation();
    }

    fn action_paste(&mut self, _: &Paste, window: &mut Window, cx: &mut Context<Self>) {
        self.do_paste(window, cx);
        cx.stop_propagation();
    }

    fn handle_mouse_down(
        &mut self,
        event: &MouseDownEvent,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        window.focus(&self.focus_handle, cx);
        let idx = self.index_for_mouse_x(event.position.x);

        match event.click_count {
            1 => {
                if event.modifiers.shift {
                    self.buffer.move_cursor_to(idx, true);
                    self.dragging = true;
                } else {
                    self.buffer.set_cursor_with_anchor(idx);
                    self.dragging = true;
                }
            }
            2 => {
                self.buffer.select_word_at(idx);
                self.dragging = false;
            }
            _ => {
                self.buffer.select_all();
                self.dragging = false;
            }
        }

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
        let idx = self.index_for_mouse_x(event.position.x);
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

        // Cmd+A: select all
        if mods.platform && ks.key.eq_ignore_ascii_case("a") {
            self.do_select_all(cx);
            cx.stop_propagation();
            return;
        }

        // Cmd+C: copy
        if mods.platform && ks.key.eq_ignore_ascii_case("c") {
            self.do_copy(cx);
            cx.stop_propagation();
            return;
        }

        // Cmd+V: paste
        if mods.platform && ks.key.eq_ignore_ascii_case("v") {
            self.do_paste(window, cx);
            cx.stop_propagation();
            return;
        }

        // Cmd+X: cut
        if mods.platform && ks.key.eq_ignore_ascii_case("x") {
            self.do_cut(window, cx);
            cx.stop_propagation();
            return;
        }

        // Cmd+Backspace: delete to start of line
        if mods.platform && ks.key == "backspace" {
            if self.buffer.delete_to_line_start() {
                self.notify_change(window, cx);
                cx.notify();
            }
            cx.stop_propagation();
            return;
        }

        // Cmd+Left / Cmd+Right (with optional Shift): jump to start/end of line
        if mods.platform && ks.key == "left" {
            self.buffer.move_left(mods.shift, false, true);
            cx.stop_propagation();
            cx.notify();
            return;
        }
        if mods.platform && ks.key == "right" {
            self.buffer.move_right(mods.shift, false, true);
            cx.stop_propagation();
            cx.notify();
            return;
        }

        // Cmd+Enter: optional deferred callback
        if mods.platform && ks.key == "enter" {
            if let Some(cb) = self.on_cmd_enter.clone() {
                self.buffer.clear_selection();
                window.defer(cx, move |window, cx| {
                    cb(window, cx);
                });
                cx.stop_propagation();
                cx.notify();
            }
            return;
        }

        // Do not swallow other Cmd shortcuts (e.g. Cmd+K, Cmd+T, Cmd+W, Cmd+Q)
        if mods.platform {
            return;
        }

        match ks.key.as_str() {
            "left" => {
                self.buffer.move_left(mods.shift, mods.alt, false);
                cx.stop_propagation();
                cx.notify();
            }
            "right" => {
                self.buffer.move_right(mods.shift, mods.alt, false);
                cx.stop_propagation();
                cx.notify();
            }
            "home" => {
                self.buffer.move_cursor_to(0, mods.shift);
                cx.stop_propagation();
                cx.notify();
            }
            "end" => {
                self.buffer.move_cursor_to(self.buffer.len(), mods.shift);
                cx.stop_propagation();
                cx.notify();
            }
            "enter" => {
                self.buffer.clear_selection();
                if let Some(cb) = self.on_submit.clone() {
                    let val = self.buffer.value().to_string();
                    window.defer(cx, move |window, cx| {
                        cb(val, window, cx);
                    });
                }
                cx.stop_propagation();
                cx.notify();
            }
            "escape" => {
                self.buffer.clear_selection();
                if let Some(cb) = self.on_escape.clone() {
                    window.defer(cx, move |window, cx| {
                        cb(window, cx);
                    });
                }
                cx.stop_propagation();
                cx.notify();
            }
            "backspace" => {
                let changed = if mods.alt {
                    self.buffer.delete_word_backward()
                } else {
                    self.buffer.delete_backward()
                };
                if changed {
                    self.notify_change(window, cx);
                }
                cx.stop_propagation();
                cx.notify();
            }
            "delete" => {
                if self.buffer.delete_forward() {
                    self.notify_change(window, cx);
                }
                cx.stop_propagation();
                cx.notify();
            }
            "tab" => {
                if mods.shift {
                    if let Some(cb) = self.on_shift_tab.clone() {
                        window.defer(cx, move |window, cx| {
                            cb(window, cx);
                        });
                        cx.stop_propagation();
                    }
                } else if let Some(cb) = self.on_tab.clone() {
                    window.defer(cx, move |window, cx| {
                        cb(window, cx);
                    });
                    cx.stop_propagation();
                }
            }
            "up" => {
                if let Some(cb) = self.on_arrow_up.clone() {
                    window.defer(cx, move |window, cx| {
                        cb(window, cx);
                    });
                    cx.stop_propagation();
                }
            }
            "down" => {
                if let Some(cb) = self.on_arrow_down.clone() {
                    window.defer(cx, move |window, cx| {
                        cb(window, cx);
                    });
                    cx.stop_propagation();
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
                    self.buffer.replace_selection(text);
                    self.notify_change(window, cx);
                    cx.stop_propagation();
                    cx.notify();
                }
            }
            _ => {}
        }
    }
}

impl Focusable for TextInput {
    fn focus_handle(&self, _cx: &App) -> FocusHandle {
        self.focus_handle.clone()
    }
}

impl Render for TextInput {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let palette = self.theme.palette();
        let focused = self.focus_handle.is_focused(window);
        let is_empty = self.buffer.is_empty();
        let mask_password = self.mask_password();

        let display_text: SharedString = if is_empty {
            self.placeholder.clone()
        } else if mask_password {
            BULLET_CHAR
                .to_string()
                .repeat(self.buffer.value().chars().count())
                .into()
        } else {
            self.buffer.value().to_string().into()
        };

        let text_color = if is_empty {
            palette.text_muted
        } else {
            palette.text
        };

        let display_cursor_idx = if is_empty {
            0
        } else {
            self.buffer
                .display_index_for_value_index(self.buffer.cursor(), mask_password)
        };

        let display_selection = if is_empty {
            None
        } else {
            self.buffer.selection_range().map(|(s, e)| {
                (
                    self.buffer.display_index_for_value_index(s, mask_password),
                    self.buffer.display_index_for_value_index(e, mask_password),
                )
            })
        };

        let selection_color = Hsla {
            a: 0.32,
            ..palette.accent
        };
        let caret_color = palette.accent;
        let layout_state = self.layout_state.clone();

        div()
            .id(("text-input", cx.entity_id().as_u64() as usize))
            .track_focus(&self.focus_handle)
            .flex()
            .flex_row()
            .items_center()
            .w_full()
            .h(px(32.0))
            .px(px(10.0))
            .rounded(px(6.0))
            .bg(palette.input_bg)
            .border_1()
            .border_color(if focused {
                palette.accent
            } else {
                palette.border
            })
            .text_sm()
            .overflow_hidden()
            .cursor_text()
            .on_action(cx.listener(Self::action_select_all))
            .on_action(cx.listener(Self::action_copy))
            .on_action(cx.listener(Self::action_cut))
            .on_action(cx.listener(Self::action_paste))
            .on_mouse_down(MouseButton::Left, cx.listener(Self::handle_mouse_down))
            .on_mouse_move(cx.listener(Self::handle_mouse_move))
            .on_mouse_up(MouseButton::Left, cx.listener(Self::handle_mouse_up))
            .on_mouse_up_out(MouseButton::Left, cx.listener(Self::handle_mouse_up))
            .on_key_down(cx.listener(Self::handle_key_down))
            .child(
                canvas(
                    move |bounds: Bounds<Pixels>, window: &mut Window, _cx: &mut App| {
                        let style = window.text_style();
                        let font_size = style.font_size.to_pixels(window.rem_size());
                        let line_height = window.line_height();
                        let run = TextRun {
                            len: display_text.len(),
                            font: style.font(),
                            color: text_color,
                            background_color: None,
                            underline: None,
                            strikethrough: None,
                        };
                        let shaped = window.text_system().shape_line(
                            display_text.clone(),
                            font_size,
                            &[run],
                            None,
                        );

                        let safe_cursor_idx = clamp_char_boundary(&display_text, display_cursor_idx);
                        let cursor_x = if is_empty {
                            px(0.0)
                        } else {
                            shaped.x_for_index(safe_cursor_idx)
                        };

                        let selection_x = display_selection.map(|(s, e)| {
                            let safe_s = clamp_char_boundary(&display_text, s);
                            let safe_e = clamp_char_boundary(&display_text, e);
                            (shaped.x_for_index(safe_s), shaped.x_for_index(safe_e))
                        });

                        // Keep caret visible within the input viewport via horizontal scroll offset.
                        let viewport_w = bounds.size.width.max(px(1.0));
                        let caret_pad = px(2.0);
                        let mut state = layout_state.borrow_mut();
                        let mut scroll_x = state.scroll_offset_x;

                        if is_empty || shaped.width + caret_pad <= viewport_w {
                            scroll_x = px(0.0);
                        } else {
                            let max_scroll = (shaped.width + caret_pad - viewport_w).max(px(0.0));
                            scroll_x = scroll_x.min(max_scroll);
                            if cursor_x < scroll_x {
                                scroll_x = cursor_x;
                            } else if cursor_x + caret_pad > scroll_x + viewport_w {
                                scroll_x = (cursor_x + caret_pad - viewport_w).max(px(0.0));
                            }
                        }

                        state.shaped_line = if is_empty { None } else { Some(shaped.clone()) };
                        state.text_origin_x = bounds.origin.x;
                        state.scroll_offset_x = scroll_x;

                        PrepaintText {
                            shaped,
                            line_height,
                            scroll_offset_x: scroll_x,
                            cursor_x,
                            selection_x,
                            selection_color,
                            caret_color,
                            focused,
                        }
                    },
                    move |bounds: Bounds<Pixels>,
                          prepaint: PrepaintText,
                          window: &mut Window,
                          cx: &mut App| {
                        window.with_content_mask(Some(ContentMask { bounds }), |window| {
                            let text_y =
                                bounds.origin.y + (bounds.size.height - prepaint.line_height) / 2.0;
                            let text_origin_x = bounds.origin.x - prepaint.scroll_offset_x;

                            // 1. Selection highlight rectangle
                            if let Some((start_x, end_x)) = prepaint.selection_x {
                                let sel_w = (end_x - start_x).max(px(1.0));
                                let sel_h = (prepaint.line_height + px(2.0)).min(bounds.size.height);
                                let sel_y = bounds.origin.y + (bounds.size.height - sel_h) / 2.0;
                                window.paint_quad(fill(
                                    Bounds::new(
                                        point(text_origin_x + start_x, sel_y),
                                        size(sel_w, sel_h),
                                    ),
                                    prepaint.selection_color,
                                ));
                            }

                            // 2. Shaped text (or placeholder / password bullets)
                            let _ = prepaint.shaped.paint(
                                point(text_origin_x, text_y),
                                prepaint.line_height,
                                TextAlign::Left,
                                None,
                                window,
                                cx,
                            );

                            // 3. Vertical caret when focused
                            if prepaint.focused {
                                let caret_h = px(16.0).min(bounds.size.height);
                                let caret_y =
                                    bounds.origin.y + (bounds.size.height - caret_h) / 2.0;
                                window.paint_quad(fill(
                                    Bounds::new(
                                        point(text_origin_x + prepaint.cursor_x, caret_y),
                                        size(px(1.5), caret_h),
                                    ),
                                    prepaint.caret_color,
                                ));
                            }
                        });
                    },
                )
                .flex_1()
                .min_w_0()
                .h_full(),
            )
            .when(self.password, |el| {
                let reveal = self.reveal_password;
                el.child(
                    div()
                        .id(("text-input-pw-toggle", cx.entity_id().as_u64() as usize))
                        .flex_shrink_0()
                        .pl(px(6.0))
                        .text_xs()
                        .text_color(palette.text_muted)
                        .cursor_pointer()
                        .hover(|s| s.text_color(palette.text))
                        .on_mouse_down(
                            MouseButton::Left,
                            cx.listener(|this, _event, window, cx| {
                                this.reveal_password = !this.reveal_password;
                                window.focus(&this.focus_handle, cx);
                                cx.stop_propagation();
                                cx.notify();
                            }),
                        )
                        .child(if reveal { "Hide" } else { "Show" }),
                )
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selection_range_normalizes_direction() {
        let mut buf = TextBuffer::with_value("hello world".to_string());
        assert_eq!(buf.selection_range(), None);

        // Select backward (anchor > cursor)
        buf.move_cursor_to(5, true);
        assert_eq!(buf.selection_range(), Some((5, 11)));
        assert_eq!(buf.selected_text(), Some(" world"));

        // Select forward (anchor < cursor)
        buf.move_cursor_to(0, false);
        assert_eq!(buf.selection_range(), None);
        buf.move_cursor_to(5, true);
        assert_eq!(buf.selection_range(), Some((0, 5)));
        assert_eq!(buf.selected_text(), Some("hello"));
    }

    #[test]
    fn replace_selection_on_insert_and_paste() {
        let mut buf = TextBuffer::with_value("deploy@old-host:22".to_string());
        buf.move_cursor_to(7, false);
        buf.move_cursor_to(15, true);
        assert_eq!(buf.selected_text(), Some("old-host"));

        buf.replace_selection("prod-api");
        assert_eq!(buf.value(), "deploy@prod-api:22");
        assert_eq!(buf.cursor(), 15);
        assert_eq!(buf.selection_range(), None);

        // Select all and paste replacement
        buf.select_all();
        assert_eq!(buf.selection_range(), Some((0, buf.len())));
        buf.replace_selection("root@10.0.0.1");
        assert_eq!(buf.value(), "root@10.0.0.1");
        assert_eq!(buf.cursor(), "root@10.0.0.1".len());
        assert_eq!(buf.selection_range(), None);
    }

    #[test]
    fn delete_selection_and_backward_forward_utf8() {
        let mut buf = TextBuffer::with_value("héllo🚀world".to_string());
        // Select "🚀"
        let rocket_start = "héllo".len();
        let rocket_end = "héllo🚀".len();
        buf.move_cursor_to(rocket_start, false);
        buf.move_cursor_to(rocket_end, true);
        assert_eq!(buf.selected_text(), Some("🚀"));

        assert!(buf.delete_backward());
        assert_eq!(buf.value(), "hélloworld");
        assert_eq!(buf.cursor(), rocket_start);
        assert_eq!(buf.selection_range(), None);

        // Delete forward removes 'w'
        assert!(buf.delete_forward());
        assert_eq!(buf.value(), "hélloorld");

        // Option+Backspace deletes "héllo"
        assert!(buf.delete_word_backward());
        assert_eq!(buf.value(), "orld");
        assert_eq!(buf.cursor(), 0);
    }

    #[test]
    fn word_selection_selects_identifier_and_hostname_runs() {
        let mut buf = TextBuffer::with_value("ssh prod-api_1.internal 22".to_string());
        buf.select_word_at(6); // inside "prod-api_1.internal"
        assert_eq!(buf.selected_text(), Some("prod-api_1.internal"));

        // Selecting at end of buffer selects last word
        buf.select_word_at(buf.len());
        assert_eq!(buf.selected_text(), Some("22"));
    }

    #[test]
    fn password_display_index_mapping_is_utf8_safe() {
        let buf = TextBuffer::with_value("aé🚀b".to_string());
        // "a" (1 byte) -> 1 bullet (3 bytes)
        let idx_after_a = "a".len();
        let idx_after_e = "aé".len();
        let idx_after_rocket = "aé🚀".len();

        assert_eq!(buf.display_index_for_value_index(idx_after_a, true), 3);
        assert_eq!(buf.display_index_for_value_index(idx_after_e, true), 6);
        assert_eq!(buf.display_index_for_value_index(idx_after_rocket, true), 9);

        assert_eq!(buf.value_index_for_display_index(3, true), idx_after_a);
        assert_eq!(buf.value_index_for_display_index(6, true), idx_after_e);
        assert_eq!(buf.value_index_for_display_index(9, true), idx_after_rocket);
        assert_eq!(buf.value_index_for_display_index(12, true), buf.len());
    }

    #[test]
    fn non_boundary_and_out_of_bounds_indices_never_panic() {
        let s = "aé🚀b";
        // Mid-UTF-8 byte offsets (inside 'é' = bytes 1..3, inside '🚀' = bytes 3..7)
        for idx in 0..=20 {
            let c = clamp_char_boundary(s, idx);
            assert!(s.is_char_boundary(c));
            let p = prev_char_boundary(s, idx);
            assert!(s.is_char_boundary(p));
            let n = next_char_boundary(s, idx);
            assert!(s.is_char_boundary(n));
            let pw = prev_word_boundary(s, idx);
            assert!(s.is_char_boundary(pw));
            let nw = next_word_boundary(s, idx);
            assert!(s.is_char_boundary(nw));
        }

        // Password mode with stale / mid-bullet display byte offsets
        let mut buf = TextBuffer::with_value(s.to_string());
        for display_idx in 0..=30 {
            let v = buf.value_index_for_display_index(display_idx, true);
            assert!(buf.value().is_char_boundary(v));
            let v_plain = buf.value_index_for_display_index(display_idx, false);
            assert!(buf.value().is_char_boundary(v_plain));
            let d = buf.display_index_for_value_index(display_idx, true);
            assert_eq!(d % BULLET_UTF8_LEN, 0);
        }

        // Word selection at invalid / out-of-bounds indices
        buf.select_word_at(2); // inside 'é'
        assert!(buf.selected_text().is_some());
        buf.select_word_at(999);
        assert!(buf.selected_text().is_some());

        // Empty buffer safety
        let mut empty = TextBuffer::new();
        empty.select_word_at(5);
        assert_eq!(empty.selection_range(), None);
        assert_eq!(empty.value_index_for_display_index(9, true), 0);
        assert!(!empty.delete_backward());
        assert!(!empty.delete_forward());
    }
}
