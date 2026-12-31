use std::rc::Rc;
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use alacritty_terminal::vte::ansi::{Color, CursorShape, NamedColor};
use gpui::{
    App, Bounds, ClipboardItem, Context, Corners, FocusHandle, Focusable, Font, FontStyle,
    FontWeight, Hsla, InteractiveElement, IntoElement, KeyDownEvent, MouseButton, MouseDownEvent,
    MouseMoveEvent, MouseUpEvent, ParentElement, Pixels, Point, Render, Rgba, ScrollEvent,
    ShapedLine, SharedString, StatefulInteractiveElement, StrikethroughStyle, Styled, TextAlign,
    TextRun, UnderlineStyle, WeakEntity, Window, canvas, div, fill, point, prelude::FluentBuilder,
    px, rgb, size,
};
use tc_core::{
    HighlightRule, SessionBackend, SessionEvent, SessionId, SessionState, TerminalPrefs,
    default_highlight_rules,
};
use tracing::warn;

use crate::engine::{SearchMatch, TerminalEngine, TerminalSnapshot};
use crate::highlight::{
    CompiledHighlightRule, HighlightMatch, UrlMatch, find_line_highlights, find_url_at_col,
};
use crate::input::keystroke_to_bytes;
use crate::osc133::CommandStatus;
use crate::theme::TerminalColorScheme;

const DEFAULT_FONT_FAMILY: &str = "Menlo";
pub const MIN_FONT_SIZE: f32 = 9.0;
pub const MAX_FONT_SIZE: f32 = 28.0;
pub const DEFAULT_FONT_SIZE: f32 = 13.5;
const LINE_HEIGHT_MULTIPLIER: f32 = 1.35;
const TERMINAL_PADDING: f32 = 8.0;

/// Clamp a terminal font size in pixels to the supported range (`9.0..=28.0`).
pub fn clamp_font_size(size: f32) -> f32 {
    if size.is_nan() {
        DEFAULT_FONT_SIZE
    } else {
        size.clamp(MIN_FONT_SIZE, MAX_FONT_SIZE)
    }
}

fn normalize_newlines(text: &str) -> String {
    text.replace("\r\n", "\n").replace('\r', "\n")
}

/// Return `true` if `text` represents a multi-line paste that should trigger a confirmation guard.
pub fn is_multiline_paste(text: &str) -> bool {
    let normalized = normalize_newlines(text);
    let non_empty_lines = normalized
        .split('\n')
        .filter(|line| !line.trim().is_empty())
        .count();
    non_empty_lines >= 2 || normalized.trim().contains('\n')
}

/// Build a bounded preview of a multi-line paste: `(total_lines, preview_joined_by_newline, remaining_hidden_lines)`.
pub fn multiline_paste_preview(text: &str, max_lines: usize) -> (usize, String, usize) {
    let normalized = normalize_newlines(text);
    let lines: Vec<&str> = normalized.lines().collect();
    let total = lines.len();
    let shown = total.min(max_lines);
    let preview = lines[..shown].join("\n");
    let remaining = total.saturating_sub(shown);
    (total, preview, remaining)
}

enum UiUpdate {
    Redraw,
    StateChanged(SessionState),
    TitleChanged(String),
    Exited(Option<i32>),
}

#[derive(Debug, Clone)]
struct GridMetrics {
    origin: Point<Pixels>,
    cell_width: Pixels,
    line_height: Pixels,
    cols: usize,
    rows: usize,
    lines: Vec<String>,
}

impl Default for GridMetrics {
    fn default() -> Self {
        Self {
            origin: point(px(TERMINAL_PADDING), px(TERMINAL_PADDING)),
            cell_width: px(DEFAULT_FONT_SIZE * 0.6),
            line_height: px(DEFAULT_FONT_SIZE * LINE_HEIGHT_MULTIPLIER),
            cols: 80,
            rows: 24,
            lines: Vec::new(),
        }
    }
}

impl GridMetrics {
    fn pos_to_cell(&self, pos: Point<Pixels>) -> (usize, usize) {
        let cell_w = f32::from(self.cell_width).max(1.0);
        let line_h = f32::from(self.line_height).max(1.0);
        let dx = (f32::from(pos.x) - f32::from(self.origin.x)).max(0.0);
        let dy = (f32::from(pos.y) - f32::from(self.origin.y)).max(0.0);
        let col = ((dx / cell_w).floor() as usize).min(self.cols);
        let row = ((dy / line_h).floor() as usize).min(self.rows.saturating_sub(1));
        (row, col)
    }

    fn line_text(&self, row: usize) -> Option<&str> {
        self.lines.get(row).map(String::as_str)
    }
}

/// Convert a viewport row (`0..rows`) and `display_offset` to a grid line index
/// (`< 0` for scrollback history, `0..rows` for active screen).
pub fn viewport_to_grid_line(vp_row: usize, display_offset: usize) -> i32 {
    vp_row as i32 - display_offset as i32
}

/// Normalize `(a, b)` grid selection coordinates so `start <= end`.
pub fn normalize_grid_selection(
    a: (i32, usize),
    b: (i32, usize),
) -> ((i32, usize), (i32, usize)) {
    if a <= b { (a, b) } else { (b, a) }
}

/// Normalize `(anchor, end)` viewport coordinates so `start <= end`.
pub fn normalize_selection(
    anchor: (usize, usize),
    end: (usize, usize),
) -> ((usize, usize), (usize, usize)) {
    if anchor <= end {
        (anchor, end)
    } else {
        (end, anchor)
    }
}

/// Extract selected text from column-aligned viewport lines using `(row, col)` coordinates.
/// The end column is exclusive.
pub fn extract_selected_text(
    lines: &[String],
    anchor: (usize, usize),
    end: (usize, usize),
) -> String {
    if anchor == end || lines.is_empty() {
        return String::new();
    }
    let ((start_row, start_col), (end_row, end_col)) = normalize_selection(anchor, end);
    if start_row >= lines.len() {
        return String::new();
    }
    let clamped_end_row = end_row.min(lines.len() - 1);

    if start_row == clamped_end_row {
        let line = &lines[start_row];
        let selected: String = line
            .chars()
            .skip(start_col)
            .take(end_col.saturating_sub(start_col))
            .collect();
        return selected.trim_end().to_string();
    }

    let mut result = Vec::with_capacity(clamped_end_row - start_row + 1);
    for (row, line) in lines
        .iter()
        .enumerate()
        .take(clamped_end_row + 1)
        .skip(start_row)
    {
        if row == start_row {
            let s: String = line.chars().skip(start_col).collect();
            result.push(s.trim_end().to_string());
        } else if row == clamped_end_row {
            let s: String = line.chars().take(end_col).collect();
            result.push(s.trim_end().to_string());
        } else {
            result.push(line.trim_end().to_string());
        }
    }
    result.join("\n")
}

fn is_word_char(c: char) -> bool {
    c.is_alphanumeric() || matches!(c, '_' | '-' | '.' | '/')
}

fn word_bounds_at_col(line: &str, col: usize) -> Option<(usize, usize)> {
    let chars: Vec<char> = line.chars().collect();
    if col >= chars.len() || chars[col].is_whitespace() {
        return None;
    }
    let target_is_word = is_word_char(chars[col]);
    let mut start = col;
    while start > 0 && !chars[start - 1].is_whitespace() && is_word_char(chars[start - 1]) == target_is_word {
        start -= 1;
    }
    let mut end = col + 1;
    while end < chars.len() && !chars[end].is_whitespace() && is_word_char(chars[end]) == target_is_word {
        end += 1;
    }
    Some((start, end))
}

struct BgQuad {
    bounds: Bounds<Pixels>,
    color: Hsla,
}

struct PrepaintRow {
    row_index: usize,
    shaped: ShapedLine,
}

struct TerminalPrepaint {
    bg: Hsla,
    line_height: Pixels,
    origin_offset: Point<Pixels>,
    bg_quads: Vec<BgQuad>,
    gutter_quads: Vec<BgQuad>,
    highlight_quads: Vec<BgQuad>,
    selection_quads: Vec<BgQuad>,
    cursor_quad: Option<BgQuad>,
    rows: Vec<PrepaintRow>,
}

/// Interactive GPUI terminal emulator view backed by `alacritty_terminal` and a `SessionBackend`.
pub struct TerminalView {
    focus_handle: FocusHandle,
    session_id: SessionId,
    title: SharedString,
    state: SessionState,
    exit_code: Option<i32>,
    backend: Arc<dyn SessionBackend>,
    tokio_handle: tokio::runtime::Handle,
    engine: TerminalEngine,
    scheme: TerminalColorScheme,
    font_size: f32,
    on_font_size_change: Option<Rc<dyn Fn(f32, &mut Window, &mut App)>>,
    last_cwd: Option<String>,
    pending_cwd_notify: Option<String>,
    on_cwd_change: Option<Rc<dyn Fn(String, &mut Window, &mut App)>>,
    on_reconnect_request: Option<Rc<dyn Fn(&mut Window, &mut App)>>,
    on_disconnect: Option<Rc<dyn Fn(&mut App)>>,
    reconnect_status: Option<String>,
    scrollbar_dragging: bool,
    scrollbar_bounds: Arc<Mutex<Option<(f32, f32)>>>,
    prefs: TerminalPrefs,
    pending_paste: Option<String>,
    highlight_rules: Vec<CompiledHighlightRule>,
    selection_anchor: Option<(i32, usize)>,
    selection_end: Option<(i32, usize)>,
    selecting: bool,
    last_drag_pos: Option<Point<Pixels>>,
    last_history_size: usize,
    autoscroll_delta: Arc<AtomicI32>,
    autoscroll_task: Option<gpui::Task<()>>,
    grid_metrics: Arc<Mutex<GridMetrics>>,
    hovered_url: Option<(usize, UrlMatch)>,
    copied_notice: bool,
    _copied_task: Option<gpui::Task<()>>,
    search_open: bool,
    search_query: String,
    search_matches: Vec<SearchMatch>,
    active_match_idx: usize,
    _event_task: gpui::Task<()>,
}

impl TerminalView {
    pub fn new(
        title: impl Into<SharedString>,
        backend: Arc<dyn SessionBackend>,
        tokio_handle: tokio::runtime::Handle,
        scheme: TerminalColorScheme,
        cx: &mut Context<Self>,
    ) -> Self {
        let session_id = backend.session_id();
        let initial_state = backend.state();
        let engine = TerminalEngine::new(80, 24);
        let (ui_tx, ui_rx) = flume::unbounded::<UiUpdate>();
        let redraw_pending = Arc::new(AtomicBool::new(false));

        // Spawn Tokio reader task consuming `SessionEvent`s from the backend.
        if let Some(mut event_rx) = backend.take_events() {
            let engine_bg = engine.clone();
            let ui_tx_bg = ui_tx.clone();
            let redraw_flag = redraw_pending.clone();

            tokio_handle.spawn(async move {
                while let Some(event) = event_rx.recv().await {
                    match event {
                        SessionEvent::Output(bytes) => {
                            engine_bg.feed_bytes(&bytes);
                            if !redraw_flag.swap(true, Ordering::AcqRel) {
                                let _ = ui_tx_bg.send(UiUpdate::Redraw);
                            }
                        }
                        SessionEvent::StateChanged(state) => {
                            let _ = ui_tx_bg.send(UiUpdate::StateChanged(state));
                        }
                        SessionEvent::TitleChanged(title) => {
                            let _ = ui_tx_bg.send(UiUpdate::TitleChanged(title));
                        }
                        SessionEvent::Exited(code) => {
                            let _ = ui_tx_bg.send(UiUpdate::Exited(code));
                        }
                    }
                }
            });
        }

        // Spawn GPUI task bridging updates onto the UI thread with coalescing.
        let redraw_flag_ui = redraw_pending.clone();
        let event_task = cx.spawn(async move |this: WeakEntity<Self>, cx| {
            while let Ok(first) = ui_rx.recv_async().await {
                let mut batch = vec![first];
                while let Ok(more) = ui_rx.try_recv() {
                    batch.push(more);
                }
                redraw_flag_ui.store(false, Ordering::Release);

                let update_ok = this.update(cx, |view, cx| {
                    let prev_state = view.state.clone();
                    let mut saw_redraw = false;
                    for update in batch {
                        match update {
                            UiUpdate::Redraw => {
                                saw_redraw = true;
                            }
                            UiUpdate::StateChanged(state) => {
                                view.state = state;
                            }
                            UiUpdate::TitleChanged(title) => {
                                view.title = title.into();
                            }
                            UiUpdate::Exited(code) => {
                                view.exit_code = code;
                                view.state = SessionState::Disconnected;
                            }
                        }
                    }
                    if prev_state != SessionState::Disconnected
                        && view.state == SessionState::Disconnected
                    {
                        if let Some(cb) = view.on_disconnect.clone() {
                            cx.defer(move |cx| {
                                cb(cx);
                            });
                        }
                    }
                    if saw_redraw {
                        let current_cwd = view.engine.cwd();
                        if current_cwd != view.last_cwd {
                            view.last_cwd = current_cwd.clone();
                            if let Some(cwd) = current_cwd {
                                view.pending_cwd_notify = Some(cwd);
                            }
                        }
                        let new_history = view.engine.history_size();
                        let min_line = -(new_history as i32);
                        let delta = new_history.saturating_sub(view.last_history_size);
                        if delta > 0 && view.engine.display_offset() == 0 {
                            if let Some(anchor) = view.selection_anchor.as_mut() {
                                anchor.0 = anchor.0.saturating_sub(delta as i32);
                            }
                            if !view.selecting {
                                if let Some(end) = view.selection_end.as_mut() {
                                    end.0 = end.0.saturating_sub(delta as i32);
                                }
                            }
                        }
                        if let Some(anchor) = view.selection_anchor.as_mut() {
                            anchor.0 = anchor.0.max(min_line);
                        }
                        if let Some(end) = view.selection_end.as_mut() {
                            end.0 = end.0.max(min_line);
                        }
                        view.last_history_size = new_history;
                    }
                    // Refresh search matches if search bar is open.
                    if view.search_open && !view.search_query.is_empty() {
                        view.search_matches = view.engine.search_scrollback(&view.search_query);
                        if view.active_match_idx >= view.search_matches.len() {
                            view.active_match_idx = 0;
                        }
                    }
                    cx.notify();
                });

                if update_ok.is_err() {
                    break;
                }
            }
        });

        Self {
            focus_handle: cx.focus_handle(),
            session_id,
            title: title.into(),
            state: initial_state,
            exit_code: None,
            backend,
            tokio_handle,
            engine,
            scheme,
            font_size: DEFAULT_FONT_SIZE,
            on_font_size_change: None,
            last_cwd: None,
            pending_cwd_notify: None,
            on_cwd_change: None,
            on_reconnect_request: None,
            on_disconnect: None,
            reconnect_status: None,
            scrollbar_dragging: false,
            scrollbar_bounds: Arc::new(Mutex::new(None)),
            prefs: TerminalPrefs::default(),
            pending_paste: None,
            highlight_rules: CompiledHighlightRule::compile_all(default_highlight_rules()),
            selection_anchor: None,
            selection_end: None,
            selecting: false,
            last_drag_pos: None,
            last_history_size: 0,
            autoscroll_delta: Arc::new(AtomicI32::new(0)),
            autoscroll_task: None,
            grid_metrics: Arc::new(Mutex::new(GridMetrics::default())),
            hovered_url: None,
            copied_notice: false,
            _copied_task: None,
            search_open: false,
            search_query: String::new(),
            search_matches: Vec::new(),
            active_match_idx: 0,
            _event_task: event_task,
        }
    }

    /// Write raw bytes to the underlying session backend asynchronously.
    /// Used by keyboard input, Snippets, and Broadcast Input.
    pub fn send_bytes(&self, bytes: Vec<u8>) {
        if bytes.is_empty() {
            return;
        }
        let backend = self.backend.clone();
        self.tokio_handle.spawn(async move {
            if let Err(err) = backend.write(&bytes).await {
                warn!("terminal write failed: {err}");
            }
        });
    }

    /// Switch the active terminal color scheme.
    pub fn set_color_scheme(&mut self, scheme: TerminalColorScheme, cx: &mut Context<Self>) {
        self.scheme = scheme;
        cx.notify();
    }

    /// Update terminal behavior preferences (copy-on-select, right-click paste, URL click, highlights).
    pub fn set_prefs(&mut self, prefs: TerminalPrefs, cx: &mut Context<Self>) {
        self.font_size = clamp_font_size(prefs.font_size_px());
        self.prefs = prefs;
        if !self.prefs.cmd_click_url {
            self.hovered_url = None;
        }
        cx.notify();
    }

    /// Set the terminal font size in pixels, clamped to `9.0..=28.0`.
    pub fn set_font_size(&mut self, size: f32, cx: &mut Context<Self>) {
        self.font_size = clamp_font_size(size);
        cx.notify();
    }

    /// Register a callback invoked asynchronously when the user zooms via keyboard shortcuts.
    pub fn on_font_size_change(
        mut self,
        cb: impl Fn(f32, &mut Window, &mut App) + 'static,
    ) -> Self {
        self.on_font_size_change = Some(Rc::new(cb));
        self
    }

    /// Register a deferred callback invoked when the shell reports a new working directory via OSC 7.
    pub fn on_cwd_change(
        mut self,
        cb: impl Fn(String, &mut Window, &mut App) + 'static,
    ) -> Self {
        self.on_cwd_change = Some(Rc::new(cb));
        self
    }

    /// Register a deferred callback invoked when the user requests reconnection (any key or Reconnect button).
    pub fn on_reconnect_request(
        mut self,
        cb: impl Fn(&mut Window, &mut App) + 'static,
    ) -> Self {
        self.on_reconnect_request = Some(Rc::new(cb));
        self
    }

    /// Register a deferred callback invoked once when the session transitions to `Disconnected`.
    pub fn on_disconnect(mut self, cb: impl Fn(&mut App) + 'static) -> Self {
        self.on_disconnect = Some(Rc::new(cb));
        self
    }

    /// Update the status message displayed inside the disconnect banner.
    pub fn set_reconnect_status(&mut self, msg: Option<String>, cx: &mut Context<Self>) {
        self.reconnect_status = msg;
        cx.notify();
    }

    /// Update keyword/regex highlight rules.
    pub fn set_highlight_rules(&mut self, rules: Vec<HighlightRule>, cx: &mut Context<Self>) {
        self.highlight_rules = CompiledHighlightRule::compile_all(rules);
        cx.notify();
    }

    pub fn color_scheme(&self) -> TerminalColorScheme {
        self.scheme
    }

    pub fn state(&self) -> SessionState {
        self.state.clone()
    }

    pub fn title(&self) -> SharedString {
        self.title.clone()
    }

    pub fn session_id(&self) -> SessionId {
        self.session_id
    }

    pub fn engine(&self) -> &TerminalEngine {
        &self.engine
    }

    /// Gracefully close the underlying session backend.
    pub fn close_session(&self) {
        let backend = self.backend.clone();
        self.tokio_handle.spawn(async move {
            if let Err(err) = backend.close().await {
                warn!("terminal close failed: {err}");
            }
        });
    }

    fn toggle_search(&mut self, cx: &mut Context<Self>) {
        self.search_open = !self.search_open;
        if !self.search_open {
            self.search_query.clear();
            self.search_matches.clear();
            self.active_match_idx = 0;
        }
        cx.notify();
    }

    fn update_search(&mut self) {
        self.search_matches = self.engine.search_scrollback(&self.search_query);
        self.active_match_idx = 0;
    }

    fn cycle_search_match(&mut self, forward: bool) {
        if self.search_matches.is_empty() {
            return;
        }
        let len = self.search_matches.len();
        if forward {
            self.active_match_idx = (self.active_match_idx + 1) % len;
        } else {
            self.active_match_idx = (self.active_match_idx + len - 1) % len;
        }
    }

    fn selected_text(&self) -> Option<String> {
        let (anchor, end) = (self.selection_anchor?, self.selection_end?);
        if anchor == end {
            return None;
        }
        let text = self.engine.extract_text_range(anchor, end);
        if text.is_empty() { None } else { Some(text) }
    }

    fn stop_autoscroll(&mut self) {
        self.autoscroll_delta.store(0, Ordering::Relaxed);
        self.autoscroll_task = None;
    }

    fn scroll_to_scrollbar_y(&mut self, pointer_y: Pixels, cx: &mut Context<Self>) {
        let bounds = self.scrollbar_bounds.lock().ok().and_then(|b| *b);
        let Some((top_y, height)) = bounds else {
            return;
        };
        if height <= 1.0 {
            return;
        }
        let history_size = self.engine.history_size();
        if history_size == 0 {
            return;
        }
        let rel_y = (f32::from(pointer_y) - top_y).clamp(0.0, height);
        let ratio = rel_y / height;
        let desired_offset = ((1.0 - ratio) * history_size as f32).round() as usize;
        self.engine.set_display_offset(desired_offset);
        cx.notify();
    }

    fn show_copied_toast(&mut self, cx: &mut Context<Self>) {
        self.copied_notice = true;
        cx.notify();
        self._copied_task = Some(cx.spawn(async move |this: WeakEntity<Self>, cx| {
            cx.background_executor()
                .timer(Duration::from_millis(1200))
                .await;
            let _ = this.update(cx, |view, cx| {
                view.copied_notice = false;
                cx.notify();
            });
        }));
    }

    fn send_paste_bytes(&mut self, text: String) {
        let snapshot = self.engine.snapshot();
        let bytes = if snapshot.bracketed_paste_mode {
            let mut out = Vec::with_capacity(text.len() + 12);
            out.extend_from_slice(b"\x1b[200~");
            out.extend_from_slice(text.as_bytes());
            out.extend_from_slice(b"\x1b[201~");
            out
        } else {
            text.into_bytes()
        };
        self.engine.scroll_to_bottom();
        self.send_bytes(bytes);
    }

    fn paste_text_or_prompt(&mut self, text: String, cx: &mut Context<Self>) {
        if text.is_empty() {
            return;
        }
        if self.prefs.confirm_multiline_paste && is_multiline_paste(&text) {
            self.pending_paste = Some(text);
            cx.notify();
        } else {
            self.send_paste_bytes(text);
            cx.notify();
        }
    }

    fn confirm_pending_paste(&mut self, cx: &mut Context<Self>) {
        if let Some(text) = self.pending_paste.take() {
            self.send_paste_bytes(text);
            cx.notify();
        }
    }

    fn cancel_pending_paste(&mut self, cx: &mut Context<Self>) {
        if self.pending_paste.take().is_some() {
            cx.notify();
        }
    }

    fn paste_from_clipboard(&mut self, cx: &mut Context<Self>) {
        if let Some(text) = cx.read_from_clipboard().and_then(|item| item.text()) {
            self.paste_text_or_prompt(text, cx);
        }
    }

    fn handle_left_mouse_down(
        &mut self,
        event: &MouseDownEvent,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        window.focus(&self.focus_handle, cx);

        let (cell, line_text) = {
            let Ok(metrics) = self.grid_metrics.lock() else {
                return;
            };
            let cell = metrics.pos_to_cell(event.position);
            let line = metrics.line_text(cell.0).map(ToOwned::to_owned);
            (cell, line)
        };

        // Cmd+Click opens URL under cursor without starting a selection.
        if event.modifiers.platform && self.prefs.cmd_click_url {
            if let Some(line) = line_text.as_deref() {
                if let Some(url_match) = find_url_at_col(line, cell.1) {
                    cx.open_url(&url_match.url);
                    return;
                }
            }
        }

        let display_offset = self.engine.display_offset();
        let grid_line = viewport_to_grid_line(cell.0, display_offset);

        // Double-click selects word under cursor.
        if event.click_count == 2 {
            if let Some(line) = line_text.as_deref() {
                if let Some((start_col, end_col)) = word_bounds_at_col(line, cell.1) {
                    self.stop_autoscroll();
                    self.last_drag_pos = None;
                    self.selection_anchor = Some((grid_line, start_col));
                    self.selection_end = Some((grid_line, end_col));
                    self.selecting = false;
                    if self.prefs.copy_on_select {
                        if let Some(text) = self.selected_text() {
                            cx.write_to_clipboard(ClipboardItem::new_string(text));
                            self.show_copied_toast(cx);
                        }
                    }
                    cx.notify();
                    return;
                }
            }
        }

        self.stop_autoscroll();
        self.selection_anchor = Some((grid_line, cell.1));
        self.selection_end = Some((grid_line, cell.1));
        self.selecting = true;
        self.last_drag_pos = Some(event.position);
        cx.notify();
    }

    fn handle_right_mouse_down(
        &mut self,
        _event: &MouseDownEvent,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        window.focus(&self.focus_handle, cx);
        if self.prefs.right_click_paste {
            self.paste_from_clipboard(cx);
        }
    }

    fn handle_mouse_move(
        &mut self,
        event: &MouseMoveEvent,
        _window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.scrollbar_dragging {
            self.scroll_to_scrollbar_y(event.position.y, cx);
            return;
        }

        let (cell, line_text, origin_y, grid_bottom_y) = {
            let Ok(metrics) = self.grid_metrics.lock() else {
                return;
            };
            let cell = metrics.pos_to_cell(event.position);
            let line = if self.prefs.cmd_click_url && event.modifiers.platform {
                metrics.line_text(cell.0).map(ToOwned::to_owned)
            } else {
                None
            };
            let origin_y = f32::from(metrics.origin.y);
            let grid_bottom_y = origin_y + (metrics.rows as f32) * f32::from(metrics.line_height);
            (cell, line, origin_y, grid_bottom_y)
        };

        let mut changed = false;

        if self.selecting {
            self.last_drag_pos = Some(event.position);
            let display_offset = self.engine.display_offset();
            let new_end = (viewport_to_grid_line(cell.0, display_offset), cell.1);
            if self.selection_end != Some(new_end) {
                self.selection_end = Some(new_end);
                changed = true;
            }

            let mouse_y = f32::from(event.position.y);
            let scroll_delta = if mouse_y < origin_y {
                let dist = origin_y - mouse_y;
                if dist > 60.0 {
                    3
                } else if dist > 24.0 {
                    2
                } else {
                    1
                }
            } else if mouse_y > grid_bottom_y {
                let dist = mouse_y - grid_bottom_y;
                if dist > 60.0 {
                    -3
                } else if dist > 24.0 {
                    -2
                } else {
                    -1
                }
            } else {
                0
            };

            if scroll_delta != 0 {
                self.autoscroll_delta.store(scroll_delta, Ordering::Relaxed);
                if self.autoscroll_task.is_none() {
                    let delta_shared = self.autoscroll_delta.clone();
                    self.autoscroll_task =
                        Some(cx.spawn(async move |this: WeakEntity<Self>, cx| {
                            loop {
                                cx.background_executor()
                                    .timer(Duration::from_millis(55))
                                    .await;
                                let delta = delta_shared.load(Ordering::Relaxed);
                                if delta == 0 {
                                    break;
                                }
                                let keep_going = this.update(cx, |view, cx| {
                                    if !view.selecting {
                                        return false;
                                    }
                                    view.engine.scroll_display(delta);
                                    let new_offset = view.engine.display_offset();
                                    let (rows, last_col) = if let Ok(metrics) =
                                        view.grid_metrics.lock()
                                    {
                                        let col = view
                                            .last_drag_pos
                                            .map(|pos| metrics.pos_to_cell(pos).1)
                                            .unwrap_or_else(|| {
                                                view.selection_end.map(|e| e.1).unwrap_or(0)
                                            });
                                        (metrics.rows, col)
                                    } else {
                                        (
                                            view.engine.dimensions().1,
                                            view.selection_end.map(|e| e.1).unwrap_or(0),
                                        )
                                    };
                                    let edge_row = if delta > 0 {
                                        0
                                    } else {
                                        rows.saturating_sub(1)
                                    };
                                    view.selection_end = Some((
                                        viewport_to_grid_line(edge_row, new_offset),
                                        last_col,
                                    ));
                                    cx.notify();
                                    true
                                });
                                if !matches!(keep_going, Ok(true)) {
                                    break;
                                }
                            }
                        }));
                }
            } else {
                self.stop_autoscroll();
            }
        }

        let new_hover = if self.prefs.cmd_click_url && event.modifiers.platform {
            line_text
                .as_deref()
                .and_then(|line| find_url_at_col(line, cell.1))
                .map(|m| (cell.0, m))
        } else {
            None
        };

        if self.hovered_url != new_hover {
            self.hovered_url = new_hover;
            changed = true;
        }

        if changed {
            cx.notify();
        }
    }

    fn handle_left_mouse_up(
        &mut self,
        _event: &MouseUpEvent,
        _window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.stop_autoscroll();
        self.last_drag_pos = None;

        if self.scrollbar_dragging {
            self.scrollbar_dragging = false;
            cx.notify();
        }

        if !self.selecting {
            return;
        }
        self.selecting = false;

        if self.selection_anchor == self.selection_end {
            self.selection_anchor = None;
            self.selection_end = None;
            cx.notify();
            return;
        }

        if self.prefs.copy_on_select {
            if let Some(text) = self.selected_text() {
                cx.write_to_clipboard(ClipboardItem::new_string(text));
                self.show_copied_toast(cx);
            }
        }
        cx.notify();
    }

    fn handle_key_down(
        &mut self,
        event: &KeyDownEvent,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let ks = &event.keystroke;
        let mods = ks.modifiers;

        // When the multi-line paste confirmation modal is open, intercept all keys.
        if self.pending_paste.is_some() {
            match ks.key.as_str() {
                "enter" => self.confirm_pending_paste(cx),
                "escape" => self.cancel_pending_paste(cx),
                _ => {}
            }
            cx.stop_propagation();
            return;
        }

        // Cmd+= / Cmd++ / Cmd+- / Cmd+0 adjust or reset terminal font size.
        if mods.platform && !mods.control && !mods.alt {
            let next_size = match ks.key.as_str() {
                "=" | "+" => Some(clamp_font_size(self.font_size + 1.0)),
                "-" | "_" => Some(clamp_font_size(self.font_size - 1.0)),
                "0" => Some(DEFAULT_FONT_SIZE),
                _ => None,
            };
            if let Some(new_size) = next_size {
                self.font_size = new_size;
                if let Some(cb) = self.on_font_size_change.clone() {
                    window.defer(cx, move |window, cx| {
                        cb(new_size, window, cx);
                    });
                }
                cx.notify();
                cx.stop_propagation();
                return;
            }
        }

        // Cmd+F toggles inline scrollback search.
        if mods.platform && ks.key.eq_ignore_ascii_case("f") {
            self.toggle_search(cx);
            cx.stop_propagation();
            return;
        }

        // Route input to search bar when open.
        if self.search_open {
            match ks.key.as_str() {
                "escape" => {
                    self.toggle_search(cx);
                    cx.stop_propagation();
                    return;
                }
                "enter" => {
                    self.cycle_search_match(!mods.shift);
                    cx.stop_propagation();
                    cx.notify();
                    return;
                }
                "backspace" => {
                    self.search_query.pop();
                    self.update_search();
                    cx.stop_propagation();
                    cx.notify();
                    return;
                }
                _ if !mods.platform && !mods.control => {
                    if let Some(kc) = ks.key_char.as_deref() {
                        if !kc.is_empty() {
                            self.search_query.push_str(kc);
                            self.update_search();
                            cx.stop_propagation();
                            cx.notify();
                            return;
                        }
                    } else if ks.key.chars().count() == 1 {
                        self.search_query.push_str(&ks.key);
                        self.update_search();
                        cx.stop_propagation();
                        cx.notify();
                        return;
                    }
                }
                _ => {}
            }
        }

        // Cmd+Up / Cmd+Down jump between OSC 133 shell prompts.
        if mods.platform && ks.key == "up" {
            if self.engine.jump_to_prev_prompt() {
                cx.notify();
            }
            cx.stop_propagation();
            return;
        }
        if mods.platform && ks.key == "down" {
            if self.engine.jump_to_next_prompt() {
                cx.notify();
            }
            cx.stop_propagation();
            return;
        }

        // Cmd+C copies active selection if present, otherwise visible terminal text.
        if mods.platform && ks.key.eq_ignore_ascii_case("c") {
            let text = self
                .selected_text()
                .unwrap_or_else(|| self.engine.snapshot().visible_text());
            cx.write_to_clipboard(ClipboardItem::new_string(text));
            self.show_copied_toast(cx);
            cx.stop_propagation();
            return;
        }

        // Cmd+V pastes from clipboard, respecting bracketed paste mode.
        if mods.platform && ks.key.eq_ignore_ascii_case("v") {
            self.paste_from_clipboard(cx);
            cx.stop_propagation();
            return;
        }

        // Reconnect-on-any-key when disconnected (preserving Cmd+* shortcuts, modals, and search).
        if self.state == SessionState::Disconnected
            && self.on_reconnect_request.is_some()
            && !mods.platform
            && self.pending_paste.is_none()
            && !self.search_open
        {
            if let Some(cb) = self.on_reconnect_request.clone() {
                window.defer(cx, move |window, cx| {
                    cb(window, cx);
                });
            }
            cx.stop_propagation();
            return;
        }

        // Forward terminal keystrokes to the backend.
        let snapshot = self.engine.snapshot();
        if let Some(bytes) = keystroke_to_bytes(ks, snapshot.app_cursor_mode) {
            if snapshot.display_offset > 0 {
                self.engine.scroll_to_bottom();
                cx.notify();
            }
            self.send_bytes(bytes);
            cx.stop_propagation();
        }
    }

    fn handle_scroll_wheel(
        &mut self,
        event: &ScrollEvent,
        _window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let line_height = px(self.font_size * LINE_HEIGHT_MULTIPLIER);
        let delta_y = f32::from(event.delta.pixel_delta(line_height).y);
        let lines = (delta_y / f32::from(line_height)).round() as i32;
        let delta = if lines != 0 {
            lines
        } else if delta_y > 0.0 {
            1
        } else if delta_y < 0.0 {
            -1
        } else {
            0
        };
        if delta != 0 {
            self.engine.scroll_display(delta);
            if self.selecting {
                if let Some(pos) = self.last_drag_pos {
                    if let Ok(metrics) = self.grid_metrics.lock() {
                        let (vp_row, col) = metrics.pos_to_cell(pos);
                        let new_offset = self.engine.display_offset();
                        self.selection_end =
                            Some((viewport_to_grid_line(vp_row, new_offset), col));
                    }
                }
            }
            cx.notify();
        }
    }

    fn render_search_bar(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let palette = self.scheme.palette();
        let count_label = if self.search_query.is_empty() {
            "Type to search".to_string()
        } else if self.search_matches.is_empty() {
            "0 matches".to_string()
        } else {
            format!("{}/{}", self.active_match_idx + 1, self.search_matches.len())
        };

        div()
            .absolute()
            .top(px(8.0))
            .right(px(12.0))
            .flex()
            .flex_row()
            .items_center()
            .gap(px(8.0))
            .px(px(10.0))
            .py(px(5.0))
            .rounded(px(6.0))
            .bg(palette.selection_bg)
            .border_1()
            .border_color(palette.ansi[8])
            .text_xs()
            .text_color(palette.fg)
            .child(div().text_color(palette.ansi[4]).child("Find:"))
            .child(
                div()
                    .min_w(px(120.0))
                    .max_w(px(220.0))
                    .overflow_hidden()
                    .child(if self.search_query.is_empty() {
                        SharedString::from("...")
                    } else {
                        SharedString::from(self.search_query.clone())
                    }),
            )
            .child(div().text_color(palette.ansi[8]).child(count_label))
            .child(
                div()
                    .id("close-terminal-search")
                    .px(px(4.0))
                    .rounded(px(3.0))
                    .cursor_pointer()
                    .on_click(cx.listener(|this, _, _, cx| this.toggle_search(cx)))
                    .child("×"),
            )
    }

    fn render_copied_toast(&self, has_bottom_pill: bool) -> impl IntoElement {
        let palette = self.scheme.palette();
        let bottom_offset = if has_bottom_pill { px(44.0) } else { px(10.0) };
        div()
            .absolute()
            .bottom(bottom_offset)
            .right(px(14.0))
            .px(px(8.0))
            .py(px(3.0))
            .rounded(px(5.0))
            .bg(palette.selection_bg)
            .border_1()
            .border_color(palette.ansi[2])
            .text_xs()
            .text_color(palette.ansi[2])
            .child("Copied")
    }

    fn render_jump_to_bottom_pill(
        &self,
        display_offset: usize,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let palette = self.scheme.palette();
        let unit = if display_offset == 1 { "line" } else { "lines" };
        let label = format!("↓ Bottom (+{display_offset} {unit})");

        div()
            .id("jump-to-bottom-pill")
            .absolute()
            .bottom(px(12.0))
            .right(px(14.0))
            .px(px(10.0))
            .py(px(5.0))
            .rounded(px(999.0))
            .bg(palette.selection_bg)
            .border_1()
            .border_color(palette.ansi[4])
            .text_xs()
            .text_color(palette.fg)
            .cursor_pointer()
            .on_mouse_down(MouseButton::Left, |_, _, cx| {
                cx.stop_propagation();
            })
            .on_click(cx.listener(|this, _, _, cx| {
                cx.stop_propagation();
                this.engine.scroll_to_bottom();
                cx.notify();
            }))
            .child(label)
    }

    fn render_disconnect_banner(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let palette = self.scheme.palette();
        let message = self
            .reconnect_status
            .as_deref()
            .unwrap_or("Disconnected — press any key to reconnect")
            .to_string();
        let has_reconnect = self.on_reconnect_request.is_some();

        div()
            .id("terminal-disconnect-banner")
            .absolute()
            .bottom(px(12.0))
            .left(px(14.0))
            .flex()
            .flex_row()
            .items_center()
            .gap(px(10.0))
            .px(px(12.0))
            .py(px(6.0))
            .rounded(px(8.0))
            .bg(palette.selection_bg)
            .border_1()
            .border_color(palette.ansi[1])
            .text_xs()
            .text_color(palette.fg)
            .on_mouse_down(MouseButton::Left, |_, _, cx| {
                cx.stop_propagation();
            })
            .child(
                div()
                    .w(px(7.0))
                    .h(px(7.0))
                    .rounded(px(999.0))
                    .bg(palette.ansi[1]),
            )
            .child(message)
            .when(has_reconnect, |el| {
                el.child(
                    div()
                        .id("terminal-reconnect-btn")
                        .px(px(8.0))
                        .py(px(3.0))
                        .rounded(px(5.0))
                        .bg(palette.ansi[4])
                        .text_xs()
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(palette.bg)
                        .cursor_pointer()
                        .on_mouse_down(MouseButton::Left, |_, _, cx| {
                            cx.stop_propagation();
                        })
                        .on_click(cx.listener(|this, _, window, cx| {
                            cx.stop_propagation();
                            if let Some(cb) = this.on_reconnect_request.clone() {
                                window.defer(cx, move |window, cx| {
                                    cb(window, cx);
                                });
                            }
                        }))
                        .child("Reconnect"),
                )
            })
    }

    fn render_scrollbar(
        &self,
        history_size: usize,
        rows: usize,
        display_offset: usize,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let palette = self.scheme.palette();
        let scrollbar_bounds = self.scrollbar_bounds.clone();
        let dragging = self.scrollbar_dragging;
        let total_lines = (history_size + rows).max(1);

        // Precompute deduplicated/capped (max 150) normalized vertical positions for search matches.
        let marker_positions: Vec<f32> = if self.search_open && !self.search_matches.is_empty() {
            const MAX_MARKERS: usize = 150;
            let mut seen = [false; MAX_MARKERS];
            let mut positions = Vec::with_capacity(self.search_matches.len().min(MAX_MARKERS));
            for m in &self.search_matches {
                let abs_line =
                    (history_size as i64 + m.line as i64).clamp(0, total_lines as i64 - 1);
                let norm = abs_line as f32 / total_lines as f32;
                let bucket = ((norm * MAX_MARKERS as f32).floor() as usize).min(MAX_MARKERS - 1);
                if !seen[bucket] {
                    seen[bucket] = true;
                    positions.push(norm);
                }
            }
            positions
        } else {
            Vec::new()
        };

        let thumb_color: Hsla = Rgba {
            a: if dragging { 0.65 } else { 0.34 },
            ..palette.fg
        }
        .into();
        let hover_track_bg: Hsla = Rgba {
            a: 0.14,
            ..palette.fg
        }
        .into();
        let drag_track_bg: Hsla = Rgba {
            a: 0.18,
            ..palette.fg
        }
        .into();

        let scrollbar_canvas = canvas(
            move |bounds, _window, _cx| {
                if let Ok(mut slot) = scrollbar_bounds.lock() {
                    *slot = Some((f32::from(bounds.origin.y), f32::from(bounds.size.height)));
                }
                bounds
            },
            move |bounds, _state, window, _cx| {
                let track_h = f32::from(bounds.size.height);
                if track_h <= 1.0 || history_size == 0 {
                    return;
                }

                // Draw search match markers first so thumb sits cleanly above them.
                let marker_color: Hsla = rgb(0xf59e0b).into();
                let marker_max_y = (track_h - 2.0).max(0.0);
                for &norm in &marker_positions {
                    let y = bounds.origin.y + px(norm * marker_max_y);
                    let marker_bounds = Bounds::new(
                        point(bounds.origin.x + px(1.0), y),
                        size(px(8.0), px(2.0)),
                    );
                    window.paint_quad(fill(marker_bounds, marker_color));
                }

                let thumb_ratio = (rows as f32 / (rows + history_size) as f32).clamp(0.05, 1.0);
                let thumb_h = (track_h * thumb_ratio).max(24.0).min(track_h);
                let top_ratio = ((history_size.saturating_sub(display_offset)) as f32
                    / history_size as f32)
                    .clamp(0.0, 1.0);
                let thumb_y = bounds.origin.y + px((track_h - thumb_h) * top_ratio);

                let thumb_bounds = Bounds::new(
                    point(bounds.origin.x + px(2.0), thumb_y),
                    size(px(6.0), px(thumb_h)),
                );
                let mut quad = fill(thumb_bounds, thumb_color);
                quad.corner_radii = Corners::all(px(3.0));
                window.paint_quad(quad);
            },
        )
        .size_full();

        div()
            .id("terminal-scrollbar-track")
            .absolute()
            .top_0()
            .bottom_0()
            .right_0()
            .w(px(10.0))
            .cursor_pointer()
            .when(dragging, |el| el.bg(drag_track_bg))
            .hover(move |s| s.bg(hover_track_bg))
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|this, event: &MouseDownEvent, _window, cx| {
                    cx.stop_propagation();
                    this.scrollbar_dragging = true;
                    this.scroll_to_scrollbar_y(event.position.y, cx);
                }),
            )
            .on_mouse_move(cx.listener(|this, event: &MouseMoveEvent, _window, cx| {
                if this.scrollbar_dragging {
                    cx.stop_propagation();
                    this.scroll_to_scrollbar_y(event.position.y, cx);
                }
            }))
            .on_mouse_up(
                MouseButton::Left,
                cx.listener(|this, _event: &MouseUpEvent, _window, cx| {
                    if this.scrollbar_dragging {
                        cx.stop_propagation();
                        this.scrollbar_dragging = false;
                        cx.notify();
                    }
                }),
            )
            .on_mouse_up_out(
                MouseButton::Left,
                cx.listener(|this, _event: &MouseUpEvent, _window, cx| {
                    if this.scrollbar_dragging {
                        this.scrollbar_dragging = false;
                        cx.notify();
                    }
                }),
            )
            .child(scrollbar_canvas)
    }

    fn render_multiline_paste_modal(&self, text: &str, cx: &mut Context<Self>) -> impl IntoElement {
        let palette = self.scheme.palette();
        let (total_lines, preview, remaining) = multiline_paste_preview(text, 5);
        let subtitle = format!("{total_lines} lines will be pasted into the terminal:");
        let more_label = if remaining == 1 {
            "... (+1 more line)".to_string()
        } else {
            format!("... (+{remaining} more lines)")
        };

        div()
            .id("multiline-paste-backdrop")
            .absolute()
            .inset_0()
            .flex()
            .items_center()
            .justify_center()
            .bg(Rgba {
                r: 0.0,
                g: 0.0,
                b: 0.0,
                a: 0.55,
            })
            .on_mouse_down(MouseButton::Left, |_, _, cx| {
                cx.stop_propagation();
            })
            .on_mouse_down(MouseButton::Right, |_, _, cx| {
                cx.stop_propagation();
            })
            .child(
                div()
                    .w(px(440.0))
                    .max_w(px(520.0))
                    .p(px(16.0))
                    .rounded(px(10.0))
                    .bg(palette.bg)
                    .border_1()
                    .border_color(palette.ansi[3])
                    .flex()
                    .flex_col()
                    .gap(px(10.0))
                    .child(
                        div()
                            .text_sm()
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(palette.fg)
                            .child("Confirm Multi-line Paste"),
                    )
                    .child(div().text_xs().text_color(palette.ansi[8]).child(subtitle))
                    .child(
                        div()
                            .p(px(10.0))
                            .rounded(px(6.0))
                            .bg(palette.selection_bg)
                            .border_1()
                            .border_color(palette.ansi[8])
                            .font_family(DEFAULT_FONT_FAMILY)
                            .text_xs()
                            .text_color(palette.fg)
                            .overflow_hidden()
                            .flex()
                            .flex_col()
                            .gap(px(4.0))
                            .child(preview)
                            .when(remaining > 0, |el| {
                                el.child(
                                    div()
                                        .text_xs()
                                        .text_color(palette.ansi[8])
                                        .child(more_label),
                                )
                            }),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .justify_end()
                            .gap(px(8.0))
                            .child(
                                div()
                                    .id("cancel-multiline-paste")
                                    .px(px(10.0))
                                    .py(px(5.0))
                                    .rounded(px(6.0))
                                    .bg(palette.selection_bg)
                                    .border_1()
                                    .border_color(palette.ansi[8])
                                    .text_xs()
                                    .text_color(palette.fg)
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        cx.stop_propagation();
                                        this.cancel_pending_paste(cx);
                                    }))
                                    .child("Cancel (Esc)"),
                            )
                            .child(
                                div()
                                    .id("confirm-multiline-paste")
                                    .px(px(10.0))
                                    .py(px(5.0))
                                    .rounded(px(6.0))
                                    .bg(palette.ansi[3])
                                    .text_xs()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(palette.bg)
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        cx.stop_propagation();
                                        this.confirm_pending_paste(cx);
                                    }))
                                    .child("Paste (Enter)"),
                            ),
                    ),
            )
    }
}

impl Focusable for TerminalView {
    fn focus_handle(&self, _cx: &App) -> FocusHandle {
        self.focus_handle.clone()
    }
}

impl Render for TerminalView {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        if let Some(cwd) = self.pending_cwd_notify.take() {
            if let Some(cb) = self.on_cwd_change.clone() {
                window.defer(cx, move |window, cx| {
                    cb(cwd, window, cx);
                });
            }
        }

        let scheme = self.scheme;
        let palette = scheme.palette();
        let font_size = px(self.font_size);
        let line_height = px(self.font_size * LINE_HEIGHT_MULTIPLIER);
        let engine = self.engine.clone();
        let backend = self.backend.clone();
        let tokio_handle = self.tokio_handle.clone();
        let search_matches = if self.search_open {
            self.search_matches.clone()
        } else {
            Vec::new()
        };
        let active_match_idx = self.active_match_idx;
        let is_focused = self.focus_handle.is_focused(window);
        let highlight_enabled = self.prefs.highlight_enabled;
        let highlight_rules = if highlight_enabled {
            self.highlight_rules.clone()
        } else {
            Vec::new()
        };
        let selection = match (self.selection_anchor, self.selection_end) {
            (Some(a), Some(b)) if a != b => Some(normalize_grid_selection(a, b)),
            _ => None,
        };
        let hovered_url = self.hovered_url.clone();
        let grid_metrics = self.grid_metrics.clone();
        let display_offset = self.engine.display_offset();
        let history_size = self.engine.history_size();
        let (_, rows) = self.engine.dimensions();
        let pending_paste = self.pending_paste.clone();

        let term_canvas = canvas(
            move |bounds, window, _cx| {
                prepaint_terminal(
                    bounds,
                    window,
                    &engine,
                    &backend,
                    &tokio_handle,
                    scheme,
                    font_size,
                    line_height,
                    &search_matches,
                    active_match_idx,
                    is_focused,
                    &highlight_rules,
                    selection,
                    hovered_url.as_ref(),
                    &grid_metrics,
                )
            },
            move |bounds, state, window, cx| {
                paint_terminal(bounds, state, window, cx);
            },
        )
        .size_full();

        div()
            .id(("terminal-view", self.session_id.as_uuid().as_u128() as usize))
            .relative()
            .size_full()
            .bg(palette.bg)
            .overflow_hidden()
            .when(self.hovered_url.is_some(), |el| el.cursor_pointer())
            .track_focus(&self.focus_handle)
            .on_mouse_down(MouseButton::Left, cx.listener(Self::handle_left_mouse_down))
            .on_mouse_down(
                MouseButton::Right,
                cx.listener(Self::handle_right_mouse_down),
            )
            .on_mouse_move(cx.listener(Self::handle_mouse_move))
            .on_mouse_up(MouseButton::Left, cx.listener(Self::handle_left_mouse_up))
            .on_mouse_up_out(MouseButton::Left, cx.listener(Self::handle_left_mouse_up))
            .on_key_down(cx.listener(Self::handle_key_down))
            .on_scroll(cx.listener(Self::handle_scroll_wheel))
            .child(term_canvas)
            .when(history_size > 0, |el| {
                el.child(self.render_scrollbar(history_size, rows, display_offset, cx))
            })
            .when(self.search_open, |el| el.child(self.render_search_bar(cx)))
            .when(display_offset > 0, |el| {
                el.child(self.render_jump_to_bottom_pill(display_offset, cx))
            })
            .when(self.state == SessionState::Disconnected, |el| {
                el.child(self.render_disconnect_banner(cx))
            })
            .when(self.copied_notice, |el| {
                el.child(self.render_copied_toast(display_offset > 0))
            })
            .when_some(pending_paste, |el, text| {
                el.child(self.render_multiline_paste_modal(&text, cx))
            })
    }
}

#[derive(Clone, Copy, PartialEq)]
struct RunStyle {
    color: Hsla,
    bold: bool,
    italic: bool,
    underline: bool,
    strikethrough: bool,
}

fn push_styled_segment(
    runs: &mut Vec<TextRun>,
    text: &str,
    start_col: usize,
    base_style: RunStyle,
    highlights: &[HighlightMatch],
    url_range: Option<(usize, usize)>,
) {
    if text.is_empty() {
        return;
    }

    // Fast path when no keyword highlight or hovered URL applies to this row.
    if highlights.is_empty() && url_range.is_none() {
        runs.push(make_text_run(text.len(), base_style));
        return;
    }

    let mut cur_col = start_col;
    let mut active_style: Option<RunStyle> = None;
    let mut active_bytes = 0usize;

    for ch in text.chars() {
        let mut style = base_style;

        if let Some(hl) = highlights
            .iter()
            .find(|h| cur_col >= h.start_col && cur_col < h.end_col)
        {
            if let Some(fg_hex) = hl.fg_color {
                style.color = rgb(fg_hex).into();
            }
            if hl.bold {
                style.bold = true;
            }
        }

        if let Some((u_start, u_end)) = url_range {
            if cur_col >= u_start && cur_col < u_end {
                style.underline = true;
            }
        }

        let char_bytes = ch.len_utf8();
        match active_style {
            Some(prev) if prev == style => {
                active_bytes += char_bytes;
            }
            Some(prev) => {
                runs.push(make_text_run(active_bytes, prev));
                active_style = Some(style);
                active_bytes = char_bytes;
            }
            None => {
                active_style = Some(style);
                active_bytes = char_bytes;
            }
        }
        cur_col += 1;
    }

    if let Some(style) = active_style {
        if active_bytes > 0 {
            runs.push(make_text_run(active_bytes, style));
        }
    }
}

fn make_text_run(len: usize, style: RunStyle) -> TextRun {
    TextRun {
        len,
        font: monospace_font(style.bold, style.italic),
        color: style.color,
        background_color: None,
        underline: if style.underline {
            Some(UnderlineStyle {
                thickness: px(1.0),
                color: Some(style.color),
                wavy: false,
            })
        } else {
            None
        },
        strikethrough: if style.strikethrough {
            Some(StrikethroughStyle {
                thickness: px(1.0),
                color: Some(style.color),
            })
        } else {
            None
        },
    }
}

#[allow(clippy::too_many_arguments)]
fn prepaint_terminal(
    bounds: Bounds<Pixels>,
    window: &mut Window,
    engine: &TerminalEngine,
    backend: &Arc<dyn SessionBackend>,
    tokio_handle: &tokio::runtime::Handle,
    scheme: TerminalColorScheme,
    font_size: Pixels,
    line_height: Pixels,
    search_matches: &[SearchMatch],
    active_match_idx: usize,
    is_focused: bool,
    highlight_rules: &[CompiledHighlightRule],
    selection: Option<((i32, usize), (i32, usize))>,
    hovered_url: Option<&(usize, UrlMatch)>,
    grid_metrics: &Arc<Mutex<GridMetrics>>,
) -> TerminalPrepaint {
    let palette = scheme.palette();
    let base_font = monospace_font(false, false);

    // Measure single monospace cell width using CoreText via GPUI's text system.
    let probe_run = TextRun {
        len: 1,
        font: base_font,
        color: palette.fg.into(),
        background_color: None,
        underline: None,
        strikethrough: None,
    };
    let probe_line =
        window
            .text_system()
            .shape_line(SharedString::from("M"), font_size, &[probe_run], None);
    let cell_width = if f32::from(probe_line.width) > 1.0 {
        probe_line.width
    } else {
        px(f32::from(font_size) * 0.6)
    };

    let padding = px(TERMINAL_PADDING);
    let usable_w = (f32::from(bounds.size.width) - TERMINAL_PADDING * 2.0).max(1.0);
    let usable_h = (f32::from(bounds.size.height) - TERMINAL_PADDING * 2.0).max(1.0);
    let cols = ((usable_w / f32::from(cell_width)).floor() as usize).max(2);
    let rows = ((usable_h / f32::from(line_height)).floor() as usize).max(1);

    // Auto-resize engine and backend PTY when viewport bounds change.
    if engine.dimensions() != (cols, rows) {
        engine.resize(cols, rows);
        let backend_clone = backend.clone();
        let cols_u16 = cols.min(u16::MAX as usize) as u16;
        let rows_u16 = rows.min(u16::MAX as usize) as u16;
        tokio_handle.spawn(async move {
            if let Err(err) = backend_clone.resize(cols_u16, rows_u16).await {
                warn!("terminal resize failed: {err}");
            }
        });
    }

    let snapshot: TerminalSnapshot = engine.snapshot();
    let origin_offset = point(bounds.origin.x + padding, bounds.origin.y + padding);

    let mut bg_quads = Vec::new();
    let mut gutter_quads = Vec::new();
    let mut highlight_quads = Vec::new();
    let mut selection_quads = Vec::new();
    let mut shaped_rows = Vec::with_capacity(snapshot.lines.len());
    let mut cached_lines: Vec<String> = vec![String::new(); snapshot.rows];

    let default_bg_color = Color::Named(NamedColor::Background);
    let selection_color: Hsla = Rgba {
        a: 0.55,
        ..palette.selection_bg
    }
    .into();

    for line in &snapshot.lines {
        let row_y = origin_offset.y + line_height * (line.row as f32);

        // OSC 133 prompt status gutter bar at left edge of row.
        if let Some(status) = line.command_status {
            let color: Hsla = match status {
                CommandStatus::Succeeded => rgb(0xa6e3a1).into(),
                CommandStatus::Failed(_) => rgb(0xf38ba8).into(),
                CommandStatus::Running => rgb(0xf9e2af).into(),
            };
            let bar_h = (f32::from(line_height) - 4.0).max(2.0);
            gutter_quads.push(BgQuad {
                bounds: Bounds::new(
                    point(bounds.origin.x + px(2.0), row_y + px(2.0)),
                    size(px(3.0), px(bar_h)),
                ),
                color,
            });
        }

        // Selection highlight quad for this row (projected from grid coordinates).
        if let Some(((start_line, start_col), (end_line, end_col))) = selection {
            let gl = viewport_to_grid_line(line.row, snapshot.display_offset);
            if gl >= start_line && gl <= end_line {
                let col_start = if gl == start_line { start_col } else { 0 };
                let col_end = if gl == end_line {
                    end_col
                } else {
                    snapshot.cols
                };
                if col_end > col_start {
                    let x = origin_offset.x + cell_width * (col_start as f32);
                    let w = cell_width * ((col_end - col_start) as f32);
                    selection_quads.push(BgQuad {
                        bounds: Bounds::new(point(x, row_y), size(w, line_height)),
                        color: selection_color,
                    });
                }
            }
        }

        // Search highlights for this visible grid line.
        for (idx, m) in search_matches.iter().enumerate() {
            if m.line == line.grid_line {
                let x = origin_offset.x + cell_width * (m.start_col as f32);
                let w = cell_width * ((m.end_col.saturating_sub(m.start_col)) as f32);
                let color: Hsla = if idx == active_match_idx {
                    Rgba {
                        r: 0.98,
                        g: 0.72,
                        b: 0.18,
                        a: 0.55,
                    }
                    .into()
                } else {
                    Rgba {
                        r: 0.95,
                        g: 0.85,
                        b: 0.35,
                        a: 0.28,
                    }
                    .into()
                };
                highlight_quads.push(BgQuad {
                    bounds: Bounds::new(point(x, row_y), size(w, line_height)),
                    color,
                });
            }
        }

        if line.spans.is_empty() {
            continue;
        }

        // Build full column-aligned row text first so keyword highlighting can match across spans.
        let mut row_text = String::with_capacity(snapshot.cols);
        let mut cur_col = 0usize;
        for span in &line.spans {
            if span.start_col > cur_col {
                for _ in 0..(span.start_col - cur_col) {
                    row_text.push(' ');
                }
            }
            row_text.push_str(&span.text);
            cur_col = span.start_col + span.col_len;
        }

        if line.row < cached_lines.len() {
            cached_lines[line.row] = row_text.clone();
        }

        // Compute keyword highlights for this row.
        let row_highlights = if !highlight_rules.is_empty() {
            find_line_highlights(&row_text, highlight_rules)
        } else {
            Vec::new()
        };

        // Emit background quads for keyword highlights that specify bg_color.
        for hl in &row_highlights {
            if let Some(bg_hex) = hl.bg_color {
                let x = origin_offset.x + cell_width * (hl.start_col as f32);
                let w = cell_width * ((hl.end_col.saturating_sub(hl.start_col)) as f32);
                let bg_rgba = Rgba {
                    a: 0.45,
                    ..rgb(bg_hex)
                };
                highlight_quads.push(BgQuad {
                    bounds: Bounds::new(point(x, row_y), size(w, line_height)),
                    color: bg_rgba.into(),
                });
            }
        }

        let url_range = hovered_url.and_then(|(u_row, u_match)| {
            if *u_row == line.row {
                Some((u_match.start_col, u_match.end_col))
            } else {
                None
            }
        });

        let mut runs: Vec<TextRun> = Vec::with_capacity(line.spans.len());
        let mut cur_col = 0usize;

        for span in &line.spans {
            // Fill any gap before span.start_col with spaces.
            if span.start_col > cur_col {
                let gap = span.start_col - cur_col;
                let gap_text = " ".repeat(gap);
                let gap_style = RunStyle {
                    color: palette.fg.into(),
                    bold: false,
                    italic: false,
                    underline: false,
                    strikethrough: false,
                };
                push_styled_segment(
                    &mut runs,
                    &gap_text,
                    cur_col,
                    gap_style,
                    &row_highlights,
                    url_range,
                );
            }

            if span.bg != default_bg_color {
                let bg_rgba = scheme.resolve_color(span.bg);
                if bg_rgba != palette.bg {
                    let x = origin_offset.x + cell_width * (span.start_col as f32);
                    let w = cell_width * (span.col_len as f32);
                    bg_quads.push(BgQuad {
                        bounds: Bounds::new(point(x, row_y), size(w, line_height)),
                        color: bg_rgba.into(),
                    });
                }
            }

            let mut fg_rgba = scheme.resolve_color(span.fg);
            if span.dim {
                fg_rgba.r *= 0.66;
                fg_rgba.g *= 0.66;
                fg_rgba.b *= 0.66;
            }
            let base_style = RunStyle {
                color: fg_rgba.into(),
                bold: span.bold,
                italic: span.italic,
                underline: span.underline,
                strikethrough: span.strikethrough,
            };

            push_styled_segment(
                &mut runs,
                &span.text,
                span.start_col,
                base_style,
                &row_highlights,
                url_range,
            );
            cur_col = span.start_col + span.col_len;
        }

        if !row_text.is_empty() {
            let shaped = window.text_system().shape_line(
                SharedString::from(row_text),
                font_size,
                &runs,
                None,
            );
            shaped_rows.push(PrepaintRow {
                row_index: line.row,
                shaped,
            });
        }
    }

    // Update cached grid metrics for mouse hit-testing and text selection.
    if let Ok(mut metrics) = grid_metrics.lock() {
        metrics.origin = origin_offset;
        metrics.cell_width = cell_width;
        metrics.line_height = line_height;
        metrics.cols = snapshot.cols;
        metrics.rows = snapshot.rows;
        metrics.lines = cached_lines;
    }

    // Cursor quad.
    let cursor_quad = snapshot.cursor.map(|cur| {
        let x = origin_offset.x + cell_width * (cur.col as f32);
        let y = origin_offset.y + line_height * (cur.row as f32);
        let cursor_rgba = if is_focused {
            Rgba {
                a: 0.72,
                ..palette.cursor
            }
        } else {
            Rgba {
                a: 0.30,
                ..palette.cursor
            }
        };
        let cursor_bounds = match cur.shape {
            CursorShape::Beam => Bounds::new(point(x, y), size(px(2.0), line_height)),
            CursorShape::Underline => Bounds::new(
                point(x, y + line_height - px(2.0)),
                size(cell_width, px(2.0)),
            ),
            _ => Bounds::new(point(x, y), size(cell_width, line_height)),
        };
        BgQuad {
            bounds: cursor_bounds,
            color: cursor_rgba.into(),
        }
    });

    TerminalPrepaint {
        bg: palette.bg.into(),
        line_height,
        origin_offset,
        bg_quads,
        gutter_quads,
        highlight_quads,
        selection_quads,
        cursor_quad,
        rows: shaped_rows,
    }
}

fn paint_terminal(
    bounds: Bounds<Pixels>,
    state: TerminalPrepaint,
    window: &mut Window,
    cx: &mut App,
) {
    // 1. Fill terminal background.
    window.paint_quad(fill(bounds, state.bg));

    // 2. Paint cell background spans.
    for quad in &state.bg_quads {
        window.paint_quad(fill(quad.bounds, quad.color));
    }

    // 2b. Paint OSC 133 prompt status gutter indicators.
    for quad in &state.gutter_quads {
        window.paint_quad(fill(quad.bounds, quad.color));
    }

    // 3. Paint search & keyword background highlights.
    for quad in &state.highlight_quads {
        window.paint_quad(fill(quad.bounds, quad.color));
    }

    // 4. Paint mouse selection highlights.
    for quad in &state.selection_quads {
        window.paint_quad(fill(quad.bounds, quad.color));
    }

    // 5. Paint cursor behind text so block cursor keeps glyph legible.
    if let Some(cursor) = &state.cursor_quad {
        window.paint_quad(fill(cursor.bounds, cursor.color));
    }

    // 6. Paint shaped text rows.
    for row in &state.rows {
        let origin = point(
            state.origin_offset.x,
            state.origin_offset.y + state.line_height * (row.row_index as f32),
        );
        let _ = row
            .shaped
            .paint(origin, state.line_height, TextAlign::Left, None, window, cx);
    }
}

fn monospace_font(bold: bool, italic: bool) -> Font {
    Font {
        family: SharedString::from(DEFAULT_FONT_FAMILY),
        features: Default::default(),
        fallbacks: Some(gpui::FontFallbacks::from_fonts(vec![
            "SF Mono".to_string(),
            "Monaco".to_string(),
        ])),
        weight: if bold {
            FontWeight::BOLD
        } else {
            FontWeight::NORMAL
        },
        style: if italic {
            FontStyle::Italic
        } else {
            FontStyle::Normal
        },
    }
}
