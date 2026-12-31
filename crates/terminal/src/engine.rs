use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use alacritty_terminal::Term;
use alacritty_terminal::event::{Event, EventListener};
use alacritty_terminal::grid::{Dimensions, Scroll};
use alacritty_terminal::index::{Column, Line};
use alacritty_terminal::term::cell::Flags;
use alacritty_terminal::term::{Config, TermMode};
use alacritty_terminal::vte::ansi::{Color, CursorShape, Processor};

use crate::osc133::{CommandBlock, CommandStatus, Osc7Parser, Osc133Parser, Osc133Tracker};

/// Dimensions helper implementing `alacritty_terminal::grid::Dimensions`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct TermSize {
    cols: usize,
    rows: usize,
}

impl Dimensions for TermSize {
    fn total_lines(&self) -> usize {
        self.rows
    }

    fn screen_lines(&self) -> usize {
        self.rows
    }

    fn columns(&self) -> usize {
        self.cols
    }
}

/// Shared state updated by `alacritty_terminal`'s `EventListener`.
#[derive(Default)]
struct SharedEventState {
    title: Option<String>,
}

#[derive(Clone, Default)]
pub struct EventProxy {
    state: Arc<Mutex<SharedEventState>>,
}

impl EventProxy {
    fn title(&self) -> Option<String> {
        self.state.lock().ok().and_then(|s| s.title.clone())
    }
}

impl EventListener for EventProxy {
    fn send_event(&self, event: Event) {
        match event {
            Event::Title(t) => {
                if let Ok(mut s) = self.state.lock() {
                    s.title = Some(t);
                }
            }
            Event::ResetTitle => {
                if let Ok(mut s) = self.state.lock() {
                    s.title = None;
                }
            }
            _ => {}
        }
    }
}

/// A contiguous run of cells on a single terminal row sharing the same styling.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotSpan {
    pub start_col: usize,
    pub col_len: usize,
    pub text: String,
    pub fg: Color,
    pub bg: Color,
    pub bold: bool,
    pub italic: bool,
    pub underline: bool,
    pub strikethrough: bool,
    pub dim: bool,
}

/// A single visible terminal row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotLine {
    pub row: usize,
    /// Grid line index (`0..rows` for active screen, negative for scrollback).
    pub grid_line: i32,
    /// OSC 133 command status if a shell prompt starts on this line.
    pub command_status: Option<CommandStatus>,
    pub spans: Vec<SnapshotSpan>,
}

impl SnapshotLine {
    /// Extract trimmed plain text for this line.
    pub fn plain_text(&self) -> String {
        let mut s = String::new();
        for span in &self.spans {
            s.push_str(&span.text);
        }
        s.trim_end().to_string()
    }
}

/// Cursor position and shape within the visible viewport.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnapshotCursor {
    pub row: usize,
    pub col: usize,
    pub shape: CursorShape,
}

/// Immutable snapshot of visible terminal state for lock-free GPUI rendering.
#[derive(Debug, Clone)]
pub struct TerminalSnapshot {
    pub cols: usize,
    pub rows: usize,
    pub lines: Vec<SnapshotLine>,
    pub cursor: Option<SnapshotCursor>,
    pub title: Option<String>,
    pub display_offset: usize,
    pub history_size: usize,
    pub app_cursor_mode: bool,
    pub bracketed_paste_mode: bool,
}

impl TerminalSnapshot {
    /// Collect all visible viewport text joined by newlines.
    pub fn visible_text(&self) -> String {
        let mut lines: Vec<String> = self.lines.iter().map(SnapshotLine::plain_text).collect();
        while lines.last().is_some_and(|l| l.is_empty()) {
            lines.pop();
        }
        lines.join("\n")
    }
}

/// A case-insensitive search match in the terminal grid (history + viewport).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SearchMatch {
    /// Grid line index (`< 0` for scrollback history, `>= 0` for active screen).
    pub line: i32,
    /// Inclusive starting column (0-based).
    pub start_col: usize,
    /// Exclusive ending column.
    pub end_col: usize,
    /// Matched substring from the terminal row.
    pub text: String,
}

struct EngineInner {
    term: Term<EventProxy>,
    processor: Processor,
    proxy: EventProxy,
    cols: usize,
    rows: usize,
    log_file: Option<File>,
    osc133_parser: Osc133Parser,
    osc133_tracker: Osc133Tracker,
    osc7_parser: Osc7Parser,
    cwd: Option<String>,
}

/// Thread-safe terminal emulation engine wrapping `alacritty_terminal::Term`.
#[derive(Clone)]
pub struct TerminalEngine {
    inner: Arc<Mutex<EngineInner>>,
}

impl TerminalEngine {
    /// Create a new terminal engine with the given initial grid dimensions.
    pub fn new(cols: usize, rows: usize) -> Self {
        let cols = cols.max(2);
        let rows = rows.max(1);
        let size = TermSize { cols, rows };
        let mut config = Config::default();
        config.scrolling_history = 10_000;
        let proxy = EventProxy::default();
        let term = Term::new(config, &size, proxy.clone());

        Self {
            inner: Arc::new(Mutex::new(EngineInner {
                term,
                processor: Processor::new(),
                proxy,
                cols,
                rows,
                log_file: None,
                osc133_parser: Osc133Parser::new(),
                osc133_tracker: Osc133Tracker::default(),
                osc7_parser: Osc7Parser::new(),
                cwd: None,
            })),
        }
    }

    /// Feed raw PTY/SSH output bytes into the VT100/ANSI state machine.
    pub fn feed_bytes(&self, bytes: &[u8]) {
        if bytes.is_empty() {
            return;
        }
        let Ok(mut inner) = self.inner.lock() else {
            return;
        };
        if let Some(file) = inner.log_file.as_mut() {
            let _ = file.write_all(bytes);
        }
        let EngineInner {
            term,
            processor,
            osc133_parser,
            osc133_tracker,
            osc7_parser,
            cwd,
            ..
        } = &mut *inner;
        if let Some(new_cwd) = osc7_parser.push(bytes) {
            *cwd = Some(new_cwd);
        }
        let markers = osc133_parser.advance_with_offsets(bytes);
        if markers.is_empty() {
            processor.advance(term, bytes);
        } else {
            let mut cursor = 0usize;
            for (end_offset, marker) in markers {
                let slice = &bytes[cursor..end_offset];
                if !slice.is_empty() {
                    processor.advance(term, slice);
                }
                let grid = term.grid();
                let abs_line = grid.history_size() as i64 + grid.cursor.point.line.0 as i64;
                osc133_tracker.record(marker, abs_line);
                cursor = end_offset;
            }
            if cursor < bytes.len() {
                processor.advance(term, &bytes[cursor..]);
            }
        }
    }

    /// Resize the terminal grid.
    pub fn resize(&self, cols: usize, rows: usize) {
        let cols = cols.max(2);
        let rows = rows.max(1);
        let Ok(mut inner) = self.inner.lock() else {
            return;
        };
        if inner.cols == cols && inner.rows == rows {
            return;
        }
        inner.cols = cols;
        inner.rows = rows;
        inner.term.resize(TermSize { cols, rows });
    }

    /// Current `(cols, rows)` dimensions.
    pub fn dimensions(&self) -> (usize, usize) {
        self.inner
            .lock()
            .map(|inner| (inner.cols, inner.rows))
            .unwrap_or((80, 24))
    }

    /// Current viewport scroll offset into scrollback history (`0` = live bottom).
    pub fn display_offset(&self) -> usize {
        self.inner
            .lock()
            .map(|inner| inner.term.grid().display_offset())
            .unwrap_or(0)
    }

    /// Number of lines currently stored in scrollback history above the active viewport.
    pub fn history_size(&self) -> usize {
        self.inner
            .lock()
            .map(|inner| inner.term.grid().history_size())
            .unwrap_or(0)
    }

    /// Extract plain text across scrollback history and active viewport using grid coordinates.
    ///
    /// Coordinates are `(grid_line, col)` where `grid_line < 0` addresses scrollback history
    /// (`-(history_size as i32)..0`) and `0..rows as i32` addresses the active screen.
    /// The end column is exclusive. Out-of-bounds coordinates are safely clamped.
    pub fn extract_text_range(&self, anchor: (i32, usize), end: (i32, usize)) -> String {
        let ((start_line, start_col), (end_line, end_col)) = if anchor <= end {
            (anchor, end)
        } else {
            (end, anchor)
        };
        if (start_line, start_col) == (end_line, end_col) {
            return String::new();
        }

        let Ok(inner) = self.inner.lock() else {
            return String::new();
        };

        let grid = inner.term.grid();
        let screen_lines = grid.screen_lines();
        let cols = grid.columns();
        if screen_lines == 0 || cols == 0 {
            return String::new();
        }

        let min_line = -(grid.history_size() as i32);
        let max_line = screen_lines as i32 - 1;

        let start_line = start_line.clamp(min_line, max_line);
        let end_line = end_line.clamp(min_line, max_line);
        let start_col = start_col.min(cols);
        let end_col = end_col.min(cols);

        if start_line == end_line && start_col >= end_col {
            return String::new();
        }

        let mut lines = Vec::with_capacity((end_line - start_line + 1) as usize);
        for line_idx in start_line..=end_line {
            let row = &grid[Line(line_idx)];
            let row_start = if line_idx == start_line { start_col } else { 0 };
            let row_end = if line_idx == end_line { end_col } else { cols };

            let mut line_text = String::with_capacity(row_end.saturating_sub(row_start));
            for col in row_start..row_end {
                let cell = &row[Column(col)];
                if cell.flags.contains(Flags::WIDE_CHAR_SPACER) {
                    continue;
                }
                let ch = if cell.c == '\0' { ' ' } else { cell.c };
                line_text.push(ch);
            }
            lines.push(line_text.trim_end().to_string());
        }

        lines.join("\n")
    }

    /// Scroll the viewport display by `delta_lines` (positive = scroll up into history,
    /// negative = scroll down toward live output).
    pub fn scroll_display(&self, delta_lines: i32) {
        if delta_lines == 0 {
            return;
        }
        if let Ok(mut inner) = self.inner.lock() {
            inner.term.scroll_display(Scroll::Delta(delta_lines));
        }
    }

    /// Jump viewport back to the live bottom line.
    pub fn scroll_to_bottom(&self) {
        if let Ok(mut inner) = self.inner.lock() {
            inner.term.scroll_display(Scroll::Bottom);
        }
    }

    /// Set the viewport scroll offset directly (`0` = live bottom, clamped to `0..=history_size`).
    pub fn set_display_offset(&self, offset: usize) {
        let Ok(mut inner) = self.inner.lock() else {
            return;
        };
        let history_size = inner.term.grid().history_size();
        let clamped = offset.min(history_size);
        if clamped == 0 {
            if inner.term.grid().display_offset() != 0 {
                inner.term.scroll_display(Scroll::Bottom);
            }
            return;
        }
        let current = inner.term.grid().display_offset();
        let delta = clamped as i64 - current as i64;
        if delta != 0 {
            inner.term.scroll_display(Scroll::Delta(delta as i32));
        }
    }

    /// Latest working directory reported by the shell via OSC 7, if any.
    pub fn cwd(&self) -> Option<String> {
        self.inner.lock().ok().and_then(|inner| inner.cwd.clone())
    }

    /// Snapshot of currently tracked OSC 133 command blocks (oldest first).
    pub fn command_blocks(&self) -> Vec<CommandBlock> {
        self.inner
            .lock()
            .map(|inner| inner.osc133_tracker.blocks().to_vec())
            .unwrap_or_default()
    }

    /// Scroll the viewport so the nearest OSC 133 prompt strictly above the current
    /// viewport top becomes visible at the top of the screen. Returns `true` if scrolled.
    pub fn jump_to_prev_prompt(&self) -> bool {
        let Ok(mut inner) = self.inner.lock() else {
            return false;
        };
        let history_size = inner.term.grid().history_size() as i64;
        let display_offset = inner.term.grid().display_offset() as i64;
        let viewport_top_abs = history_size - display_offset;

        let target = inner
            .osc133_tracker
            .blocks()
            .iter()
            .rev()
            .map(|b| b.prompt_line)
            .find(|&line| line < viewport_top_abs);

        let Some(target_abs) = target else {
            return false;
        };

        let desired_offset = (history_size - target_abs).clamp(0, history_size);
        let delta = desired_offset - display_offset;
        if delta != 0 {
            inner.term.scroll_display(Scroll::Delta(delta as i32));
        }
        true
    }

    /// Scroll the viewport to the nearest OSC 133 prompt strictly below the current
    /// viewport top, or return to the live bottom if none lies below.
    /// Returns `true` if the viewport moved.
    pub fn jump_to_next_prompt(&self) -> bool {
        let Ok(mut inner) = self.inner.lock() else {
            return false;
        };
        let history_size = inner.term.grid().history_size() as i64;
        let display_offset = inner.term.grid().display_offset() as i64;
        let viewport_top_abs = history_size - display_offset;

        let target = inner
            .osc133_tracker
            .blocks()
            .iter()
            .map(|b| b.prompt_line)
            .find(|&line| line > viewport_top_abs);

        match target {
            Some(target_abs) => {
                let desired_offset = (history_size - target_abs).clamp(0, history_size);
                let delta = desired_offset - display_offset;
                if delta != 0 {
                    inner.term.scroll_display(Scroll::Delta(delta as i32));
                    true
                } else {
                    false
                }
            }
            None => {
                if display_offset > 0 {
                    inner.term.scroll_display(Scroll::Bottom);
                    true
                } else {
                    false
                }
            }
        }
    }

    /// Enable or disable raw session output logging to a file.
    pub fn set_log_file(&self, path: Option<PathBuf>) -> std::io::Result<()> {
        let file = match path {
            Some(p) => Some(OpenOptions::new().create(true).append(true).open(p)?),
            None => None,
        };
        if let Ok(mut inner) = self.inner.lock() {
            inner.log_file = file;
        }
        Ok(())
    }

    /// Take a minimal-lock snapshot of visible lines, cursor, title, and terminal modes.
    pub fn snapshot(&self) -> TerminalSnapshot {
        let Ok(inner) = self.inner.lock() else {
            return TerminalSnapshot {
                cols: 80,
                rows: 24,
                lines: Vec::new(),
                cursor: None,
                title: None,
                display_offset: 0,
                history_size: 0,
                app_cursor_mode: false,
                bracketed_paste_mode: false,
            };
        };

        let cols = inner.cols;
        let rows = inner.rows;
        let history_size_usize = inner.term.grid().history_size();
        let history_size = history_size_usize as i64;
        let content = inner.term.renderable_content();
        let display_offset = content.display_offset;
        let mode = content.mode;
        let app_cursor_mode = mode.contains(TermMode::APP_CURSOR);
        let bracketed_paste_mode = mode.contains(TermMode::BRACKETED_PASTE);

        // Compute cursor position in viewport coordinates if visible.
        let cursor = if mode.contains(TermMode::SHOW_CURSOR) {
            let cursor_line = content.cursor.point.line.0 + display_offset as i32;
            if cursor_line >= 0 && (cursor_line as usize) < rows {
                Some(SnapshotCursor {
                    row: cursor_line as usize,
                    col: content.cursor.point.column.0,
                    shape: content.cursor.shape,
                })
            } else {
                None
            }
        } else {
            None
        };

        let mut lines: Vec<SnapshotLine> = (0..rows)
            .map(|row| {
                let grid_line = row as i32 - display_offset as i32;
                let abs_line = history_size + grid_line as i64;
                SnapshotLine {
                    row,
                    grid_line,
                    command_status: inner.osc133_tracker.status_for_line(abs_line),
                    spans: Vec::new(),
                }
            })
            .collect();

        for indexed in content.display_iter {
            let viewport_row_i32 = indexed.point.line.0 + display_offset as i32;
            if viewport_row_i32 < 0 || (viewport_row_i32 as usize) >= rows {
                continue;
            }
            let row_idx = viewport_row_i32 as usize;
            let col_idx = indexed.point.column.0;
            let cell = indexed.cell;
            let flags = cell.flags;

            if flags.contains(Flags::WIDE_CHAR_SPACER) {
                continue;
            }

            let mut fg = cell.fg;
            let mut bg = cell.bg;
            if flags.contains(Flags::INVERSE) {
                std::mem::swap(&mut fg, &mut bg);
            }
            if flags.contains(Flags::HIDDEN) {
                fg = bg;
            }

            let bold = flags.contains(Flags::BOLD);
            let italic = flags.contains(Flags::ITALIC);
            let underline = flags.contains(Flags::UNDERLINE)
                || flags.contains(Flags::DOUBLE_UNDERLINE)
                || flags.contains(Flags::UNDERCURL);
            let strikethrough = flags.contains(Flags::STRIKEOUT);
            let dim = flags.contains(Flags::DIM);

            let ch = if cell.c == '\0' { ' ' } else { cell.c };
            let cell_cols = if flags.contains(Flags::WIDE_CHAR) { 2 } else { 1 };

            let row_spans = &mut lines[row_idx].spans;
            let can_merge = row_spans.last().is_some_and(|last| {
                last.start_col + last.col_len == col_idx
                    && last.fg == fg
                    && last.bg == bg
                    && last.bold == bold
                    && last.italic == italic
                    && last.underline == underline
                    && last.strikethrough == strikethrough
                    && last.dim == dim
            });

            if can_merge {
                if let Some(last) = row_spans.last_mut() {
                    last.text.push(ch);
                    last.col_len += cell_cols;
                }
            } else {
                let mut text = String::with_capacity(16);
                text.push(ch);
                row_spans.push(SnapshotSpan {
                    start_col: col_idx,
                    col_len: cell_cols,
                    text,
                    fg,
                    bg,
                    bold,
                    italic,
                    underline,
                    strikethrough,
                    dim,
                });
            }
        }

        let title = inner.proxy.title();

        TerminalSnapshot {
            cols,
            rows,
            lines,
            cursor,
            title,
            display_offset,
            history_size: history_size_usize,
            app_cursor_mode,
            bracketed_paste_mode,
        }
    }

    /// Perform a case-insensitive search across the entire scrollback history and active viewport.
    pub fn search_scrollback(&self, query: &str) -> Vec<SearchMatch> {
        if query.is_empty() {
            return Vec::new();
        }
        let needle = query.to_lowercase();
        let needle_chars: Vec<char> = needle.chars().collect();
        if needle_chars.is_empty() {
            return Vec::new();
        }

        let Ok(inner) = self.inner.lock() else {
            return Vec::new();
        };

        let grid = inner.term.grid();
        let top = grid.topmost_line().0;
        let bottom = grid.bottommost_line().0;
        let cols = grid.columns();
        let mut matches = Vec::new();

        for line_idx in top..=bottom {
            let row = &grid[Line(line_idx)];
            let mut row_chars: Vec<(usize, char)> = Vec::with_capacity(cols);
            for col in 0..cols {
                let cell = &row[Column(col)];
                if cell.flags.contains(Flags::WIDE_CHAR_SPACER) {
                    continue;
                }
                let ch = if cell.c == '\0' { ' ' } else { cell.c };
                row_chars.push((col, ch));
            }

            let lowered: Vec<char> = row_chars
                .iter()
                .map(|(_, ch)| ch.to_lowercase().next().unwrap_or(*ch))
                .collect();

            if lowered.len() < needle_chars.len() {
                continue;
            }

            let mut i = 0;
            while i + needle_chars.len() <= lowered.len() {
                if lowered[i..i + needle_chars.len()] == needle_chars[..] {
                    let start_col = row_chars[i].0;
                    let end_col = row_chars[i + needle_chars.len() - 1].0 + 1;
                    let matched_text: String = row_chars[i..i + needle_chars.len()]
                        .iter()
                        .map(|(_, c)| *c)
                        .collect();
                    matches.push(SearchMatch {
                        line: line_idx,
                        start_col,
                        end_col,
                        text: matched_text,
                    });
                    i += needle_chars.len();
                } else {
                    i += 1;
                }
            }
        }

        matches
    }
}
