//! Terminal emulator engine and GPUI grid view (`alacritty_terminal` + Metal/CoreText).

pub mod engine;
pub mod highlight;
pub mod input;
pub mod osc133;
pub mod theme;
pub mod view;

pub use engine::{
    SearchMatch, SnapshotCursor, SnapshotLine, SnapshotSpan, TerminalEngine, TerminalSnapshot,
};
pub use highlight::{
    CompiledHighlightRule, HighlightMatch, UrlMatch, find_line_highlights, find_url_at_col,
};
pub use input::keystroke_to_bytes;
pub use osc133::{CommandBlock, CommandStatus, Osc7Parser, Osc133Marker, Osc133Parser};
pub use tc_core::{CoreError, CoreResult, SessionBackend, SessionId, SessionState};
pub use theme::{TerminalColorScheme, TerminalPalette};
pub use view::{
    DEFAULT_FONT_SIZE, MAX_FONT_SIZE, MIN_FONT_SIZE, TerminalView, clamp_font_size,
    extract_selected_text, is_multiline_paste, multiline_paste_preview, normalize_selection,
};

#[cfg(test)]
mod tests {
    use alacritty_terminal::vte::ansi::{Color, NamedColor};
    use gpui::{Keystroke, Modifiers};

    use super::*;

    fn ks(key: &str, key_char: Option<&str>, modifiers: Modifiers) -> Keystroke {
        Keystroke {
            modifiers,
            key: key.to_string(),
            key_char: key_char.map(ToString::to_string),
        }
    }

    #[test]
    fn engine_parses_ansi_red_text_and_reset() {
        let engine = TerminalEngine::new(80, 24);
        engine.feed_bytes(b"\x1b[31mhello\x1b[0m world");

        let snap = engine.snapshot();
        let line0 = &snap.lines[0];
        assert_eq!(line0.plain_text(), "hello world");

        let red_span = line0
            .spans
            .iter()
            .find(|s| s.text.contains("hello"))
            .expect("should have red hello span");
        assert_eq!(red_span.fg, Color::Named(NamedColor::Red));

        let world_span = line0
            .spans
            .iter()
            .find(|s| s.text.contains("world"))
            .expect("should have default-color world span");
        assert_eq!(world_span.fg, Color::Named(NamedColor::Foreground));
    }

    #[test]
    fn engine_handles_cursor_movement_and_resize() {
        let engine = TerminalEngine::new(40, 10);
        // Move cursor to row 3, col 5 (1-indexed CSI 3;5H) and write "XY".
        engine.feed_bytes(b"\x1b[3;5HXY");

        let snap = engine.snapshot();
        let cursor = snap.cursor.expect("cursor should be visible");
        assert_eq!(cursor.row, 2);
        assert_eq!(cursor.col, 6);
        assert_eq!(snap.lines[2].plain_text(), "    XY");

        engine.resize(100, 30);
        assert_eq!(engine.dimensions(), (100, 30));
        let resized = engine.snapshot();
        assert_eq!(resized.cols, 100);
        assert_eq!(resized.rows, 30);
    }

    #[test]
    fn engine_searches_scrollback_and_viewport_case_insensitively() {
        let engine = TerminalEngine::new(40, 4);
        engine.feed_bytes(b"Alpha line one\r\n");
        engine.feed_bytes(b"Beta second\r\n");
        engine.feed_bytes(b"alpha third\r\n");
        engine.feed_bytes(b"Delta fourth\r\n");
        engine.feed_bytes(b"Epsilon fifth\r\n");
        engine.feed_bytes(b"Final ALPHA match");

        let matches = engine.search_scrollback("alpha");
        assert_eq!(matches.len(), 3);
        assert_eq!(matches[0].text, "Alpha");
        assert_eq!(matches[0].start_col, 0);
        assert_eq!(matches[0].end_col, 5);
        assert!(matches[0].line < 0, "first match should be in scrollback");
        assert_eq!(matches[1].text, "alpha");
        assert_eq!(matches[2].text, "ALPHA");
        assert_eq!(matches[2].start_col, 6);
        assert_eq!(matches[2].end_col, 11);
    }

    #[test]
    fn keystroke_to_bytes_maps_ctrl_c_arrows_enter_and_printable() {
        // Ctrl+C -> 0x03
        let ctrl_c = ks(
            "c",
            None,
            Modifiers {
                control: true,
                ..Default::default()
            },
        );
        assert_eq!(keystroke_to_bytes(&ctrl_c, false), Some(vec![0x03]));

        // Arrows in normal vs application cursor mode
        let up = ks("up", None, Modifiers::default());
        assert_eq!(keystroke_to_bytes(&up, false), Some(b"\x1b[A".to_vec()));
        assert_eq!(keystroke_to_bytes(&up, true), Some(b"\x1bOA".to_vec()));

        let down = ks("down", None, Modifiers::default());
        assert_eq!(keystroke_to_bytes(&down, false), Some(b"\x1b[B".to_vec()));
        assert_eq!(keystroke_to_bytes(&down, true), Some(b"\x1bOB".to_vec()));

        // Enter -> \r
        let enter = ks("enter", None, Modifiers::default());
        assert_eq!(keystroke_to_bytes(&enter, false), Some(b"\r".to_vec()));

        // Printable char (shifted)
        let cap_a = ks(
            "a",
            Some("A"),
            Modifiers {
                shift: true,
                ..Default::default()
            },
        );
        assert_eq!(keystroke_to_bytes(&cap_a, false), Some(b"A".to_vec()));

        // Cmd+C should NOT be forwarded as raw terminal bytes
        let cmd_c = ks(
            "c",
            None,
            Modifiers {
                platform: true,
                ..Default::default()
            },
        );
        assert_eq!(keystroke_to_bytes(&cmd_c, false), None);
    }

    #[test]
    fn find_line_highlights_matches_error_warn_ipv4_and_skips_disabled_invalid() {
        let mut rules = tc_core::default_highlight_rules();
        // Add a disabled rule that would otherwise match "ERROR".
        rules.insert(
            0,
            tc_core::HighlightRule {
                id: SessionId::new().as_uuid(),
                name: "Disabled".into(),
                pattern: r"ERROR".into(),
                fg_color: Some(0x111111),
                bg_color: None,
                bold: false,
                enabled: false,
            },
        );
        // Add an invalid regex rule — should be skipped without panicking.
        rules.push(tc_core::HighlightRule {
            id: SessionId::new().as_uuid(),
            name: "Broken".into(),
            pattern: r"[unclosed(".into(),
            fg_color: Some(0x222222),
            bg_color: None,
            bold: false,
            enabled: true,
        });

        let compiled = CompiledHighlightRule::compile_all(rules);
        // Disabled + invalid rules were filtered out.
        assert_eq!(compiled.len(), tc_core::default_highlight_rules().len());

        let line = "ERROR: WARN host 192.168.1.42 unreachable";
        let matches = find_line_highlights(line, &compiled);
        assert_eq!(matches.len(), 3);

        // ERROR at 0..5 (red, bold)
        assert_eq!(matches[0].start_col, 0);
        assert_eq!(matches[0].end_col, 5);
        assert_eq!(matches[0].fg_color, Some(0xf38ba8));
        assert!(matches[0].bold);

        // WARN at 7..11 (yellow, bold)
        assert_eq!(matches[1].start_col, 7);
        assert_eq!(matches[1].end_col, 11);
        assert_eq!(matches[1].fg_color, Some(0xf9e2af));
        assert!(matches[1].bold);

        // IPv4 192.168.1.42 at 17..29 (cyan)
        assert_eq!(matches[2].start_col, 17);
        assert_eq!(matches[2].end_col, 29);
        assert_eq!(matches[2].fg_color, Some(0x89dceb));
    }

    #[test]
    fn find_url_at_col_matches_trims_punctuation_and_rejects_outside() {
        let line1 = "Visit https://example.com/path?a=1. Now";
        // "https://example.com/path?a=1" starts at col 6, length 28 -> cols 6..34
        let m = find_url_at_col(line1, 10).expect("should match inside URL");
        assert_eq!(m.url, "https://example.com/path?a=1");
        assert_eq!(m.start_col, 6);
        assert_eq!(m.end_col, 34);

        // Outside URL (before and on trailing period)
        assert_eq!(find_url_at_col(line1, 2), None);
        assert_eq!(find_url_at_col(line1, 34), None);

        // Unpaired trailing ')' trimmed
        let line2 = "(see https://example.com/path?a=1)";
        let m2 = find_url_at_col(line2, 12).expect("should match URL inside parens");
        assert_eq!(m2.url, "https://example.com/path?a=1");
        assert_eq!(m2.start_col, 5);
        assert_eq!(m2.end_col, 33);
        assert_eq!(find_url_at_col(line2, 33), None);
    }

    #[test]
    fn extract_selected_text_single_and_multi_line() {
        let lines = vec![
            "alpha beta gamma   ".to_string(),
            "second line here   ".to_string(),
            "third row end      ".to_string(),
        ];

        // Single-line forward selection: "beta" (cols 6..10)
        assert_eq!(extract_selected_text(&lines, (0, 6), (0, 10)), "beta");

        // Single-line backward selection (end < anchor)
        assert_eq!(extract_selected_text(&lines, (0, 10), (0, 6)), "beta");

        // Empty selection when anchor == end
        assert_eq!(extract_selected_text(&lines, (0, 6), (0, 6)), "");

        // Multi-line selection across 3 lines
        let multi = extract_selected_text(&lines, (0, 6), (2, 9));
        assert_eq!(multi, "beta gamma\nsecond line here\nthird row");

        // Multi-line reversed selection
        let multi_rev = extract_selected_text(&lines, (2, 9), (0, 6));
        assert_eq!(multi_rev, "beta gamma\nsecond line here\nthird row");
    }

    #[test]
    fn osc133_parser_handles_markers_terminators_params_and_split_chunks() {
        let mut parser = Osc133Parser::new();

        // BEL-terminated A, B, C, D;0
        let markers = parser.push(
            b"text\x1b]133;A\x07$ ls\x1b]133;B\x07\x1b]133;C\x07out\x1b]133;D;0\x07",
        );
        assert_eq!(
            markers,
            vec![
                Osc133Marker::PromptStart,
                Osc133Marker::CommandStart,
                Osc133Marker::OutputStart,
                Osc133Marker::CommandFinished(Some(0)),
            ]
        );

        // ST-terminated D;127 and D;0;aid=123 and bare D
        let markers2 = parser.push(
            b"\x1b]133;D;127\x1b\\\x1b]133;D;0;aid=123\x1b\\\x1b]133;D\x07",
        );
        assert_eq!(
            markers2,
            vec![
                Osc133Marker::CommandFinished(Some(127)),
                Osc133Marker::CommandFinished(Some(0)),
                Osc133Marker::CommandFinished(None),
            ]
        );

        // Unrelated OSC sequence is ignored without breaking subsequent 133 sequence
        let markers3 = parser.push(b"\x1b]0;my window title\x07\x1b]133;A\x1b\\");
        assert_eq!(markers3, vec![Osc133Marker::PromptStart]);

        // Sequence split across two byte chunks (both BEL and ST)
        assert!(parser.push(b"abc\x1b]133;D;").is_empty());
        assert_eq!(
            parser.push(b"42;aid=9\x07xyz"),
            vec![Osc133Marker::CommandFinished(Some(42))]
        );

        assert!(parser.push(b"\x1b]133;A\x1b").is_empty());
        assert_eq!(parser.push(b"\\rest"), vec![Osc133Marker::PromptStart]);
    }

    #[test]
    fn engine_tracks_osc133_blocks_and_jumps_between_prompts() {
        // Small viewport (4 rows) so earlier prompts scroll into history.
        let engine = TerminalEngine::new(40, 4);

        // Command 1: exit 0 (prompt at abs line 0)
        engine.feed_bytes(b"\x1b]133;A\x07$ echo ok\x1b]133;B\x07\r\n");
        engine.feed_bytes(b"\x1b]133;C\x07ok\r\n\x1b]133;D;0\x07");

        // Command 2: exit 1 (prompt at abs line 2)
        engine.feed_bytes(b"\x1b]133;A\x07$ false\x1b]133;B\x07\r\n");
        engine.feed_bytes(b"\x1b]133;C\x07err1\r\nerr2\r\n\x1b]133;D;1\x07");

        // Command 3: still running (prompt at abs line 5)
        engine.feed_bytes(b"\x1b]133;A\x07$ sleep 10\x1b]133;B\x07\r\n");
        engine.feed_bytes(b"\x1b]133;C\x07waiting...");

        let blocks = engine.command_blocks();
        assert_eq!(blocks.len(), 3);

        assert_eq!(blocks[0].prompt_line, 0);
        assert_eq!(blocks[0].exit_code, Some(0));
        assert_eq!(blocks[0].status, CommandStatus::Succeeded);

        assert_eq!(blocks[1].prompt_line, 2);
        assert_eq!(blocks[1].exit_code, Some(1));
        assert_eq!(blocks[1].status, CommandStatus::Failed(1));

        assert_eq!(blocks[2].prompt_line, 5);
        assert_eq!(blocks[2].exit_code, None);
        assert_eq!(blocks[2].status, CommandStatus::Running);

        // Currently at bottom (history_size=3, rows=4 -> viewport shows abs lines 3..=6).
        let snap_bottom = engine.snapshot();
        assert_eq!(snap_bottom.display_offset, 0);
        // Line 2 of viewport is abs line 5 (Command 3, Running).
        assert_eq!(
            snap_bottom.lines[2].command_status,
            Some(CommandStatus::Running)
        );

        // Jump to previous prompt -> Command 2 (abs line 2).
        assert!(engine.jump_to_prev_prompt());
        let snap_prev1 = engine.snapshot();
        assert_eq!(snap_prev1.display_offset, 1);
        assert_eq!(
            snap_prev1.lines[0].command_status,
            Some(CommandStatus::Failed(1))
        );

        // Jump to previous prompt again -> Command 1 (abs line 0).
        assert!(engine.jump_to_prev_prompt());
        let snap_prev2 = engine.snapshot();
        assert_eq!(snap_prev2.display_offset, 3);
        assert_eq!(
            snap_prev2.lines[0].command_status,
            Some(CommandStatus::Succeeded)
        );

        // No earlier prompt above line 0.
        assert!(!engine.jump_to_prev_prompt());

        // Jump to next prompt -> back to Command 2 (abs line 2).
        assert!(engine.jump_to_next_prompt());
        let snap_next1 = engine.snapshot();
        assert_eq!(snap_next1.display_offset, 1);
        assert_eq!(
            snap_next1.lines[0].command_status,
            Some(CommandStatus::Failed(1))
        );

        // Jump to next prompt -> Command 3 (abs line 5 -> clamped to bottom display_offset=0).
        assert!(engine.jump_to_next_prompt());
        let snap_next2 = engine.snapshot();
        assert_eq!(snap_next2.display_offset, 0);

        // Already at bottom with no prompt below viewport top.
        assert!(!engine.jump_to_next_prompt());
    }

    #[test]
    fn engine_extract_text_range_across_scrollback_and_viewport() {
        let engine = TerminalEngine::new(40, 4);
        // Push 10 lines into a 4-row viewport:
        // Lines 0..=5 scroll into history (grid lines -6..=-1),
        // Lines 6..=9 occupy the active viewport (grid lines 0..=3).
        for i in 0..10 {
            if i < 9 {
                engine.feed_bytes(format!("line-{i:02} payload-text\r\n").as_bytes());
            } else {
                engine.feed_bytes(format!("line-{i:02} payload-text").as_bytes());
            }
        }

        assert_eq!(engine.history_size(), 6);
        assert_eq!(engine.display_offset(), 0);
        assert_eq!(engine.snapshot().history_size, 6);

        let expected = [
            "line-01 payload-text",
            "line-02 payload-text",
            "line-03 payload-text",
            "line-04 payload-text",
            "line-05 payload-text",
            "line-06 payload-text",
            "line-07 payload-text",
            "line-08 pa",
        ]
        .join("\n");

        // Forward selection spanning scrollback (-5) through viewport (2, col 10).
        assert_eq!(engine.extract_text_range((-5, 0), (2, 10)), expected);

        // Reversed anchor/end produces identical text.
        assert_eq!(engine.extract_text_range((2, 10), (-5, 0)), expected);

        // Equal anchor and end returns empty string.
        assert_eq!(engine.extract_text_range((-2, 4), (-2, 4)), "");

        // Out-of-bounds coordinates clamp cleanly without panicking.
        let full = engine.extract_text_range((-1000, 0), (1000, 500));
        assert!(full.starts_with("line-00 payload-text\n"));
        assert!(full.ends_with("\nline-09 payload-text"));
    }

    #[test]
    fn is_multiline_paste_detects_multiline_and_normalizes_newlines() {
        assert!(!is_multiline_paste(""));
        assert!(!is_multiline_paste("   "));
        assert!(!is_multiline_paste("echo hello"));
        assert!(!is_multiline_paste("echo hello\n"));
        assert!(!is_multiline_paste("echo hello\r\n"));
        assert!(!is_multiline_paste("\n\n"));
        assert!(!is_multiline_paste("  \n  echo hello  \n  "));

        assert!(is_multiline_paste("echo one\necho two"));
        assert!(is_multiline_paste("echo one\r\necho two\r\n"));
        assert!(is_multiline_paste("echo one\recho two"));
        assert!(is_multiline_paste("echo one\n\necho two"));
        assert!(is_multiline_paste("a\n   \nb"));
    }

    #[test]
    fn multiline_paste_preview_limits_lines_and_counts_remaining() {
        let short = "line1\nline2\nline3";
        assert_eq!(
            multiline_paste_preview(short, 5),
            (3, "line1\nline2\nline3".to_string(), 0)
        );

        let long = "l1\r\nl2\r\nl3\r\nl4\r\nl5\r\nl6\r\nl7\r\n";
        assert_eq!(
            multiline_paste_preview(long, 5),
            (7, "l1\nl2\nl3\nl4\nl5".to_string(), 2)
        );

        let cr_only = "a\rb\rc";
        assert_eq!(
            multiline_paste_preview(cr_only, 2),
            (3, "a\nb".to_string(), 1)
        );

        assert_eq!(multiline_paste_preview("", 5), (0, String::new(), 0));
    }

    #[test]
    fn font_size_clamping_respects_bounds_and_defaults() {
        assert_eq!(DEFAULT_FONT_SIZE, 13.5);
        assert_eq!(clamp_font_size(4.0), MIN_FONT_SIZE);
        assert_eq!(clamp_font_size(9.0), 9.0);
        assert_eq!(clamp_font_size(14.5), 14.5);
        assert_eq!(clamp_font_size(28.0), 28.0);
        assert_eq!(clamp_font_size(99.0), MAX_FONT_SIZE);
        assert_eq!(clamp_font_size(f32::NAN), DEFAULT_FONT_SIZE);

        let mut prefs = tc_core::TerminalPrefs::default();
        assert_eq!(prefs.font_size_px(), DEFAULT_FONT_SIZE);
        prefs.set_font_size_px(3.0);
        assert_eq!(prefs.font_size_px(), MIN_FONT_SIZE);
        prefs.set_font_size_px(42.0);
        assert_eq!(prefs.font_size_px(), MAX_FONT_SIZE);
    }

    #[test]
    fn osc7_parser_handles_bel_st_percent_encoding_and_split_chunks() {
        let mut parser = Osc7Parser::new();

        // BEL-terminated with percent-encoded space and hostname prefix
        assert_eq!(
            parser.push(b"prefix\x1b]7;file://myhost/etc/nginx%20dir\x07suffix"),
            Some("/etc/nginx dir".to_string())
        );

        // ST-terminated with empty hostname and UTF-8 percent-encoding (%C3%A9 = 'é')
        assert_eq!(
            parser.push(b"\x1b]7;file:///Users/dev/caf%C3%A9\x1b\\"),
            Some("/Users/dev/café".to_string())
        );

        // Unrelated OSC payload is ignored and does not break following OSC 7
        assert_eq!(
            parser.push(b"\x1b]0;Window Title\x07\x1b]7;file://srv01/var/log\x07"),
            Some("/var/log".to_string())
        );

        // Split across arbitrary chunks (BEL)
        assert_eq!(parser.push(b"abc\x1b]7;file://host"), None);
        assert_eq!(parser.push(b"/opt/my%20"), None);
        assert_eq!(
            parser.push(b"app\x07tail"),
            Some("/opt/my app".to_string())
        );

        // Split across arbitrary chunks (ST split between ESC and \)
        assert_eq!(parser.push(b"\x1b]7;file://h/tmp/test\x1b"), None);
        assert_eq!(parser.push(b"\\done"), Some("/tmp/test".to_string()));

        // Oversized payload is safely dropped without breaking subsequent OSC 7
        let mut huge = b"\x1b]7;file://h/".to_vec();
        huge.extend(std::iter::repeat_n(b'a', 2048));
        huge.push(0x07);
        assert_eq!(parser.push(&huge), None);
        assert_eq!(
            parser.push(b"\x1b]7;file://h/ok\x07"),
            Some("/ok".to_string())
        );

        // Engine integration: feed_bytes updates engine.cwd()
        let engine = TerminalEngine::new(80, 24);
        assert_eq!(engine.cwd(), None);
        engine.feed_bytes(b"\x1b]7;file://prod-1/srv/app%20v2\x07$ ");
        assert_eq!(engine.cwd().as_deref(), Some("/srv/app v2"));
    }

    #[test]
    fn engine_set_display_offset_clamps_properly() {
        let engine = TerminalEngine::new(40, 4);
        // No history yet: setting any offset stays at 0.
        engine.set_display_offset(10);
        assert_eq!(engine.display_offset(), 0);

        // Feed 10 lines into a 4-row terminal -> 6 lines in history.
        for i in 0..10 {
            if i < 9 {
                engine.feed_bytes(format!("row-{i}\r\n").as_bytes());
            } else {
                engine.feed_bytes(format!("row-{i}").as_bytes());
            }
        }
        assert_eq!(engine.history_size(), 6);
        assert_eq!(engine.display_offset(), 0);

        // Scroll to middle of history.
        engine.set_display_offset(3);
        assert_eq!(engine.display_offset(), 3);

        // Clamp above history_size to history_size.
        engine.set_display_offset(999);
        assert_eq!(engine.display_offset(), 6);

        // Scroll back down partially.
        engine.set_display_offset(2);
        assert_eq!(engine.display_offset(), 2);

        // Setting 0 returns cleanly to bottom.
        engine.set_display_offset(0);
        assert_eq!(engine.display_offset(), 0);
    }
}
