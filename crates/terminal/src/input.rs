use gpui::Keystroke;

/// Convert a GPUI `Keystroke` into raw terminal input bytes (VT100/xterm encoding).
///
/// Returns `None` for non-terminal shortcuts (such as `Cmd+...` on macOS) or
/// unmapped modifier-only keystrokes.
pub fn keystroke_to_bytes(keystroke: &Keystroke, app_cursor_mode: bool) -> Option<Vec<u8>> {
    let mods = keystroke.modifiers;

    // Never forward macOS Command shortcuts directly to the PTY.
    if mods.platform {
        return None;
    }

    let key = keystroke.key.as_str();

    // Handle Ctrl combinations first.
    if mods.control {
        if let Some(ctrl_byte) = ctrl_key_byte(key) {
            let mut out = Vec::with_capacity(2);
            if mods.alt {
                out.push(0x1b);
            }
            out.push(ctrl_byte);
            return Some(out);
        }
    }

    // Named special keys.
    let special: Option<&[u8]> = match key {
        "enter" => Some(b"\r"),
        "backspace" => Some(b"\x7f"),
        "tab" => {
            if mods.shift {
                Some(b"\x1b[Z")
            } else {
                Some(b"\t")
            }
        }
        "escape" => Some(b"\x1b"),
        "space" => Some(b" "),
        "up" => Some(if app_cursor_mode { b"\x1bOA" } else { b"\x1b[A" }),
        "down" => Some(if app_cursor_mode { b"\x1bOB" } else { b"\x1b[B" }),
        "right" => Some(if app_cursor_mode { b"\x1bOC" } else { b"\x1b[C" }),
        "left" => Some(if app_cursor_mode { b"\x1bOD" } else { b"\x1b[D" }),
        "home" => Some(if app_cursor_mode { b"\x1bOH" } else { b"\x1b[H" }),
        "end" => Some(if app_cursor_mode { b"\x1bOF" } else { b"\x1b[F" }),
        "insert" => Some(b"\x1b[2~"),
        "delete" => Some(b"\x1b[3~"),
        "pageup" => Some(b"\x1b[5~"),
        "pagedown" => Some(b"\x1b[6~"),
        "f1" => Some(b"\x1bOP"),
        "f2" => Some(b"\x1bOQ"),
        "f3" => Some(b"\x1bOR"),
        "f4" => Some(b"\x1bOS"),
        "f5" => Some(b"\x1b[15~"),
        "f6" => Some(b"\x1b[17~"),
        "f7" => Some(b"\x1b[18~"),
        "f8" => Some(b"\x1b[19~"),
        "f9" => Some(b"\x1b[20~"),
        "f10" => Some(b"\x1b[21~"),
        "f11" => Some(b"\x1b[23~"),
        "f12" => Some(b"\x1b[24~"),
        _ => None,
    };

    if let Some(seq) = special {
        if mods.alt && !seq.starts_with(b"\x1b") {
            let mut out = Vec::with_capacity(seq.len() + 1);
            out.push(0x1b);
            out.extend_from_slice(seq);
            return Some(out);
        }
        return Some(seq.to_vec());
    }

    // Alt + key sends ESC prefix followed by the key bytes.
    if mods.alt {
        let text = if let Some(kc) = keystroke.key_char.as_deref() {
            if !kc.is_empty() && kc.is_ascii() {
                kc
            } else {
                key
            }
        } else {
            key
        };
        if !text.is_empty() && text.chars().count() == 1 {
            let mut out = Vec::with_capacity(text.len() + 1);
            out.push(0x1b);
            out.extend_from_slice(text.as_bytes());
            return Some(out);
        }
    }

    // Printable UTF-8 text (prefer `key_char` for shifted/composed characters).
    if let Some(kc) = keystroke.key_char.as_deref() {
        if !kc.is_empty() {
            return Some(kc.as_bytes().to_vec());
        }
    }

    if key.chars().count() == 1 {
        return Some(key.as_bytes().to_vec());
    }

    None
}

fn ctrl_key_byte(key: &str) -> Option<u8> {
    match key {
        "space" | "@" | "2" => Some(0x00),
        "[" | "3" => Some(0x1b),
        "\\" | "4" => Some(0x1c),
        "]" | "5" => Some(0x1d),
        "^" | "6" => Some(0x1e),
        "_" | "-" | "7" => Some(0x1f),
        "?" | "8" => Some(0x7f),
        s if s.len() == 1 => {
            let b = s.as_bytes()[0].to_ascii_lowercase();
            if b.is_ascii_lowercase() {
                Some(b - b'a' + 1)
            } else {
                None
            }
        }
        _ => None,
    }
}
