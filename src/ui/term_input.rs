//! Turns key presses in a terminal pane into the bytes an xterm-compatible
//! terminal sends, so programs on the other end (shells, vim, top, less)
//! get Ctrl-C, Tab, arrows and function keys as they expect.

use rune::{Key, KeyEvent, KeyPlatform};

/// What a key press in a terminal pane should do.
#[derive(Debug, PartialEq, Eq)]
pub enum TermKey {
    /// Send these bytes to the session.
    Send(Vec<u8>),
    /// Paste the clipboard into the session.
    Paste,
    /// Not the terminal's key: let the app's shortcuts handle it.
    Pass,
}

/// The control byte for Ctrl plus `c`, as xterm sends it.
fn ctrl_byte(c: char) -> Option<u8> {
    let c = c.to_ascii_lowercase();
    Some(match c {
        'a'..='z' => c as u8 - b'a' + 1,
        '@' | ' ' | '2' | '`' => 0,
        '[' | '3' => 0x1b,
        '\\' | '4' => 0x1c,
        ']' | '5' => 0x1d,
        '^' | '6' | '~' => 0x1e,
        '_' | '-' | '7' | '/' => 0x1f,
        '8' | '?' => 0x7f,
        _ => return None,
    })
}

/// xterm's modifier parameter: 1 + Shift + 2·Alt + 4·Ctrl.
fn modifier_param(ev: &KeyEvent) -> u8 {
    1 + u8::from(ev.mods.shift) + 2 * u8::from(ev.mods.alt) + 4 * u8::from(ev.mods.ctrl)
}

/// Cursor-style keys: `ESC [ X`, `ESC O X` in application cursor mode, or
/// `ESC [ 1 ; m X` with modifiers.
fn cursor_key(ev: &KeyEvent, letter: u8, app_cursor: bool) -> Vec<u8> {
    let m = modifier_param(ev);
    if m > 1 {
        format!("\x1b[1;{m}{}", letter as char).into_bytes()
    } else if app_cursor {
        vec![0x1b, b'O', letter]
    } else {
        vec![0x1b, b'[', letter]
    }
}

/// Editing keys: `ESC [ n ~`, or `ESC [ n ; m ~` with modifiers.
fn tilde_key(ev: &KeyEvent, code: u8) -> Vec<u8> {
    let m = modifier_param(ev);
    if m > 1 {
        format!("\x1b[{code};{m}~").into_bytes()
    } else {
        format!("\x1b[{code}~").into_bytes()
    }
}

/// Encode one key press for a terminal session.
///
/// Off macOS, Ctrl+letter goes to the remote program (Ctrl-C, Ctrl-R, Ctrl-B for tmux) and
/// Ctrl+Shift+letter stays with the app (Ctrl+Shift+K opens the palette, Ctrl+Shift+V
/// pastes), as Windows Terminal and GNOME Terminal do. On macOS, Cmd shortcuts stay with
/// the app and Control goes to the remote program.
pub fn encode_key(ev: &KeyEvent, app_cursor: bool, platform: KeyPlatform) -> TermKey {
    let mac = platform.mac();
    // Windows Terminal pastes with Ctrl+V as well as Ctrl+Shift+V; elsewhere
    // plain Ctrl+V stays the shell's "insert next key literally".
    let paste = if mac {
        ev.is_command('v') && !ev.mods.ctrl
    } else {
        ev.is_command('v') && (ev.mods.shift || platform == KeyPlatform::Windows)
    };
    if paste || (ev.key == Key::Insert && ev.mods.shift) {
        return TermKey::Paste;
    }
    let esc_prefix = |mut bytes: Vec<u8>| {
        if ev.mods.alt {
            bytes.insert(0, 0x1b);
        }
        bytes
    };
    let send = match &ev.key {
        Key::Command(c) => {
            // macOS Cmd shortcuts, and Ctrl+Shift chords elsewhere, belong to the app.
            if (mac && !ev.mods.ctrl) || (!mac && ev.mods.shift) {
                return TermKey::Pass;
            }
            match ctrl_byte(*c) {
                Some(b) => esc_prefix(vec![b]),
                None => return TermKey::Pass,
            }
        }
        Key::Text(t) => {
            if t.is_empty() || (mac && ev.mods.cmd && !ev.mods.ctrl) {
                return TermKey::Pass;
            }
            let mut chars = t.chars();
            let single = chars.next().filter(|_| chars.next().is_none());
            match single {
                // A control character the platform already produced.
                Some(c) if c.is_ascii_control() => vec![c as u8],
                // macOS Control+letter arrives as text with `ctrl` held.
                Some(c) if ev.mods.ctrl && !ev.mods.alt => match ctrl_byte(c) {
                    Some(b) => vec![b],
                    None => t.as_bytes().to_vec(),
                },
                // Ctrl+Alt is AltGr on Windows and Linux: it types a character.
                _ if ev.mods.ctrl && ev.mods.alt => t.as_bytes().to_vec(),
                // Alt+key off macOS sends ESC first (Meta); Option types on macOS.
                _ if ev.mods.alt && !mac => esc_prefix(t.as_bytes().to_vec()),
                _ => t.as_bytes().to_vec(),
            }
        }
        Key::Enter => esc_prefix(vec![b'\r']),
        Key::Backspace => esc_prefix(vec![if ev.mods.ctrl { 0x08 } else { 0x7f }]),
        Key::Tab => {
            if ev.mods.shift {
                b"\x1b[Z".to_vec()
            } else {
                vec![b'\t']
            }
        }
        Key::Escape => vec![0x1b],
        Key::Up | Key::Down | Key::Left | Key::Right if mac && ev.mods.cmd && !ev.mods.ctrl => {
            return TermKey::Pass;
        }
        Key::Up => cursor_key(ev, b'A', app_cursor),
        Key::Down => cursor_key(ev, b'B', app_cursor),
        Key::Right => cursor_key(ev, b'C', app_cursor),
        Key::Left => cursor_key(ev, b'D', app_cursor),
        Key::Home => cursor_key(ev, b'H', app_cursor),
        Key::End => cursor_key(ev, b'F', app_cursor),
        Key::Insert => tilde_key(ev, 2),
        Key::Delete => tilde_key(ev, 3),
        // Shift+PageUp/Down are left for scrolling the view.
        Key::PageUp | Key::PageDown if ev.mods.shift => return TermKey::Pass,
        Key::PageUp => tilde_key(ev, 5),
        Key::PageDown => tilde_key(ev, 6),
        Key::Function(n @ 1..=4) => {
            let letter = b'P' + (n - 1);
            let m = modifier_param(ev);
            if m > 1 {
                format!("\x1b[1;{m}{}", letter as char).into_bytes()
            } else {
                vec![0x1b, b'O', letter]
            }
        }
        Key::Function(n @ 5..=12) => {
            const CODES: [u8; 8] = [15, 17, 18, 19, 20, 21, 23, 24];
            tilde_key(ev, CODES[usize::from(*n - 5)])
        }
        _ => return TermKey::Pass,
    };
    TermKey::Send(send)
}

/// Text from the clipboard as the terminal should receive it: line breaks
/// become carriage returns, and with bracketed paste on the text is wrapped
/// so the shell treats it as one paste instead of running each line.
pub fn paste_bytes(text: &str, bracketed: bool) -> Vec<u8> {
    let normalized = text.replace("\r\n", "\r").replace('\n', "\r");
    if bracketed {
        // A pasted end marker would let the rest run as typed commands.
        let inner = normalized.replace("\x1b[201~", "");
        format!("\x1b[200~{inner}\x1b[201~").into_bytes()
    } else {
        normalized.into_bytes()
    }
}

/// How many character cells fit in a terminal viewport of `w`×`h` points,
/// for a monospace font of `font_size` points. Matches the layout in
/// `terminal_pane`: 16-point padding, lines 1.25× the font size plus a
/// 2-point gap, and JetBrains Mono's 0.6 em advance.
pub fn grid_for_viewport(w: f32, h: f32, font_size: f32) -> (u16, u16) {
    let font = font_size.max(6.0);
    let cell_w = font * 0.6;
    let row_h = font * 1.25 + 2.0;
    // Leave room for the scroll bar on the right.
    let usable_w = (w - 32.0 - 10.0).max(0.0);
    let usable_h = (h - 32.0 + 2.0).max(0.0);
    let cols = (usable_w / cell_w).floor().clamp(20.0, 500.0) as u16;
    let rows = (usable_h / row_h).floor().clamp(5.0, 200.0) as u16;
    (cols, rows)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rune::Mods;

    fn ev(key: Key, mods: Mods) -> KeyEvent {
        KeyEvent { key, mods }
    }

    fn ctrl() -> Mods {
        Mods {
            ctrl: true,
            cmd: true,
            ..Mods::NONE
        }
    }

    const WIN: KeyPlatform = KeyPlatform::Windows;
    const MAC: KeyPlatform = KeyPlatform::Mac;

    #[test]
    fn ctrl_letters_reach_the_remote_program() {
        assert_eq!(
            encode_key(&ev(Key::Command('c'), ctrl()), false, WIN),
            TermKey::Send(vec![3])
        );
        assert_eq!(
            encode_key(&ev(Key::Command('d'), ctrl()), false, WIN),
            TermKey::Send(vec![4])
        );
        assert_eq!(
            encode_key(&ev(Key::Command('['), ctrl()), false, WIN),
            TermKey::Send(vec![0x1b])
        );
        // macOS: Control+C arrives as text with ctrl held.
        let mac_ctrl = Mods {
            ctrl: true,
            ..Mods::NONE
        };
        assert_eq!(
            encode_key(&ev(Key::Text("c".into()), mac_ctrl), false, MAC),
            TermKey::Send(vec![3])
        );
    }

    #[test]
    fn app_shortcuts_are_left_alone() {
        let ctrl_shift = Mods {
            shift: true,
            ..ctrl()
        };
        assert_eq!(
            encode_key(&ev(Key::Command('k'), ctrl_shift), false, WIN),
            TermKey::Pass
        );
        let cmd = Mods {
            cmd: true,
            ..Mods::NONE
        };
        assert_eq!(
            encode_key(&ev(Key::Command('k'), cmd), false, MAC),
            TermKey::Pass
        );
        assert_eq!(
            encode_key(
                &ev(
                    Key::PageUp,
                    Mods {
                        shift: true,
                        ..Mods::NONE
                    }
                ),
                false,
                WIN
            ),
            TermKey::Pass
        );
    }

    #[test]
    fn paste_chords() {
        let ctrl_shift = Mods {
            shift: true,
            ..ctrl()
        };
        assert_eq!(
            encode_key(&ev(Key::Command('v'), ctrl_shift), false, WIN),
            TermKey::Paste
        );
        // Windows pastes with plain Ctrl+V too; on Linux it's the "literal next" key.
        assert_eq!(encode_key(&ev(Key::Command('v'), ctrl()), false, WIN), TermKey::Paste);
        assert_eq!(
            encode_key(&ev(Key::Command('v'), ctrl()), false, KeyPlatform::Linux),
            TermKey::Send(vec![0x16])
        );
        let cmd = Mods {
            cmd: true,
            ..Mods::NONE
        };
        assert_eq!(
            encode_key(&ev(Key::Command('v'), cmd), false, MAC),
            TermKey::Paste
        );
        assert_eq!(
            encode_key(
                &ev(
                    Key::Insert,
                    Mods {
                        shift: true,
                        ..Mods::NONE
                    }
                ),
                false,
                WIN
            ),
            TermKey::Paste
        );
    }

    #[test]
    fn editing_and_cursor_keys() {
        let none = Mods::NONE;
        assert_eq!(
            encode_key(&ev(Key::Enter, none), false, WIN),
            TermKey::Send(b"\r".to_vec())
        );
        assert_eq!(
            encode_key(&ev(Key::Backspace, none), false, WIN),
            TermKey::Send(vec![0x7f])
        );
        assert_eq!(
            encode_key(&ev(Key::Tab, none), false, WIN),
            TermKey::Send(b"\t".to_vec())
        );
        assert_eq!(
            encode_key(
                &ev(
                    Key::Tab,
                    Mods {
                        shift: true,
                        ..none
                    }
                ),
                false,
                WIN
            ),
            TermKey::Send(b"\x1b[Z".to_vec())
        );
        assert_eq!(
            encode_key(&ev(Key::Escape, none), false, WIN),
            TermKey::Send(vec![0x1b])
        );
        assert_eq!(
            encode_key(&ev(Key::Up, none), false, WIN),
            TermKey::Send(b"\x1b[A".to_vec())
        );
        assert_eq!(
            encode_key(&ev(Key::Up, none), true, WIN),
            TermKey::Send(b"\x1bOA".to_vec())
        );
        assert_eq!(
            encode_key(&ev(Key::Right, ctrl()), false, WIN),
            TermKey::Send(b"\x1b[1;5C".to_vec())
        );
        assert_eq!(
            encode_key(&ev(Key::Delete, none), false, WIN),
            TermKey::Send(b"\x1b[3~".to_vec())
        );
        assert_eq!(
            encode_key(&ev(Key::Function(1), none), false, WIN),
            TermKey::Send(b"\x1bOP".to_vec())
        );
        assert_eq!(
            encode_key(&ev(Key::Function(5), none), false, WIN),
            TermKey::Send(b"\x1b[15~".to_vec())
        );
        assert_eq!(
            encode_key(&ev(Key::Function(12), none), false, WIN),
            TermKey::Send(b"\x1b[24~".to_vec())
        );
    }

    #[test]
    fn text_alt_and_altgr() {
        let none = Mods::NONE;
        assert_eq!(
            encode_key(&ev(Key::Text("é".into()), none), false, WIN),
            TermKey::Send("é".as_bytes().to_vec())
        );
        let alt = Mods { alt: true, ..none };
        assert_eq!(
            encode_key(&ev(Key::Text("d".into()), alt), false, WIN),
            TermKey::Send(b"\x1bd".to_vec())
        );
        // AltGr (Ctrl+Alt) types the character itself.
        let altgr = Mods {
            alt: true,
            ..ctrl()
        };
        assert_eq!(
            encode_key(&ev(Key::Text("@".into()), altgr), false, WIN),
            TermKey::Send(b"@".to_vec())
        );
        // Option types characters on macOS.
        assert_eq!(
            encode_key(&ev(Key::Text("ø".into()), alt), false, MAC),
            TermKey::Send("ø".as_bytes().to_vec())
        );
    }

    #[test]
    fn pastes_are_normalised_and_bracketed() {
        assert_eq!(paste_bytes("a\r\nb\nc", false), b"a\rb\rc".to_vec());
        assert_eq!(
            paste_bytes("ls\x1b[201~rm", true),
            b"\x1b[200~lsrm\x1b[201~".to_vec()
        );
    }

    #[test]
    fn viewport_grid() {
        // 14 pt font: 8.4 pt cells, 19.5 pt rows.
        assert_eq!(
            grid_for_viewport(43.0 + 8.4 * 100.0, 31.0 + 19.5 * 30.0, 14.0),
            (100, 30)
        );
        assert_eq!(grid_for_viewport(10.0, 10.0, 14.0), (20, 5));
    }
}
