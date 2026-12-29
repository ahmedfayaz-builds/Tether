//! Raw mode for the local console, so `tether ssh` passes every keystroke
//! (Ctrl-C, Tab, arrows) to the remote side and full-screen programs work,
//! as PuTTY's plink and OpenSSH's ssh do.

use std::io::IsTerminal;

/// Restores the console to how it was when dropped.
pub struct RawGuard {
    #[cfg(unix)]
    saved: libc::termios,
    #[cfg(windows)]
    saved: (u32, u32),
}

/// Put the console in raw mode when both stdin and stdout are terminals.
/// Returns `None` (and changes nothing) when input is piped or redirected.
pub fn enable() -> Option<RawGuard> {
    if !std::io::stdin().is_terminal() || !std::io::stdout().is_terminal() {
        return None;
    }
    imp::enable()
}

/// The console's size in columns and rows, if stdout is a terminal.
pub fn size() -> Option<(u16, u16)> {
    if !std::io::stdout().is_terminal() {
        return None;
    }
    imp::size().filter(|(c, r)| *c > 0 && *r > 0)
}

#[cfg(unix)]
mod imp {
    use super::RawGuard;

    pub fn enable() -> Option<RawGuard> {
        // SAFETY: plain termios calls on the process's own stdin descriptor,
        // with a zeroed struct that tcgetattr fills before it is used.
        unsafe {
            let mut saved: libc::termios = std::mem::zeroed();
            if libc::tcgetattr(libc::STDIN_FILENO, &mut saved) != 0 {
                return None;
            }
            let mut raw = saved;
            libc::cfmakeraw(&mut raw);
            if libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, &raw) != 0 {
                return None;
            }
            Some(RawGuard { saved })
        }
    }

    pub fn size() -> Option<(u16, u16)> {
        // SAFETY: TIOCGWINSZ fills a zeroed winsize for the stdout terminal.
        unsafe {
            let mut ws: libc::winsize = std::mem::zeroed();
            if libc::ioctl(libc::STDOUT_FILENO, libc::TIOCGWINSZ, &mut ws) != 0 {
                return None;
            }
            Some((ws.ws_col, ws.ws_row))
        }
    }

    impl Drop for RawGuard {
        fn drop(&mut self) {
            // SAFETY: restores the attributes saved by `enable`.
            unsafe {
                libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, &self.saved);
            }
        }
    }
}

#[cfg(windows)]
mod imp {
    use super::RawGuard;
    use windows_sys::Win32::System::Console::{
        GetConsoleMode, GetConsoleScreenBufferInfo, GetStdHandle, SetConsoleMode,
        CONSOLE_SCREEN_BUFFER_INFO, ENABLE_ECHO_INPUT, ENABLE_LINE_INPUT, ENABLE_PROCESSED_INPUT,
        ENABLE_VIRTUAL_TERMINAL_INPUT, ENABLE_VIRTUAL_TERMINAL_PROCESSING, STD_INPUT_HANDLE,
        STD_OUTPUT_HANDLE,
    };

    pub fn enable() -> Option<RawGuard> {
        // SAFETY: console mode calls on the process's own standard handles.
        unsafe {
            let input = GetStdHandle(STD_INPUT_HANDLE);
            let output = GetStdHandle(STD_OUTPUT_HANDLE);
            let (mut in_mode, mut out_mode) = (0u32, 0u32);
            if GetConsoleMode(input, &mut in_mode) == 0
                || GetConsoleMode(output, &mut out_mode) == 0
            {
                return None;
            }
            // Keys arrive as VT sequences (arrows as ESC [ A), with no line
            // editing, echo or Ctrl-C handling of our own.
            let raw_in = (in_mode
                & !(ENABLE_LINE_INPUT | ENABLE_ECHO_INPUT | ENABLE_PROCESSED_INPUT))
                | ENABLE_VIRTUAL_TERMINAL_INPUT;
            if SetConsoleMode(input, raw_in) == 0 {
                return None;
            }
            // Let the console draw the server's colours and cursor moves.
            SetConsoleMode(output, out_mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING);
            Some(RawGuard {
                saved: (in_mode, out_mode),
            })
        }
    }

    pub fn size() -> Option<(u16, u16)> {
        // SAFETY: fills a zeroed screen-buffer info for the stdout console.
        unsafe {
            let mut info: CONSOLE_SCREEN_BUFFER_INFO = std::mem::zeroed();
            if GetConsoleScreenBufferInfo(GetStdHandle(STD_OUTPUT_HANDLE), &mut info) == 0 {
                return None;
            }
            let w = info.srWindow;
            Some((
                (w.Right - w.Left + 1).max(0) as u16,
                (w.Bottom - w.Top + 1).max(0) as u16,
            ))
        }
    }

    impl Drop for RawGuard {
        fn drop(&mut self) {
            // SAFETY: restores the modes saved by `enable`.
            unsafe {
                SetConsoleMode(GetStdHandle(STD_INPUT_HANDLE), self.saved.0);
                SetConsoleMode(GetStdHandle(STD_OUTPUT_HANDLE), self.saved.1);
            }
        }
    }
}

#[cfg(not(any(unix, windows)))]
mod imp {
    use super::RawGuard;
    pub fn enable() -> Option<RawGuard> {
        None
    }
    pub fn size() -> Option<(u16, u16)> {
        None
    }
}

/// Watches typed bytes for OpenSSH's escape: `~.` at the start of a line
/// closes the session (the only way out once Ctrl-C goes to the server).
#[derive(Default)]
pub struct EscapeWatch {
    at_line_start: bool,
    pending_tilde: bool,
}

impl EscapeWatch {
    pub fn new() -> Self {
        Self {
            at_line_start: true,
            pending_tilde: false,
        }
    }

    /// Returns the bytes to send on, and whether the user asked to disconnect.
    pub fn filter(&mut self, input: &[u8]) -> (Vec<u8>, bool) {
        let mut out = Vec::with_capacity(input.len());
        for &b in input {
            if self.pending_tilde {
                self.pending_tilde = false;
                match b {
                    b'.' => return (out, true),
                    // `~~` sends one tilde.
                    b'~' => {
                        out.push(b'~');
                        self.at_line_start = false;
                        continue;
                    }
                    _ => out.push(b'~'),
                }
            } else if self.at_line_start && b == b'~' {
                self.pending_tilde = true;
                continue;
            }
            out.push(b);
            self.at_line_start = b == b'\r' || b == b'\n';
        }
        (out, false)
    }
}

#[cfg(test)]
mod tests {
    use super::EscapeWatch;

    #[test]
    fn tilde_dot_at_line_start_disconnects() {
        let mut w = EscapeWatch::new();
        assert_eq!(w.filter(b"ls\r"), (b"ls\r".to_vec(), false));
        assert_eq!(w.filter(b"~"), (Vec::new(), false));
        assert_eq!(w.filter(b"."), (Vec::new(), true));
    }

    #[test]
    fn tildes_elsewhere_pass_through() {
        let mut w = EscapeWatch::new();
        assert_eq!(w.filter(b"cd ~/x\r"), (b"cd ~/x\r".to_vec(), false));
        assert_eq!(w.filter(b"~~"), (b"~".to_vec(), false));
        let mut w = EscapeWatch::new();
        assert_eq!(w.filter(b"~a"), (b"~a".to_vec(), false));
    }
}
