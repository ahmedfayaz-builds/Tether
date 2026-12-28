use std::collections::VecDeque;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Color {
    Default,
    Indexed(u8),
    Rgb(u8, u8, u8),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Style {
    pub fg: Color,
    pub bg: Color,
    pub bold: bool,
    pub dim: bool,
    pub italic: bool,
    pub underline: bool,
    pub reverse: bool,
}

impl Default for Style {
    fn default() -> Self {
        Self {
            fg: Color::Default,
            bg: Color::Default,
            bold: false,
            dim: false,
            italic: false,
            underline: false,
            reverse: false,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cell {
    pub ch: char,
    pub style: Style,
}

impl Default for Cell {
    fn default() -> Self {
        Self {
            ch: ' ',
            style: Style::default(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Line {
    pub cells: Vec<Cell>,
}

impl Line {
    pub fn blank(cols: usize) -> Self {
        Self {
            cells: vec![Cell::default(); cols],
        }
    }

    pub fn text(&self) -> String {
        let mut s: String = self.cells.iter().map(|c| c.ch).collect();
        while s.ends_with(' ') {
            s.pop();
        }
        s
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ParseState {
    Ground,
    Escape,
    Csi,
    Osc,
    OscEsc,
    Charset,
}

#[derive(Debug, Clone)]
pub struct Terminal {
    pub cols: usize,
    pub rows: usize,
    pub lines: Vec<Line>,
    pub scrollback: VecDeque<Line>,
    pub max_scrollback: usize,
    pub cursor_x: usize,
    pub cursor_y: usize,
    pub cursor_visible: bool,
    pub style: Style,
    pub title: String,
    pub scroll_top: usize,
    pub scroll_bottom: usize,
    pub autowrap: bool,
    saved_cursor: (usize, usize, Style),
    main_lines: Option<Vec<Line>>,
    main_cursor: Option<(usize, usize)>,
    pub alt_screen: bool,
    /// DECCKM (`CSI ? 1 h`): arrow keys send `ESC O A` instead of `ESC [ A`.
    pub app_cursor_keys: bool,
    /// Bracketed paste (`CSI ? 2004 h`): pasted text is wrapped so the shell
    /// doesn't run it line by line.
    pub bracketed_paste: bool,
    /// Replies the remote program asked for (cursor position, device
    /// attributes). The session sends these back and clears the list.
    pub responses: Vec<u8>,
    state: ParseState,
    csi_params: String,
    /// Set when a CSI sequence is longer than `MAX_CSI_PARAMS`; it is then dropped.
    csi_overflow: bool,
    /// Text of the OSC sequence being read (kept apart from the window title).
    osc_buf: String,
    utf8_pending: Vec<u8>,
}

/// Longest CSI parameter string kept; real sequences are far shorter.
const MAX_CSI_PARAMS: usize = 256;
/// Longest OSC payload kept; the rest is dropped (titles are capped at 256 chars).
const MAX_OSC_LEN: usize = 4096;

impl Terminal {
    pub fn new(cols: usize, rows: usize) -> Self {
        let cols = cols.max(1);
        let rows = rows.max(1);
        Self {
            cols,
            rows,
            lines: vec![Line::blank(cols); rows],
            scrollback: VecDeque::new(),
            max_scrollback: 5000,
            cursor_x: 0,
            cursor_y: 0,
            cursor_visible: true,
            style: Style::default(),
            title: String::new(),
            scroll_top: 0,
            scroll_bottom: rows - 1,
            autowrap: true,
            saved_cursor: (0, 0, Style::default()),
            main_lines: None,
            main_cursor: None,
            alt_screen: false,
            app_cursor_keys: false,
            bracketed_paste: false,
            responses: Vec::new(),
            state: ParseState::Ground,
            csi_params: String::new(),
            csi_overflow: false,
            osc_buf: String::new(),
            utf8_pending: Vec::new(),
        }
    }

    fn blank_line(&self) -> Line {
        Line::blank(self.cols)
    }

    pub fn feed(&mut self, data: &[u8]) {
        self.utf8_pending.extend_from_slice(data);
        let buf = std::mem::take(&mut self.utf8_pending);
        let mut i = 0usize;
        while i < buf.len() {
            match std::str::from_utf8(&buf[i..]) {
                Ok(s) => {
                    for ch in s.chars() {
                        self.process_char(ch);
                    }
                    i = buf.len();
                }
                Err(e) => {
                    let valid = e.valid_up_to();
                    if valid > 0 {
                        if let Ok(s) = std::str::from_utf8(&buf[i..i + valid]) {
                            for ch in s.chars() {
                                self.process_char(ch);
                            }
                        }
                    }
                    i += valid;
                    match e.error_len() {
                        Some(n) => {
                            self.process_char('\u{FFFD}');
                            i += n;
                        }
                        None => {
                            self.utf8_pending.extend_from_slice(&buf[i..]);
                            break;
                        }
                    }
                }
            }
        }
    }

    fn process_char(&mut self, ch: char) {
        match self.state {
            ParseState::Ground => match ch {
                '\x1b' => self.state = ParseState::Escape,
                '\r' => self.cursor_x = 0,
                '\n' | '\x0b' | '\x0c' => self.line_feed(),
                '\x08' => self.cursor_x = self.cursor_x.saturating_sub(1),
                '\t' => {
                    let next = (self.cursor_x / 8 + 1) * 8;
                    self.cursor_x = next.min(self.cols.saturating_sub(1));
                }
                '\x07' | '\x00' | '\x0e' | '\x0f' => {}
                c if c.is_control() => {}
                c => self.put_char(c),
            },
            ParseState::Escape => {
                self.state = ParseState::Ground;
                match ch {
                    '[' => {
                        self.csi_params.clear();
                        self.csi_overflow = false;
                        self.state = ParseState::Csi;
                    }
                    ']' => {
                        self.osc_buf.clear();
                        self.state = ParseState::Osc;
                    }
                    '(' | ')' | '*' | '+' | '#' | '%' => self.state = ParseState::Charset,
                    '7' => self.save_cursor(),
                    '8' => self.restore_cursor(),
                    'D' => self.line_feed(),
                    'E' => {
                        self.cursor_x = 0;
                        self.line_feed();
                    }
                    'M' => self.reverse_index(),
                    'c' => self.reset(),
                    '=' | '>' | '\\' => {}
                    _ => {}
                }
            }
            ParseState::Charset => self.state = ParseState::Ground,
            ParseState::Csi => {
                if ('@'..='~').contains(&ch) {
                    let params = std::mem::take(&mut self.csi_params);
                    self.state = ParseState::Ground;
                    if !std::mem::take(&mut self.csi_overflow) {
                        self.execute_csi(&params, ch);
                    }
                } else if ch == '\x1b' {
                    self.state = ParseState::Escape;
                } else if ch.is_ascii_digit()
                    || matches!(
                        ch,
                        ';' | ':' | '?' | '>' | '<' | '=' | '!' | '"' | '$' | '\'' | ' '
                    )
                {
                    if self.csi_params.len() < MAX_CSI_PARAMS {
                        self.csi_params.push(ch);
                    } else {
                        self.csi_overflow = true;
                    }
                } else if ch == '\x08' {
                    self.csi_params.pop();
                }
            }
            ParseState::Osc => {
                if ch == '\x07' {
                    self.finish_osc();
                    self.state = ParseState::Ground;
                } else if ch == '\x1b' {
                    self.state = ParseState::OscEsc;
                } else if ch == '\n' {
                    self.finish_osc();
                    self.state = ParseState::Ground;
                } else if self.osc_buf.len() < MAX_OSC_LEN {
                    self.osc_buf.push(ch);
                }
            }
            ParseState::OscEsc => {
                if ch == '\\' {
                    self.finish_osc();
                    self.state = ParseState::Ground;
                } else {
                    self.state = ParseState::Osc;
                }
            }
        }
    }

    fn finish_osc(&mut self) {
        let raw = std::mem::take(&mut self.osc_buf);
        // Only OSC 0 (icon + title) and OSC 2 (title) set the title; others such as
        // OSC 8 hyperlinks or OSC 52 clipboard must leave it alone.
        if let Some((code, rest)) = raw.split_once(';') {
            if code == "0" || code == "2" {
                self.title = rest.chars().take(256).collect();
            }
        }
    }

    fn reset(&mut self) {
        let title = std::mem::take(&mut self.title);
        let cols = self.cols;
        let rows = self.rows;
        *self = Self::new(cols, rows);
        self.title = title;
    }

    fn save_cursor(&mut self) {
        self.saved_cursor = (self.cursor_x, self.cursor_y, self.style);
    }

    fn restore_cursor(&mut self) {
        self.cursor_x = self.saved_cursor.0.min(self.cols);
        self.cursor_y = self.saved_cursor.1.min(self.rows - 1);
        self.style = self.saved_cursor.2;
    }

    fn put_char(&mut self, ch: char) {
        if self.cursor_x >= self.cols {
            if self.autowrap {
                self.cursor_x = 0;
                self.line_feed();
            } else {
                self.cursor_x = self.cols.saturating_sub(1);
            }
        }
        if self.cursor_y >= self.rows {
            self.cursor_y = self.rows - 1;
        }
        self.ensure_line(self.cursor_y);
        if let Some(line) = self.lines.get_mut(self.cursor_y) {
            if line.cells.len() < self.cols {
                line.cells.resize(self.cols, Cell::default());
            }
            line.cells[self.cursor_x] = Cell {
                ch,
                style: self.style,
            };
        }
        self.cursor_x += 1;
    }

    fn ensure_line(&mut self, row: usize) {
        if row >= self.lines.len() {
            while self.lines.len() <= row {
                self.lines.push(Line::blank(self.cols));
            }
        }
        if self.lines[row].cells.len() != self.cols {
            self.lines[row].cells.resize(self.cols, Cell::default());
        }
    }

    fn line_feed(&mut self) {
        if self.cursor_y == self.scroll_bottom {
            self.scroll_up_region(1);
        } else if self.cursor_y + 1 < self.rows {
            self.cursor_y += 1;
        }
    }

    fn reverse_index(&mut self) {
        if self.cursor_y == self.scroll_top {
            self.scroll_down_region(1);
        } else {
            self.cursor_y = self.cursor_y.saturating_sub(1);
        }
    }

    fn push_scrollback(&mut self, mut line: Line) {
        if self.alt_screen {
            return;
        }
        line.cells.resize(self.cols, Cell::default());
        self.scrollback.push_back(line);
        while self.scrollback.len() > self.max_scrollback {
            self.scrollback.pop_front();
        }
    }

    fn scroll_up_region(&mut self, n: usize) {
        let top = self.scroll_top.min(self.rows - 1);
        let bottom = self.scroll_bottom.min(self.rows - 1);
        if top > bottom {
            return;
        }
        for _ in 0..n.min(bottom - top + 1) {
            let removed = self.lines.remove(top);
            if top == 0 {
                self.push_scrollback(removed);
            }
            self.lines.insert(bottom, self.blank_line());
        }
    }

    fn scroll_down_region(&mut self, n: usize) {
        let top = self.scroll_top.min(self.rows - 1);
        let bottom = self.scroll_bottom.min(self.rows - 1);
        if top > bottom {
            return;
        }
        for _ in 0..n.min(bottom - top + 1) {
            self.lines.remove(bottom);
            self.lines.insert(top, self.blank_line());
        }
    }

    fn erase_line_range(&mut self, row: usize, from: usize, to: usize) {
        self.ensure_line(row);
        let to = to.min(self.cols);
        let from = from.min(to);
        if let Some(line) = self.lines.get_mut(row) {
            for cell in &mut line.cells[from..to] {
                *cell = Cell {
                    ch: ' ',
                    style: self.style,
                };
            }
        }
    }

    fn parse_params(params: &str) -> (Option<char>, Vec<Vec<u16>>) {
        let mut s = params.trim();
        let mut private = None;
        if let Some(first) = s.chars().next() {
            if matches!(first, '?' | '>' | '<' | '=' | '!') {
                private = Some(first);
                s = &s[1..];
            }
        }
        let s = s.replace(':', ";");
        let mut groups = Vec::new();
        for part in s.split(';') {
            let mut sub = Vec::new();
            for piece in part.split(';') {
                sub.push(piece.trim().parse::<u16>().unwrap_or(0));
            }
            groups.push(sub);
        }
        if groups.is_empty() {
            groups.push(vec![0]);
        }
        (private, groups)
    }

    fn p1(groups: &[Vec<u16>], idx: usize, default: u16) -> usize {
        groups
            .get(idx)
            .and_then(|g| g.first())
            .copied()
            .filter(|v| *v != 0)
            .unwrap_or(default) as usize
    }

    fn execute_csi(&mut self, params: &str, final_ch: char) {
        // Intermediate bytes (e.g. `CSI SP q`, `CSI ! p`, `CSI ? $ p`) mark other
        // commands; running them as the plain letter would misbehave, so skip them.
        if params.contains(['$', '"', '\'', ' ', '!']) {
            return;
        }
        let (private, groups) = Self::parse_params(params);
        // Private sequences other than DEC modes (e.g. `CSI > 4 ; 2 m` modifyOtherKeys,
        // `CSI > 1 u` / `CSI < u` kitty keyboard) are not SGR, restore-cursor, etc.
        if private.is_some() && !matches!(final_ch, 'h' | 'l') {
            return;
        }
        match final_ch {
            'A' => self.cursor_y = self.cursor_y.saturating_sub(Self::p1(&groups, 0, 1)),
            'B' => self.cursor_y = (self.cursor_y + Self::p1(&groups, 0, 1)).min(self.rows - 1),
            'C' => self.cursor_x = (self.cursor_x + Self::p1(&groups, 0, 1)).min(self.cols),
            'D' => self.cursor_x = self.cursor_x.saturating_sub(Self::p1(&groups, 0, 1)),
            'E' => {
                self.cursor_y = (self.cursor_y + Self::p1(&groups, 0, 1)).min(self.rows - 1);
                self.cursor_x = 0;
            }
            'F' => {
                self.cursor_y = self.cursor_y.saturating_sub(Self::p1(&groups, 0, 1));
                self.cursor_x = 0;
            }
            'G' | '`' => {
                self.cursor_x = (Self::p1(&groups, 0, 1) - 1).min(self.cols.saturating_sub(1))
            }
            'd' => self.cursor_y = (Self::p1(&groups, 0, 1) - 1).min(self.rows - 1),
            'H' | 'f' => {
                self.cursor_y = (Self::p1(&groups, 0, 1) - 1).min(self.rows - 1);
                self.cursor_x = (Self::p1(&groups, 1, 1) - 1).min(self.cols.saturating_sub(1));
            }
            'J' => match groups[0][0] {
                0 => {
                    let (x, y) = (self.cursor_x.min(self.cols), self.cursor_y);
                    self.erase_line_range(y, x, self.cols);
                    for r in y + 1..self.rows {
                        self.lines[r] = self.blank_line();
                    }
                }
                1 => {
                    let (x, y) = (self.cursor_x.min(self.cols), self.cursor_y);
                    for r in 0..y {
                        self.lines[r] = self.blank_line();
                    }
                    self.erase_line_range(y, 0, x);
                }
                2 => {
                    for r in 0..self.rows {
                        self.lines[r] = self.blank_line();
                    }
                }
                3 => self.scrollback.clear(),
                _ => {}
            },
            'K' => {
                let x = self.cursor_x.min(self.cols);
                let y = self.cursor_y;
                match groups[0][0] {
                    0 => self.erase_line_range(y, x, self.cols),
                    1 => self.erase_line_range(y, 0, x),
                    2 => self.erase_line_range(y, 0, self.cols),
                    _ => {}
                }
            }
            'L' => {
                let n = Self::p1(&groups, 0, 1);
                if self.cursor_y >= self.scroll_top && self.cursor_y <= self.scroll_bottom {
                    let bottom = self.scroll_bottom;
                    for _ in 0..n.min(bottom - self.cursor_y + 1) {
                        self.lines.remove(bottom);
                        self.lines.insert(self.cursor_y, self.blank_line());
                    }
                }
            }
            'M' => {
                let n = Self::p1(&groups, 0, 1);
                if self.cursor_y >= self.scroll_top && self.cursor_y <= self.scroll_bottom {
                    let bottom = self.scroll_bottom;
                    for _ in 0..n.min(bottom - self.cursor_y + 1) {
                        self.lines.remove(self.cursor_y);
                        self.lines.insert(bottom, self.blank_line());
                    }
                }
            }
            'P' => {
                let n = Self::p1(&groups, 0, 1).min(self.cols);
                let x = self.cursor_x.min(self.cols);
                let y = self.cursor_y;
                if let Some(line) = self.lines.get_mut(y) {
                    line.cells.drain(x..(x + n).min(self.cols));
                    line.cells.resize(self.cols, Cell::default());
                }
            }
            '@' => {
                let n = Self::p1(&groups, 0, 1).min(self.cols);
                let x = self.cursor_x.min(self.cols);
                let y = self.cursor_y;
                if let Some(line) = self.lines.get_mut(y) {
                    for _ in 0..n {
                        line.cells.insert(
                            x,
                            Cell {
                                ch: ' ',
                                style: self.style,
                            },
                        );
                    }
                    line.cells.truncate(self.cols);
                }
            }
            'X' => {
                let n = Self::p1(&groups, 0, 1);
                let x = self.cursor_x.min(self.cols);
                let y = self.cursor_y;
                self.erase_line_range(y, x, (x + n).min(self.cols));
            }
            'S' => self.scroll_up_region(Self::p1(&groups, 0, 1)),
            'T' => self.scroll_down_region(Self::p1(&groups, 0, 1)),
            'm' => self.apply_sgr(&groups),
            'r' => {
                let top = Self::p1(&groups, 0, 1) - 1;
                let bottom = groups
                    .get(1)
                    .and_then(|g| g.first())
                    .copied()
                    .filter(|v| *v != 0)
                    .map(|v| v as usize)
                    .unwrap_or(self.rows)
                    .min(self.rows);
                if top < bottom {
                    self.scroll_top = top;
                    self.scroll_bottom = bottom - 1;
                    self.cursor_x = 0;
                    self.cursor_y = top;
                }
            }
            's' => self.save_cursor(),
            'u' => self.restore_cursor(),
            'h' | 'l' => {
                let set = final_ch == 'h';
                if private == Some('?') {
                    for g in &groups {
                        match g[0] {
                            1 => self.app_cursor_keys = set,
                            25 => self.cursor_visible = set,
                            7 => self.autowrap = set,
                            2004 => self.bracketed_paste = set,
                            47 | 1047 | 1049 => {
                                if set {
                                    self.enter_alt_screen(g[0] == 1049);
                                } else {
                                    self.leave_alt_screen();
                                }
                            }
                            _ => {}
                        }
                    }
                }
            }
            'n' => match Self::p1(&groups, 0, 0) {
                // Device status: "OK".
                5 => self.responses.extend_from_slice(b"\x1b[0n"),
                // Cursor position report, 1-based.
                6 => {
                    let report = format!(
                        "\x1b[{};{}R",
                        self.cursor_y + 1,
                        self.cursor_x.min(self.cols.saturating_sub(1)) + 1
                    );
                    self.responses.extend_from_slice(report.as_bytes());
                }
                _ => {}
            },
            // Primary device attributes: a VT220-class terminal.
            'c' if Self::p1(&groups, 0, 0) == 0 => {
                self.responses.extend_from_slice(b"\x1b[?62;22c");
            }
            _ => {}
        }
    }

    fn apply_sgr(&mut self, groups: &[Vec<u16>]) {
        let flat: Vec<u16> = groups.iter().flat_map(|g| g.iter().copied()).collect();
        if flat.is_empty() {
            self.style = Style::default();
            return;
        }
        let mut i = 0usize;
        while i < flat.len() {
            let v = flat[i];
            match v {
                0 => self.style = Style::default(),
                1 => self.style.bold = true,
                2 => self.style.dim = true,
                3 => self.style.italic = true,
                4 => self.style.underline = true,
                7 => self.style.reverse = true,
                22 => {
                    self.style.bold = false;
                    self.style.dim = false;
                }
                23 => self.style.italic = false,
                24 => self.style.underline = false,
                27 => self.style.reverse = false,
                30..=37 => self.style.fg = Color::Indexed((v - 30) as u8),
                39 => self.style.fg = Color::Default,
                40..=47 => self.style.bg = Color::Indexed((v - 40) as u8),
                49 => self.style.bg = Color::Default,
                90..=97 => self.style.fg = Color::Indexed((v - 90 + 8) as u8),
                100..=107 => self.style.bg = Color::Indexed((v - 100 + 8) as u8),
                38 | 48 => {
                    let is_fg = v == 38;
                    if let Some(mode) = flat.get(i + 1).copied() {
                        match mode {
                            5 => {
                                if let Some(n) = flat.get(i + 2).copied() {
                                    let c = Color::Indexed(n as u8);
                                    if is_fg {
                                        self.style.fg = c
                                    } else {
                                        self.style.bg = c
                                    }
                                    i += 2;
                                }
                            }
                            2 => {
                                if let (Some(r), Some(g), Some(b)) = (
                                    flat.get(i + 2).copied(),
                                    flat.get(i + 3).copied(),
                                    flat.get(i + 4).copied(),
                                ) {
                                    let c = Color::Rgb(r as u8, g as u8, b as u8);
                                    if is_fg {
                                        self.style.fg = c
                                    } else {
                                        self.style.bg = c
                                    }
                                    i += 4;
                                }
                            }
                            _ => {}
                        }
                    }
                }
                _ => {}
            }
            i += 1;
        }
    }

    fn enter_alt_screen(&mut self, save_cursor: bool) {
        if self.alt_screen {
            return;
        }
        self.main_lines = Some(std::mem::replace(
            &mut self.lines,
            vec![Line::blank(self.cols); self.rows],
        ));
        if save_cursor {
            self.main_cursor = Some((self.cursor_x, self.cursor_y));
        }
        self.alt_screen = true;
        self.cursor_x = 0;
        self.cursor_y = 0;
        self.scroll_top = 0;
        self.scroll_bottom = self.rows - 1;
    }

    fn leave_alt_screen(&mut self) {
        if !self.alt_screen {
            return;
        }
        if let Some(main) = self.main_lines.take() {
            self.lines = main;
            // The window may have been resized while the alternate screen was shown.
            for line in &mut self.lines {
                line.cells.resize(self.cols, Cell::default());
            }
            while self.lines.len() > self.rows {
                let line = self.lines.remove(0);
                self.push_scrollback(line);
            }
            while self.lines.len() < self.rows {
                self.lines.push(Line::blank(self.cols));
            }
        }
        if let Some((x, y)) = self.main_cursor.take() {
            self.cursor_x = x.min(self.cols);
            self.cursor_y = y.min(self.rows - 1);
        }
        self.alt_screen = false;
        self.scroll_top = 0;
        self.scroll_bottom = self.rows - 1;
    }

    pub fn resize(&mut self, cols: usize, rows: usize) {
        let cols = cols.max(1);
        let rows = rows.max(1);
        if cols == self.cols && rows == self.rows {
            return;
        }
        let old_rows = self.rows;
        for line in self.lines.iter_mut().chain(self.scrollback.iter_mut()) {
            line.cells.resize(cols, Cell::default());
        }
        if rows < old_rows {
            let remove = old_rows - rows;
            if self.cursor_y >= rows {
                let shift = (self.cursor_y + 1 - rows).min(remove);
                let removed: Vec<Line> = self.lines.drain(0..shift).collect();
                for line in removed {
                    self.push_scrollback(line);
                }
                self.cursor_y = self.cursor_y.saturating_sub(shift);
            }
            self.lines.truncate(rows);
        } else {
            while self.lines.len() < rows {
                self.lines.push(Line::blank(cols));
            }
        }
        while self.lines.len() < rows {
            self.lines.push(Line::blank(cols));
        }
        self.lines.truncate(rows);
        self.cols = cols;
        self.rows = rows;
        self.cursor_x = self.cursor_x.min(cols);
        self.cursor_y = self.cursor_y.min(rows - 1);
        self.scroll_top = 0;
        self.scroll_bottom = rows - 1;
    }

    pub fn total_lines(&self) -> usize {
        self.scrollback.len() + self.lines.len()
    }

    pub fn visible_lines(&self, scroll_offset: usize, height: usize) -> Vec<Line> {
        let height = height.max(1);
        let total = self.total_lines();
        let max_offset = total.saturating_sub(height);
        let offset = scroll_offset.min(max_offset);
        let end = total - offset;
        let start = end.saturating_sub(height);
        let mut out = Vec::with_capacity(height);
        for idx in start..end {
            if idx < self.scrollback.len() {
                out.push(self.scrollback[idx].clone());
            } else {
                out.push(
                    self.lines
                        .get(idx - self.scrollback.len())
                        .cloned()
                        .unwrap_or_else(|| Line::blank(self.cols)),
                );
            }
        }
        while out.len() < height {
            out.push(Line::blank(self.cols));
        }
        out
    }

    pub fn screen_text(&self) -> String {
        self.lines
            .iter()
            .map(|l| l.text())
            .collect::<Vec<_>>()
            .join("\n")
    }

    pub fn all_text(&self) -> String {
        let mut lines: Vec<String> = self.scrollback.iter().map(|l| l.text()).collect();
        lines.extend(self.lines.iter().map(|l| l.text()));
        lines.join("\n")
    }
}

pub fn normalize_selection(
    start: (usize, usize),
    end: (usize, usize),
) -> ((usize, usize), (usize, usize)) {
    if start.1 > end.1 || (start.1 == end.1 && start.0 > end.0) {
        (end, start)
    } else {
        (start, end)
    }
}

pub fn extract_selection(lines: &[Line], start: (usize, usize), end: (usize, usize)) -> String {
    let (start, end) = normalize_selection(start, end);
    let mut out = String::new();
    for row in start.1..=end.1.min(lines.len().saturating_sub(1)) {
        let line = &lines[row];
        let from = if row == start.1 { start.0 } else { 0 };
        let to = if row == end.1 {
            (end.0 + 1).min(line.cells.len())
        } else {
            line.cells.len()
        };
        if from < to {
            let segment: String = line.cells[from..to].iter().map(|c| c.ch).collect();
            if row == end.1 {
                out.push_str(segment.trim_end_matches(' '));
            } else {
                out.push_str(segment.trim_end_matches(' '));
                out.push('\n');
            }
        } else if row != end.1 {
            out.push('\n');
        }
    }
    out.trim_end().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(t: &Terminal) -> String {
        t.screen_text()
    }

    #[test]
    fn resize_while_in_alt_screen_does_not_panic() {
        // vim opens the alternate screen, the window is enlarged, vim exits and the
        // shell clears the screen and edits a line.
        let mut t = Terminal::new(10, 2);
        t.feed(b"prompt$ ");
        t.feed(b"\x1b[?1049h");
        t.resize(20, 5);
        t.feed(b"\x1b[?1049l\x1b[2J\x1b[5;15H\x1b[P\x1b[@\x1b[L\x1b[M");
        assert_eq!(t.lines.len(), 5);
        assert!(t.lines.iter().all(|l| l.cells.len() == 20));
        // Shrinking works the same way.
        t.feed(b"\x1b[?1049h");
        t.resize(6, 2);
        t.feed(b"\x1b[?1049l\x1b[2J\x1b[2;6H\x1b[P\x1b[@");
        assert_eq!(t.lines.len(), 2);
        assert!(t.lines.iter().all(|l| l.cells.len() == 6));
    }

    #[test]
    fn osc_title_replaces_and_ignores_other_osc() {
        let mut t = Terminal::new(10, 2);
        t.feed(b"\x1b]0;first\x07");
        assert_eq!(t.title, "first");
        t.feed(b"\x1b]2;second\x1b\\");
        assert_eq!(t.title, "second");
        // Hyperlinks and clipboard writes are not titles.
        t.feed(b"\x1b]8;;https://example.com\x1b\\link\x1b]8;;\x1b\\");
        t.feed(b"\x1b]52;c;aGVsbG8=\x07");
        assert_eq!(t.title, "second");
        assert_eq!(text(&t).lines().next().unwrap().trim_end(), "link");
        // An endless OSC does not grow memory without bound.
        let mut junk = b"\x1b]0;".to_vec();
        junk.extend(std::iter::repeat_n(b';', 100_000));
        t.feed(&junk);
        assert!(t.osc_buf.len() <= MAX_OSC_LEN);
    }

    #[test]
    fn huge_csi_sequence_is_dropped() {
        let mut t = Terminal::new(10, 2);
        let mut seq = b"\x1b[".to_vec();
        seq.extend(std::iter::repeat_n(b'1', 100_000));
        t.feed(&seq);
        assert!(t.csi_params.len() <= MAX_CSI_PARAMS);
        t.feed(b"mX");
        assert_eq!(t.lines[0].cells[0].ch, 'X');
        assert_eq!(t.lines[0].cells[0].style, Style::default());
    }

    #[test]
    fn private_and_intermediate_csi_are_not_run_as_plain_commands() {
        let mut t = Terminal::new(10, 3);
        // modifyOtherKeys would otherwise turn on underline + dim.
        t.feed(b"\x1b[>4;2mX");
        assert_eq!(t.lines[0].cells[0].style, Style::default());
        // Kitty keyboard push/pop would otherwise restore a saved cursor.
        t.feed(b"\x1b[2;5H\x1b[>1u\x1b[<u");
        assert_eq!((t.cursor_x, t.cursor_y), (4, 1));
        // Cursor shape (`CSI 2 SP q`) and soft reset (`CSI ! p`) are ignored.
        t.feed(b"\x1b[2 q\x1b[!pY");
        assert_eq!(t.lines[1].cells[4].ch, 'Y');
        // DEC private modes still work.
        t.feed(b"\x1b[?25l");
        assert!(!t.cursor_visible);
    }

    #[test]
    fn basic_text_crlf_and_scrollback() {
        let mut t = Terminal::new(10, 2);
        t.feed(b"hello\r\nworld\r\nnext");
        assert_eq!(t.scrollback.len(), 1);
        assert_eq!(t.scrollback[0].text(), "hello");
        assert_eq!(text(&t), "world\nnext");
        assert_eq!(t.cursor_x, 4);
        assert_eq!(t.cursor_y, 1);
    }

    #[test]
    fn utf8_split_across_chunks() {
        let mut t = Terminal::new(8, 2);
        let s = "héllo 世界";
        let bytes = s.as_bytes();
        let mid = 2;
        t.feed(&bytes[..mid]);
        assert_eq!(text(&t).trim_end(), "h");
        t.feed(&bytes[mid..]);
        assert_eq!(text(&t).trim_end(), s);
    }

    #[test]
    fn csi_cursor_erase_and_sgr() {
        let mut t = Terminal::new(12, 3);
        t.feed(b"\x1b[31;1mred\x1b[0m\r\n");
        assert_eq!(t.lines[0].cells[0].style.fg, Color::Indexed(1));
        assert!(t.lines[0].cells[0].style.bold);
        t.feed(b"abcdef\x1b[2;3H\x1b[K");
        assert_eq!(t.lines[1].text(), "ab");
        t.feed(b"\x1b[38;2;10;20;30mX");
        assert_eq!(t.lines[1].cells[2].style.fg, Color::Rgb(10, 20, 30));
        t.feed(b"\x1b[2J");
        assert_eq!(text(&t).trim(), "");
    }

    #[test]
    fn alt_screen_switches_and_restores() {
        let mut t = Terminal::new(10, 2);
        t.feed(b"main");
        t.feed(b"\x1b[?1049h");
        assert!(t.alt_screen);
        t.feed(b"alt");
        assert_eq!(text(&t).trim_end(), "alt");
        t.feed(b"\x1b[?1049l");
        assert!(!t.alt_screen);
        assert_eq!(text(&t).trim_end(), "main");
    }

    #[test]
    fn selection_extract() {
        let mut t = Terminal::new(10, 2);
        t.feed(b"abcde\r\nfghij");
        let lines = t.visible_lines(0, 2);
        assert_eq!(extract_selection(&lines, (1, 0), (2, 1)), "bcde\nfgh");
    }

    #[test]
    fn modes_and_queries_for_interactive_programs() {
        let mut t = Terminal::new(80, 24);
        t.feed(b"\x1b[?1h\x1b[?2004h");
        assert!(t.app_cursor_keys && t.bracketed_paste);
        t.feed(b"\x1b[?1l\x1b[?2004l");
        assert!(!t.app_cursor_keys && !t.bracketed_paste);
        t.feed(b"\x1b[5;10H\x1b[6n\x1b[5n\x1b[c");
        assert_eq!(t.responses, b"\x1b[5;10R\x1b[0n\x1b[?62;22c".to_vec());
        // Secondary DA is not answered as primary.
        t.responses.clear();
        t.feed(b"\x1b[>c");
        assert!(t.responses.is_empty());
    }

    #[test]
    fn resize_pads_and_truncates() {
        let mut t = Terminal::new(4, 2);
        t.feed(b"abcdef");
        t.resize(8, 3);
        assert_eq!(t.lines[0].text(), "abcd");
        assert_eq!(t.lines.len(), 3);
        assert_eq!(t.cols, 8);
    }
}
