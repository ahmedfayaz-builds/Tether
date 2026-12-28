use rune::tok::TextStyle;
use rune::Color;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ThemeKind {
    Obsidian,
    Midnight,
    Charcoal,
    Light,
}

impl ThemeKind {
    pub const ALL: [ThemeKind; 4] = [
        ThemeKind::Obsidian,
        ThemeKind::Midnight,
        ThemeKind::Charcoal,
        ThemeKind::Light,
    ];

    pub fn palette(self) -> Palette {
        palette(self)
    }

    pub fn is_dark(self) -> bool {
        !matches!(self, ThemeKind::Light)
    }

    pub fn label(self) -> &'static str {
        match self {
            ThemeKind::Obsidian => "Obsidian",
            ThemeKind::Midnight => "Midnight Teal",
            ThemeKind::Charcoal => "Warm Charcoal",
            ThemeKind::Light => "Light",
        }
    }

    pub fn description(self) -> &'static str {
        match self {
            ThemeKind::Obsidian => "Neutral obsidian · electric cobalt",
            ThemeKind::Midnight => "Deep tide · signal cyan",
            ThemeKind::Charcoal => "Warm stone · amber glow",
            ThemeKind::Light => "Paper white · deep teal",
        }
    }

    fn from_name(name: &str) -> Self {
        match name {
            "midnight" | "midnight-teal" | "teal" => ThemeKind::Midnight,
            "charcoal" | "warm" | "warm-charcoal" => ThemeKind::Charcoal,
            "light" => ThemeKind::Light,
            _ => ThemeKind::Obsidian,
        }
    }

    fn from_stored(name: &str) -> Self {
        Self::from_name(name)
    }

    fn stored_name(self) -> &'static str {
        match self {
            ThemeKind::Obsidian => "obsidian",
            ThemeKind::Midnight => "midnight",
            ThemeKind::Charcoal => "charcoal",
            ThemeKind::Light => "light",
        }
    }

    pub fn next(self) -> Self {
        match self {
            ThemeKind::Obsidian => ThemeKind::Midnight,
            ThemeKind::Midnight => ThemeKind::Charcoal,
            ThemeKind::Charcoal => ThemeKind::Light,
            ThemeKind::Light => ThemeKind::Obsidian,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Palette {
    pub dark: bool,
    pub bg: Color,
    pub sidebar: Color,
    pub surface: Color,
    pub card: Color,
    pub card_hover: Color,
    pub elevated: Color,
    pub input: Color,
    pub border: Color,
    pub border_soft: Color,
    pub border_strong: Color,
    pub text: Color,
    pub text_secondary: Color,
    pub muted: Color,
    pub accent: Color,
    pub accent_hover: Color,
    pub accent_ink: Color,
    pub success: Color,
    pub warning: Color,
    pub error: Color,
    pub purple: Color,
    pub blue: Color,
    pub orange: Color,
    pub selection: Color,
    pub overlay: Color,
}

fn rgb(v: u32) -> Color {
    Color::srgb(v)
}

pub fn palette(kind: ThemeKind) -> Palette {
    match kind {
        ThemeKind::Obsidian => Palette {
            dark: true,
            bg: rgb(0x0F1115),
            sidebar: rgb(0x161920),
            surface: rgb(0x161920),
            card: rgb(0x1B1F28),
            card_hover: rgb(0x232833),
            elevated: rgb(0x1E222B),
            input: rgb(0x11141A),
            border: rgb(0x2A2F3A),
            border_soft: rgb(0x222732),
            border_strong: rgb(0x3B4252),
            text: rgb(0xE6E8EC),
            text_secondary: rgb(0xA9B0BD),
            muted: rgb(0x8E95A2),
            accent: rgb(0x4F8CFF),
            accent_hover: rgb(0x77A6FF),
            accent_ink: rgb(0x06142E),
            success: rgb(0x34D399),
            warning: rgb(0xFBBF24),
            error: rgb(0xF87171),
            purple: rgb(0xA78BFA),
            blue: rgb(0x60A5FA),
            orange: rgb(0xFB923C),
            selection: rgb(0x4F8CFF).alpha(0.14),
            overlay: rgb(0x050608).alpha(0.64),
        },
        ThemeKind::Midnight => Palette {
            dark: true,
            bg: rgb(0x0B1114),
            sidebar: rgb(0x111A1F),
            surface: rgb(0x111A1F),
            card: rgb(0x152026),
            card_hover: rgb(0x1C2A31),
            elevated: rgb(0x19262C),
            input: rgb(0x0D1519),
            border: rgb(0x23353E),
            border_soft: rgb(0x1A2A31),
            border_strong: rgb(0x314852),
            text: rgb(0xE4EFF2),
            text_secondary: rgb(0xAABFC7),
            muted: rgb(0x7E97A1),
            accent: rgb(0x2DD4BF),
            accent_hover: rgb(0x5EEAD4),
            accent_ink: rgb(0x04211D),
            success: rgb(0x34D399),
            warning: rgb(0xFBBF24),
            error: rgb(0xF87171),
            purple: rgb(0xA78BFA),
            blue: rgb(0x60A5FA),
            orange: rgb(0xFB923C),
            selection: rgb(0x2DD4BF).alpha(0.12),
            overlay: rgb(0x040708).alpha(0.66),
        },
        ThemeKind::Charcoal => Palette {
            dark: true,
            bg: rgb(0x141210),
            sidebar: rgb(0x1C1917),
            surface: rgb(0x1C1917),
            card: rgb(0x211E1C),
            card_hover: rgb(0x2B2725),
            elevated: rgb(0x292524),
            input: rgb(0x171412),
            border: rgb(0x35302E),
            border_soft: rgb(0x292522),
            border_strong: rgb(0x4A4340),
            text: rgb(0xF5F2EB),
            text_secondary: rgb(0xC4BDB5),
            muted: rgb(0xA8A29E),
            accent: rgb(0xF59E0B),
            accent_hover: rgb(0xFBBF24),
            accent_ink: rgb(0x261703),
            success: rgb(0x34D399),
            warning: rgb(0xFBBF24),
            error: rgb(0xF87171),
            purple: rgb(0xA78BFA),
            blue: rgb(0x60A5FA),
            orange: rgb(0xFB923C),
            selection: rgb(0xF59E0B).alpha(0.14),
            overlay: rgb(0x080605).alpha(0.66),
        },
        ThemeKind::Light => Palette {
            dark: false,
            bg: rgb(0xF4F5F7),
            sidebar: rgb(0xFFFFFF),
            surface: rgb(0xFFFFFF),
            card: rgb(0xFFFFFF),
            card_hover: rgb(0xF7F8FA),
            elevated: rgb(0xFFFFFF),
            input: rgb(0xF1F3F6),
            border: rgb(0xDFE3EA),
            border_soft: rgb(0xECEFF3),
            border_strong: rgb(0xC5CBD5),
            text: rgb(0x14161A),
            text_secondary: rgb(0x4B5563),
            muted: rgb(0x6B7280),
            accent: rgb(0x0D9488),
            accent_hover: rgb(0x0F766E),
            accent_ink: rgb(0xFFFFFF),
            success: rgb(0x059669),
            warning: rgb(0xD97706),
            error: rgb(0xDC2626),
            purple: rgb(0x7C3AED),
            blue: rgb(0x2563EB),
            orange: rgb(0xEA580C),
            selection: rgb(0x0D9488).alpha(0.10),
            overlay: rgb(0x0F172A).alpha(0.35),
        },
    }
}

pub fn swatches(kind: ThemeKind) -> Vec<(&'static str, Color, &'static str)> {
    let p = palette(kind);
    match kind {
        ThemeKind::Obsidian => vec![
            ("Background", p.bg, "#0F1115"),
            ("Surface", p.sidebar, "#161920"),
            ("Elevated", p.elevated, "#1E222B"),
            ("Border", p.border, "#2A2F3A"),
            ("Accent", p.accent, "#4F8CFF"),
        ],
        ThemeKind::Midnight => vec![
            ("Background", p.bg, "#0B1114"),
            ("Surface", p.sidebar, "#111A1F"),
            ("Elevated", p.elevated, "#19262C"),
            ("Border", p.border, "#23353E"),
            ("Accent", p.accent, "#2DD4BF"),
        ],
        ThemeKind::Charcoal => vec![
            ("Background", p.bg, "#141210"),
            ("Surface", p.sidebar, "#1C1917"),
            ("Elevated", p.elevated, "#292524"),
            ("Border", p.border, "#35302E"),
            ("Accent", p.accent, "#F59E0B"),
        ],
        ThemeKind::Light => vec![
            ("Background", p.bg, "#F4F5F7"),
            ("Surface", p.sidebar, "#FFFFFF"),
            ("Elevated", p.elevated, "#FFFFFF"),
            ("Border", p.border, "#DFE3EA"),
            ("Accent", p.accent, "#0D9488"),
        ],
    }
}

pub fn theme_from_preview(name: &str) -> ThemeKind {
    ThemeKind::from_name(name)
}

pub fn theme_from_config(name: &str) -> ThemeKind {
    ThemeKind::from_stored(name)
}

pub fn theme_config_name(kind: ThemeKind) -> &'static str {
    kind.stored_name()
}

/// Small supporting text (descriptions, hints, counts). Proportional, like SMALL;
/// use MONO_TINY for paths, keys and other values that should line up.
pub const TINY: TextStyle = TextStyle::new(12.0, 400.0);
pub const SMALL: TextStyle = TextStyle::new(12.0, 400.0);
pub const BODY: TextStyle = TextStyle::new(14.0, 400.0);
pub const BODY_MED: TextStyle = TextStyle::new(14.0, 500.0);
pub const UI: TextStyle = TextStyle::new(14.0, 400.0);
pub const UI_MED: TextStyle = TextStyle::new(14.0, 500.0);
pub const HEADING: TextStyle = TextStyle::new(16.0, 500.0);
pub const TITLE: TextStyle = TextStyle::new(20.0, 500.0);
pub const DISPLAY: TextStyle = TextStyle::new(24.0, 500.0);
pub const MONO: TextStyle = TextStyle::new(13.0, 400.0).mono();
pub const MONO_MED: TextStyle = TextStyle::new(13.0, 500.0).mono();
pub const MONO_SMALL: TextStyle = TextStyle::new(12.0, 400.0).mono();
pub const MONO_TINY: TextStyle = TextStyle::new(11.0, 400.0).mono();

pub const RADIUS_SM: f32 = 6.0;
pub const RADIUS_MD: f32 = 8.0;
pub const RADIUS_LG: f32 = 12.0;
pub const RADIUS_XL: f32 = 16.0;

pub const TOP_BAR_H: f32 = 52.0;
pub const TAB_H: f32 = 36.0;
pub const SIDEBAR_W: f32 = 260.0;
pub const DRAWER_W: f32 = 376.0;
pub const STATUS_H: f32 = 28.0;

impl Palette {
    pub fn tint(&self, color: Color, alpha: f32) -> Color {
        color.alpha(alpha)
    }

    pub fn card_border(&self) -> Color {
        self.border_soft
    }
}
