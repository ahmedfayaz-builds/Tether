use rune::Icon;

macro_rules! svg_icon {
    ($name:ident, $id:literal, $body:literal) => {
        pub static $name: Icon = Icon {
            name: $id,
            view: 24.0,
            body: $body,
        };
    };
}

svg_icon!(
    TETHER_LOGO,
    "tether-logo",
    r#"<path d="M8.5 7h7M12 7v8" fill="none" stroke="currentColor" stroke-width="2.3" stroke-linecap="round"/><circle cx="6" cy="7" r="2.6" fill="none" stroke="currentColor" stroke-width="2.1"/><circle cx="18" cy="7" r="2.6" fill="none" stroke="currentColor" stroke-width="2.1"/><circle cx="12" cy="17.5" r="2.6" fill="none" stroke="currentColor" stroke-width="2.1"/>"#
);
svg_icon!(
    TERMINAL,
    "tether-terminal",
    r#"<path d="M4 17l6-6-6-6M12 19h8" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"/>"#
);
svg_icon!(
    SERVER,
    "tether-server",
    r#"<rect x="3" y="4" width="18" height="7" rx="2" fill="none" stroke="currentColor" stroke-width="1.8"/><rect x="3" y="13" width="18" height="7" rx="2" fill="none" stroke="currentColor" stroke-width="1.8"/><path d="M7 7.5h.01M7 16.5h.01M11 7.5h5M11 16.5h5" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round"/>"#
);
svg_icon!(
    FOLDER,
    "tether-folder",
    r#"<path d="M3 7a2 2 0 012-2h4l2 2h8a2 2 0 012 2v8a2 2 0 01-2 2H5a2 2 0 01-2-2V7z" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linejoin="round"/>"#
);
svg_icon!(
    FILE,
    "tether-file",
    r#"<path d="M14 3H7a2 2 0 00-2 2v14a2 2 0 002 2h10a2 2 0 002-2V8l-5-5z" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linejoin="round"/><path d="M14 3v5h5" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linejoin="round"/>"#
);
svg_icon!(
    TUNNEL,
    "tether-tunnel",
    r#"<path d="M4 8h16M16 4l4 4-4 4M20 16H4M8 12l-4 4 4 4" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"/>"#
);
svg_icon!(
    KEY,
    "tether-key",
    r#"<circle cx="8" cy="15" r="4" fill="none" stroke="currentColor" stroke-width="1.8"/><path d="M11 12l9-9M17 6l3 3M14 9l2 2" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round"/>"#
);
svg_icon!(
    CODE,
    "tether-code",
    r#"<path d="M8 7l-5 5 5 5M16 7l5 5-5 5M14 5l-4 14" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"/>"#
);
svg_icon!(
    SLIDERS,
    "tether-sliders",
    r#"<path d="M4 6h10M18 6h2M4 12h2M10 12h10M4 18h8M16 18h4" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round"/><circle cx="16" cy="6" r="2" fill="currentColor"/><circle cx="8" cy="12" r="2" fill="currentColor"/><circle cx="14" cy="18" r="2" fill="currentColor"/>"#
);
svg_icon!(
    SEARCH,
    "tether-search",
    r#"<circle cx="11" cy="11" r="7" fill="none" stroke="currentColor" stroke-width="1.9"/><path d="M16.5 16.5L21 21" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round"/>"#
);
svg_icon!(
    PLUS,
    "tether-plus",
    r#"<path d="M12 5v14M5 12h14" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"/>"#
);
svg_icon!(
    CLOSE,
    "tether-close",
    r#"<path d="M6 6l12 12M18 6L6 18" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"/>"#
);
svg_icon!(
    CHEVRON_RIGHT,
    "tether-chevron-right",
    r#"<path d="M9 6l6 6-6 6" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/>"#
);
svg_icon!(
    CHEVRON_DOWN,
    "tether-chevron-down",
    r#"<path d="M6 9l6 6 6-6" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/>"#
);
svg_icon!(
    CHEVRON_UP,
    "tether-chevron-up",
    r#"<path d="M6 15l6-6 6 6" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/>"#
);
svg_icon!(
    REFRESH,
    "tether-refresh",
    r#"<path d="M20 11a8 8 0 10-2.3 5.7M20 4v7h-7" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"/>"#
);
svg_icon!(
    COPY,
    "tether-copy",
    r#"<rect x="9" y="9" width="11" height="11" rx="2" fill="none" stroke="currentColor" stroke-width="1.8"/><path d="M5 15V6a2 2 0 012-2h9" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"/>"#
);
svg_icon!(
    CHECK,
    "tether-check",
    r#"<path d="M5 12.5l4.5 4.5L19 7" fill="none" stroke="currentColor" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round"/>"#
);
svg_icon!(
    PLAY,
    "tether-play",
    r#"<path d="M7 5l12 7-12 7V5z" fill="currentColor"/>"#
);
svg_icon!(
    UPLOAD,
    "tether-upload",
    r#"<path d="M12 16V4M7 9l5-5 5 5M4 20h16" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"/>"#
);
svg_icon!(
    SHIELD,
    "tether-shield",
    r#"<path d="M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6l8-3z" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linejoin="round"/>"#
);
svg_icon!(
    GLOBE,
    "tether-globe",
    r#"<circle cx="12" cy="12" r="9" fill="none" stroke="currentColor" stroke-width="1.8"/><path d="M3 12h18M12 3c3 3 3 15 0 18-3-3-3-15 0-18z" fill="none" stroke="currentColor" stroke-width="1.7"/>"#
);
svg_icon!(
    KEYBOARD,
    "tether-keyboard",
    r#"<rect x="2.5" y="6" width="19" height="12" rx="2" fill="none" stroke="currentColor" stroke-width="1.8"/><path d="M7 10h.01M11 10h.01M15 10h.01M17.5 10h.01M7 14h10" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round"/>"#
);
svg_icon!(
    PANEL_RIGHT,
    "tether-panel-right",
    r#"<rect x="3" y="4" width="18" height="16" rx="2" fill="none" stroke="currentColor" stroke-width="1.8"/><path d="M15 4v16" fill="none" stroke="currentColor" stroke-width="1.8"/>"#
);
svg_icon!(
    PANEL_LEFT,
    "tether-panel-left",
    r#"<rect x="3" y="4" width="18" height="16" rx="2" fill="none" stroke="currentColor" stroke-width="1.8"/><path d="M9 4v16" fill="none" stroke="currentColor" stroke-width="1.8"/>"#
);
svg_icon!(
    SPLIT_VERTICAL,
    "tether-split-vertical",
    r#"<rect x="3" y="4" width="18" height="16" rx="2" fill="none" stroke="currentColor" stroke-width="1.8"/><path d="M12 4v16" fill="none" stroke="currentColor" stroke-width="1.8"/>"#
);
svg_icon!(
    SPLIT_HORIZONTAL,
    "tether-split-horizontal",
    r#"<rect x="3" y="4" width="18" height="16" rx="2" fill="none" stroke="currentColor" stroke-width="1.8"/><path d="M3 12h18" fill="none" stroke="currentColor" stroke-width="1.8"/>"#
);
svg_icon!(
    CLOCK,
    "tether-clock",
    r#"<circle cx="12" cy="12" r="9" fill="none" stroke="currentColor" stroke-width="1.8"/><path d="M12 7v5l3.5 2" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"/>"#
);
svg_icon!(
    ALERT,
    "tether-alert",
    r#"<path d="M12 3l10 18H2L12 3z" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linejoin="round"/><path d="M12 9v5M12 17h.01" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"/>"#
);
svg_icon!(
    ACTIVITY,
    "tether-activity",
    r#"<path d="M3 12h4l2.5-7 5 14 2.5-7h4" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"/>"#
);
svg_icon!(
    LOCK,
    "tether-lock",
    r#"<rect x="5" y="10" width="14" height="10" rx="2" fill="none" stroke="currentColor" stroke-width="1.8"/><path d="M8 10V7a4 4 0 018 0v3" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"/>"#
);
svg_icon!(
    ARROW_RIGHT,
    "tether-arrow-right",
    r#"<path d="M4 12h16M14 6l6 6-6 6" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"/>"#
);
svg_icon!(
    ARROW_LEFT,
    "tether-arrow-left",
    r#"<path d="M20 12H4M10 6l-6 6 6 6" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"/>"#
);
svg_icon!(
    MORE,
    "tether-more",
    r#"<circle cx="5" cy="12" r="1.5" fill="currentColor"/><circle cx="12" cy="12" r="1.5" fill="currentColor"/><circle cx="19" cy="12" r="1.5" fill="currentColor"/>"#
);
svg_icon!(
    SAVE,
    "tether-save",
    r#"<path d="M5 3h11l3 3v15H5V3z" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linejoin="round"/><path d="M8 3v6h7V3M8 21v-8h8v8" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linejoin="round"/>"#
);
svg_icon!(
    EDIT,
    "tether-edit",
    r#"<path d="M4 20h4L20 8l-4-4L4 16v4zM14 6l4 4" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/>"#
);
svg_icon!(
    TRASH,
    "tether-trash",
    r#"<path d="M4 7h16M9 7V4h6v3M6 7l1 13h10l1-13M10 11v6M14 11v6" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/>"#
);
svg_icon!(
    DOWNLOAD,
    "tether-download",
    r#"<path d="M12 4v12M7 11l5 5 5-5M4 20h16" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"/>"#
);
svg_icon!(
    USB,
    "tether-usb",
    r#"<path d="M12 3v16M12 3l-2.5 3M12 3l2.5 3M8 11l4-3 4 3M7 15a2 2 0 100 4 2 2 0 000-4zM12 19h.01" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/>"#
);
svg_icon!(
    LAYERS,
    "tether-layers",
    r#"<path d="M12 3l9 5-9 5-9-5 9-5zM3 13l9 5 9-5M3 17l9 5 9-5" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/>"#
);
svg_icon!(
    STAR,
    "tether-star",
    r#"<path d="M12 3l2.8 5.7 6.2.9-4.5 4.4 1 6.2-5.5-2.9L6.5 20l1-6.2L3 9.6l6.2-.9L12 3z" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linejoin="round"/>"#
);
svg_icon!(
    BELL,
    "tether-bell",
    r#"<path d="M6 16V11a6 6 0 0112 0v5l2 2H4l2-2zM10 20a2 2 0 004 0" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/>"#
);
svg_icon!(
    POWER,
    "tether-power",
    r#"<path d="M12 4v8M7.5 6.5a7 7 0 108 0" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round"/>"#
);
svg_icon!(
    RADAR,
    "tether-radar",
    r#"<circle cx="12" cy="12" r="9" fill="none" stroke="currentColor" stroke-width="1.8"/><circle cx="12" cy="12" r="5" fill="none" stroke="currentColor" stroke-width="1.6" opacity="0.75"/><path d="M12 12l6.2-6.2" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round"/><circle cx="12" cy="12" r="1.4" fill="currentColor"/>"#
);
svg_icon!(
    EXTERNAL_LINK,
    "tether-external-link",
    r#"<path d="M14 4h6v6M20 4l-9 9M10 6H6a2 2 0 00-2 2v10a2 2 0 002 2h10a2 2 0 002-2v-4" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/>"#
);
svg_icon!(
    KOFI,
    "tether-kofi",
    r#"<path d="M17 8h1a4 4 0 110 8h-1M3 8h14v9a4 4 0 01-4 4H7a4 4 0 01-4-4V8z" fill="none" stroke="currentColor" stroke-width="1.85" stroke-linecap="round" stroke-linejoin="round"/><path d="M10 12.2c-.8-.9-2.2-.8-2.8.2-.5.9-.2 2 .6 2.6L10 16.8l2.2-1.8c.8-.6 1.1-1.7.6-2.6-.6-1-2-1.1-2.8-.2z" fill="currentColor" stroke="none"/>"#
);
