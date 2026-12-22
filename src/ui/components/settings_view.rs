use super::{dot, glyph, kbd, secondary_button, switch};
use crate::ui::icons;
use crate::ui::state::{App, SettingsCategory};
use crate::ui::theme::{self, Palette, ThemeKind};
use rune::{col, el, row, text, Color, Cursor, El, ScrollSpec};

pub fn view(app: &App) -> El {
    let p = app.palette();
    let mut nav = col().w_full().gap(2.0);
    for category in SettingsCategory::ALL {
        let active = app.settings.category == category;
        nav = nav.child(
            el().key(format!("settings-nav-{}", category.label()))
                .role("button")
                .focusable(true)
                .focus_on_press()
                .cursor(Cursor::Pointer)
                .w_full()
                .h(36.0)
                .px(8.0)
                .gap(10.0)
                .items_center()
                .radius(theme::RADIUS_SM)
                .fill(if active {
                    p.card_hover
                } else {
                    Color::TRANSPARENT
                })
                .hover_fill(p.card_hover)
                .on_press(move |s: &mut App| s.settings.category = category)
                .child(glyph(
                    category.icon(),
                    16.0,
                    if active { p.text } else { p.muted },
                ))
                .child(text(category.label()).font(theme::BODY).color(if active {
                    p.text
                } else {
                    p.text_secondary
                })),
        );
    }

    let content: El = match app.settings.category {
        SettingsCategory::Appearance => appearance(app, &p),
        SettingsCategory::Terminal => terminal(app, &p),
        SettingsCategory::Keyboard => keyboard(&p),
        SettingsCategory::Security => security(app, &p),
        SettingsCategory::Network => network(app, &p),
    };

    let body = row()
        .key("settings-body")
        .w_full()
        .grow(1.0)
        .min_w(0.0)
        .min_h(0.0)
        .items_stretch()
        .child(
            col()
                .key("settings-nav-col")
                .w(216.0)
                .h_full()
                .px(12.0)
                .py(16.0)
                .border_sides([0.0, 0.0, 0.0, 1.0], p.border_soft)
                .child(nav),
        )
        .child(
            col()
                .key("settings-content-scroll")
                .grow(1.0)
                .min_w(0.0)
                .h_full()
                .min_h(0.0)
                .scroll(ScrollSpec {
                    stick_bottom: false,
                })
                .child(
                    col()
                        .w_full()
                        .max_w(780.0)
                        .px(28.0)
                        .py(22.0)
                        .gap(18.0)
                        .child(content),
                ),
        );

    col()
        .key("settings-view")
        .w_full()
        .grow(1.0)
        .min_w(0.0)
        .min_h(0.0)
        .fill(p.bg)
        .child(body)
}

fn section<'a>(p: &'a Palette, title: &str, desc: &str) -> El {
    col()
        .w_full()
        .gap(3.0)
        .child(text(title).font(theme::TITLE).color(p.text))
        .child(text(desc).font(theme::SMALL).color(p.muted))
}

fn appearance<'a>(app: &'a App, p: &'a Palette) -> El {
    let theme_card = |kind: ThemeKind| {
        let tp = theme::palette(kind);
        let selected = app.theme == kind;
        row()
            .key(format!("theme-card-{}", kind.label()))
            .role("button")
            .label(kind.label())
            .focusable(true)
            .focus_on_press()
            .cursor(Cursor::Pointer)
            .grow(1.0)
            .min_w(0.0)
            .px(12.0)
            .py(10.0)
            .gap(12.0)
            .items_center()
            .radius(theme::RADIUS_MD)
            .fill(if selected { p.card_hover } else { p.card })
            .hover_fill(p.card_hover)
            .on_press(move |s: &mut App| s.set_theme(kind))
            .child(
                col()
                    .w(32.0)
                    .h(32.0)
                    .radius(theme::RADIUS_SM)
                    .fill(tp.bg)
                    .padding(6.0)
                    .gap(3.0)
                    .child(el().w_full().h(4.0).radius(2.0).fill(tp.sidebar))
                    .child(el().w_full().h(4.0).radius(2.0).fill(tp.accent))
                    .child(el().w_frac(0.55).h(4.0).radius(2.0).fill(tp.border)),
            )
            .child(
                col()
                    .grow(1.0)
                    .min_w(0.0)
                    .gap(2.0)
                    .child(text(kind.label()).font(theme::BODY_MED).color(p.text))
                    .child(
                        text(kind.description())
                            .font(theme::SMALL)
                            .color(p.muted)
                            .truncate(),
                    ),
            )
            .child(if selected {
                glyph(&icons::CHECK, 16.0, p.accent)
            } else {
                el().size(16.0, 16.0)
            })
    };

    col()
        .w_full()
        .max_w(640.0)
        .gap(16.0)
        .child(section(
            p,
            "Appearance",
            "One palette drives the workspace, terminal and overlays.",
        ))
        .child(
            row()
                .w_full()
                .gap(8.0)
                .items_start()
                .child(theme_card(ThemeKind::Obsidian))
                .child(theme_card(ThemeKind::Midnight)),
        )
        .child(
            row()
                .w_full()
                .gap(8.0)
                .items_start()
                .child(theme_card(ThemeKind::Charcoal))
                .child(theme_card(ThemeKind::Light)),
        )
}
fn setting_row<'a>(p: &'a Palette, title: &str, desc: &str, control: El) -> El {
    row()
        .w_full()
        .px(4.0)
        .py(12.0)
        .items_center()
        .justify_between()
        .gap(16.0)
        .border_sides([0.0, 0.0, 1.0, 0.0], p.border_soft)
        .child(
            col()
                .grow(1.0)
                .min_w(0.0)
                .gap(2.0)
                .child(text(title).font(theme::BODY_MED).color(p.text))
                .child(text(desc).font(theme::TINY).color(p.muted).wrap()),
        )
        .child(control)
}

fn terminal<'a>(app: &'a App, p: &'a Palette) -> El {
    let font_size = app.settings.font_size;
    let mut size_seg = row().gap(4.0);
    for value in [12u16, 13, 14, 15, 16] {
        let active = font_size == value;
        size_seg = size_seg.child(
            el().key(format!("font-size-{value}"))
                .role("button")
                .focusable(true)
                .cursor(Cursor::Pointer)
                .h(28.0)
                .px(9.0)
                .center()
                .radius(6.0)
                .fill(if active {
                    p.accent.alpha(0.14)
                } else {
                    p.input
                })
                .border(
                    1.0,
                    if active {
                        p.accent.alpha(0.4)
                    } else {
                        p.border
                    },
                )
                .hover_fill(p.card_hover)
                .on_press(move |s: &mut App| {
                    s.settings.font_size = value;
                    s.persist();
                })
                .child(
                    text(value.to_string())
                        .font(if active {
                            theme::MONO_MED
                        } else {
                            theme::MONO_SMALL
                        })
                        .color(if active { p.accent } else { p.text_secondary }),
                ),
        );
    }

    let mut scroll_seg = row().gap(4.0);
    for value in [2_000u16, 10_000, 50_000] {
        let active = app.settings.scrollback == value;
        scroll_seg = scroll_seg.child(
            el().key(format!("scrollback-{value}"))
                .role("button")
                .focusable(true)
                .cursor(Cursor::Pointer)
                .h(28.0)
                .px(9.0)
                .center()
                .radius(6.0)
                .fill(if active {
                    p.accent.alpha(0.14)
                } else {
                    p.input
                })
                .border(
                    1.0,
                    if active {
                        p.accent.alpha(0.4)
                    } else {
                        p.border
                    },
                )
                .hover_fill(p.card_hover)
                .on_press(move |s: &mut App| {
                    s.settings.scrollback = value;
                    s.persist();
                })
                .child(
                    text(format!("{} lines", value))
                        .font(theme::TINY)
                        .color(if active { p.accent } else { p.text_secondary }),
                ),
        );
    }

    col()
        .w_full()
        .gap(16.0)
        .child(section(
            p,
            "Terminal",
            "Typography, history and cursor behavior for terminal sessions.",
        ))
        .child(setting_row(
            p,
            "Font size",
            "Applies to new terminal panes.",
            size_seg,
        ))
        .child(setting_row(
            p,
            "Scrollback",
            "Lines kept per terminal session.",
            scroll_seg,
        ))
        .child(setting_row(
            p,
            "Blinking cursor",
            "Keep a visible cursor indicator in terminal sessions.",
            switch(p, app.settings.cursor_blink)
                .label("Blinking cursor")
                .on_press(|s: &mut App| {
                    s.settings.cursor_blink = !s.settings.cursor_blink;
                    s.persist();
                }),
        ))
        .child(setting_row(
            p,
            "Copy on select",
            "Copy selected terminal text to the clipboard automatically.",
            switch(p, app.settings.copy_on_select)
                .label("Copy on select")
                .on_press(|s: &mut App| {
                    s.settings.copy_on_select = !s.settings.copy_on_select;
                    s.persist();
                }),
        ))
        .child(
            col()
                .w_full()
                .px(14.0)
                .py(12.0)
                .gap(4.0)
                .radius(theme::RADIUS_LG)
                .fill(p.card)
                .border(1.0, p.border_soft)
                .child(
                    text("Default terminal type")
                        .font(theme::BODY_MED)
                        .color(p.text),
                )
                .child(
                    text("xterm-256color · UTF-8 · 100×30")
                        .font(theme::MONO_SMALL)
                        .color(p.muted),
                ),
        )
}

fn keyboard<'a>(p: &'a Palette) -> El {
    let shortcuts = [
        (
            "Command palette",
            "Search hosts, tabs, snippets and commands",
            "Ctrl K",
        ),
        (
            "Toggle sidebar",
            "Show or hide the workspace sidebar",
            "Ctrl B",
        ),
        (
            "Close overlay",
            "Dismiss palette, profile or quick-connect modals",
            "Esc",
        ),
        (
            "New host profile",
            "Open a blank host profile editor",
            "Ctrl N",
        ),
        (
            "Quick connect",
            "Open a one-off SSH session",
            "Ctrl Shift N",
        ),
        ("Open settings", "Jump to the settings tab", "Ctrl ,"),
    ];
    let mut rows = col().w_full().gap(6.0);
    for (title, desc, keys) in shortcuts {
        rows = rows.child(
            row()
                .w_full()
                .px(4.0)
                .py(12.0)
                .items_center()
                .justify_between()
                .gap(16.0)
                .border_sides([0.0, 0.0, 1.0, 0.0], p.border_soft)
                .child(
                    col()
                        .gap(2.0)
                        .child(text(title).font(theme::BODY_MED).color(p.text))
                        .child(text(desc).font(theme::TINY).color(p.muted)),
                )
                .child(kbd(p, keys)),
        );
    }
    col()
        .w_full()
        .gap(16.0)
        .child(section(
            p,
            "Keybindings",
            "Primary modifiers adapt automatically on Windows, macOS and Linux.",
        ))
        .child(rows)
}

fn security<'a>(app: &'a App, p: &'a Palette) -> El {
    let auto_lock = app.settings.auto_lock_minutes;
    let mut lock_seg = row().gap(4.0);
    for value in [5u16, 15, 30] {
        let active = auto_lock == value;
        lock_seg = lock_seg.child(
            el().key(format!("auto-lock-{value}"))
                .role("button")
                .focusable(true)
                .cursor(Cursor::Pointer)
                .h(28.0)
                .px(9.0)
                .center()
                .radius(6.0)
                .fill(if active { p.card_hover } else { p.input })
                .hover_fill(p.card_hover)
                .on_press(move |s: &mut App| s.settings.auto_lock_minutes = value)
                .child(
                    text(format!("{value} min"))
                        .font(theme::TINY)
                        .color(if active { p.text } else { p.text_secondary }),
                ),
        );
    }
    let mut vault_section = col().w_full().gap(10.0);
    if let Some(_) = app.vault.as_ref() {
        let entries = app.vault_entries();
        let mut list = col().w_full().gap(2.0);
        if entries.is_empty() {
            list = list.child(
                text("No secrets stored yet")
                    .font(theme::SMALL)
                    .color(p.muted),
            );
        }
        for name in entries {
            let key = name.clone();
            list = list.child(
                row()
                    .key(format!("vault-entry-{name}"))
                    .w_full()
                    .px(8.0)
                    .py(8.0)
                    .items_center()
                    .gap(8.0)
                    .border_sides([0.0, 0.0, 1.0, 0.0], p.border_soft)
                    .child(glyph(&icons::LOCK, 14.0, p.muted))
                    .child(
                        text(name.clone())
                            .font(theme::MONO_SMALL)
                            .color(p.text)
                            .grow(1.0)
                            .truncate(),
                    )
                    .child(
                        el().role("button")
                            .label("Remove secret")
                            .help("Remove secret")
                            .focusable(true)
                            .cursor(Cursor::Pointer)
                            .size(24.0, 24.0)
                            .center()
                            .radius(5.0)
                            .hover_fill(p.card_hover)
                            .on_press(move |s: &mut App| s.vault_remove(&key))
                            .child(glyph(&icons::TRASH, 13.0, p.muted)),
                    ),
            );
        }
        vault_section = vault_section
            .child(
                row()
                    .w_full()
                    .items_center()
                    .justify_between()
                    .child(
                        row()
                            .gap(8.0)
                            .center_y()
                            .child(glyph(&icons::SHIELD, 16.0, p.success))
                            .child(text("Vault unlocked").font(theme::BODY_MED).color(p.text)),
                    )
                    .child(secondary_button(p, "Lock").on_press(|s: &mut App| s.vault_lock())),
            )
            .child(
                text("Values are encrypted with Argon2id + AES-256-GCM in vault.json.")
                    .font(theme::SMALL)
                    .color(p.muted),
            )
            .child(list)
            .child(
                row()
                    .w_full()
                    .gap(8.0)
                    .items_center()
                    .child(
                        super::field(&app.vault_entry_name, "Secret name", theme::BODY, p)
                            .key("vault-name")
                            .h(34.0)
                            .on_edit(|s: &mut App| &mut s.vault_entry_name)
                            .label("Secret name"),
                    )
                    .child(
                        super::field(&app.vault_entry_value, "Secret value", theme::BODY, p)
                            .key("vault-value")
                            .h(34.0)
                            .secure()
                            .on_edit(|s: &mut App| &mut s.vault_entry_value)
                            .label("Secret value"),
                    )
                    .child(secondary_button(p, "Add secret").on_press(|s: &mut App| s.vault_add())),
            );
    } else {
        vault_section = vault_section
            .child(
                row()
                    .w_full()
                    .gap(8.0)
                    .center_y()
                    .child(glyph(&icons::LOCK, 16.0, p.muted))
                    .child(text("Vault locked").font(theme::BODY_MED).color(p.text)),
            )
            .child(
                text("Unlock existing secrets or create a new vault with a master passphrase.")
                    .font(theme::SMALL)
                    .color(p.muted),
            )
            .child(
                row()
                    .w_full()
                    .gap(8.0)
                    .items_center()
                    .child(
                        super::field(
                            &app.vault_pass_input,
                            "Master passphrase (8+ characters)",
                            theme::BODY,
                            p,
                        )
                        .key("vault-passphrase")
                        .h(34.0)
                        .secure()
                        .on_edit(|s: &mut App| &mut s.vault_pass_input)
                        .on_submit(|s: &mut App, _| s.vault_unlock())
                        .label("Master passphrase"),
                    )
                    .child(secondary_button(p, "Unlock").on_press(|s: &mut App| s.vault_unlock())),
            );
    }
    if let Some(error) = &app.vault_error {
        vault_section = vault_section.child(text(error.clone()).font(theme::SMALL).color(p.error));
    }
    col()
        .w_full()
        .gap(16.0)
        .child(section(
            p,
            "Security & vault",
            "Credential vault, locking and close behavior for sessions with secrets.",
        ))
        .child(vault_section)
        .child(setting_row(
            p,
            "Auto-lock",
            "Lock the vault after a period without activity.",
            lock_seg,
        ))
        .child(setting_row(
            p,
            "Confirm tab close",
            "Ask before closing a tab with an active session.",
            switch(p, app.settings.confirm_close)
                .label("Confirm tab close")
                .on_press(|s: &mut App| {
                    s.settings.confirm_close = !s.settings.confirm_close;
                    s.persist();
                }),
        ))
}
fn network<'a>(app: &'a App, p: &'a Palette) -> El {
    let info_row = |label: &str, value: &str| {
        row()
            .w_full()
            .px(4.0)
            .py(12.0)
            .items_center()
            .justify_between()
            .border_sides([0.0, 0.0, 1.0, 0.0], p.border_soft)
            .child(text(label).font(theme::BODY_MED).color(p.text))
            .child(text(value).font(theme::MONO_SMALL).color(p.text_secondary))
    };
    col()
        .w_full()
        .gap(16.0)
        .child(section(
            p,
            "Network",
            "Keepalive, proxy defaults and known-host verification.",
        ))
        .child(info_row("SSH keepalive", "30 seconds"))
        .child(info_row("Default proxy", "None"))
        .child(info_row(
            "Known hosts",
            &crate::known_hosts::KnownHosts::default_path()
                .to_string_lossy()
                .to_string(),
        ))
        .child(info_row("Host key policy", "TOFU, strict per profile"))
        .child(
            row()
                .w_full()
                .px(14.0)
                .py(12.0)
                .gap(10.0)
                .items_center()
                .radius(theme::RADIUS_MD)
                .fill(p.card)
                .border(1.0, p.border_soft)
                .child(dot(p.success, 7.0))
                .child(
                    text("Host-key checks route through known_hosts with a trust-on-first-use policy.")
                        .font(theme::TINY)
                        .color(p.muted),
                ),
        )
        .child(
            text(format!(
                "{} saved host(s) · {} saved forward(s)",
                app.sessions.len(),
                app.tunnels.len()
            ))
            .font(theme::TINY)
            .color(p.muted),
        )
}
