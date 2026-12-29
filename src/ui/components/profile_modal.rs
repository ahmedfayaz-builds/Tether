use super::{
    field, glyph, icon_button, labeled_row as labeled, pill, primary_button, secondary_button,
    switch,
};
use crate::device_creds;
use crate::ui::icons;
use crate::ui::state::{
    App, KeyboardPromptState, PasswordPrompt, ProfileForm, ProfileTab, Protocol, QuickConnectForm,
    WorkflowPrompt,
};
use crate::ui::theme::{self, Palette};
use rune::{col, el, row, text, Color, Cursor, El, ScrollSpec, TextEdit};

pub fn view(app: &App) -> El {
    if let Some(tab_id) = app.pending_close {
        return close_confirm_view(app, tab_id);
    }
    if let Some(prompt) = app.workflow_prompt.as_ref() {
        return workflow_view(app, prompt);
    }
    if let Some(prompt) = app.keyboard_prompt.as_ref() {
        return keyboard_view(app, prompt);
    }
    if let Some(prompt) = app.password_prompt.as_ref() {
        return password_view(app, prompt);
    }
    if let Some(form) = app.quick_connect.as_ref() {
        return quick_view(app, form);
    }
    if let Some(form) = app.profile.as_ref() {
        return profile_view(app, form);
    }
    el().key("modal-none").size(0.0, 0.0)
}

fn modal_backdrop<'a>(p: &'a Palette, panel: El) -> El {
    el().key("modal-backdrop")
        .pin(Some(0.0), Some(0.0), Some(0.0), Some(0.0))
        .fill(p.overlay)
        .center()
        .child(panel)
}

fn profile_view<'a>(app: &'a App, form: &'a ProfileForm) -> El {
    let p = app.palette();
    let editing = form.editing.is_some();

    let header = row()
        .w_full()
        .px(20.0)
        .pt(16.0)
        .pb(12.0)
        .items_center()
        .justify_between()
        .child(
            col()
                .gap(2.0)
                .child(
                    text(if editing {
                        "Edit session profile"
                    } else {
                        "New session profile"
                    })
                    .font(theme::TITLE)
                    .color(p.text),
                )
                .child(
                    text("General, credentials, network and appearance in one panel.")
                        .font(theme::SMALL)
                        .color(p.muted),
                ),
        )
        .child(
            icon_button(&p, &icons::CLOSE, "Close (Esc)", false)
                .key("profile-close")
                .on_press(|s: &mut App| s.profile = None),
        );

    let mut tabs = row()
        .w_full()
        .px(20.0)
        .gap(4.0)
        .border_sides([0.0, 0.0, 1.0, 0.0], p.border_soft);
    for tab in ProfileTab::ALL {
        let active = form.tab == tab;
        tabs = tabs.child(
            el().key(format!("profile-tab-{}", tab.label()))
                .role("tab")
                .focusable(true)
                .focus_on_press()
                .cursor(Cursor::Pointer)
                .px(8.0)
                .pt(8.0)
                .pb(12.0)
                .border_sides([0.0, 0.0, if active { 2.0 } else { 0.0 }, 0.0], p.accent)
                .on_press(move |s: &mut App| {
                    if let Some(form) = s.profile.as_mut() {
                        form.tab = tab;
                    }
                })
                .child(text(tab.label()).font(theme::BODY).color(if active {
                    p.text
                } else {
                    p.muted
                })),
        );
    }

    let content: El = match form.tab {
        ProfileTab::General => general_tab(app, form),
        ProfileTab::Auth => auth_tab(app, form),
        ProfileTab::Network => network_tab(app, form),
        ProfileTab::Appearance => appearance_tab(app, form),
    };

    let mut footer = row()
        .w_full()
        .px(20.0)
        .py(12.0)
        .items_center()
        .justify_between()
        .border_sides([1.0, 0.0, 0.0, 0.0], p.border_soft);
    if let Some(error) = &form.error {
        footer = footer.child(
            text(error.clone())
                .font(theme::SMALL)
                .color(p.error)
                .grow(1.0)
                .truncate(),
        );
    } else {
        footer = footer.child(
            text("Secrets stay in the vault or memory, never in sessions.toml.")
                .font(theme::TINY)
                .color(p.muted)
                .grow(1.0)
                .truncate(),
        );
    }
    footer = footer.child(
        row()
            .gap(8.0)
            .child(secondary_button(&p, "Cancel").on_press(|s: &mut App| s.profile = None))
            .child(primary_button(&p, "Save profile").on_press(|s: &mut App| s.save_profile())),
    );

    let panel = col()
        .key("profile-panel")
        .role("dialog")
        .label(if editing {
            "Edit session profile"
        } else {
            "New session profile"
        })
        .w(700.0)
        .max_w_frac(0.94)
        .max_h(620.0)
        .max_h_frac(0.92)
        .radius(theme::RADIUS_XL)
        .fill(p.elevated)
        .border(1.0, p.border_strong)
        .shadow(18.0, 48.0, Color::BLACK.alpha(0.48))
        .on_escape(|s: &mut App, _| s.profile = None)
        .child(header)
        .child(tabs)
        .child(el().w(20.0).h(8.0))
        .child(
            col()
                .key("profile-body")
                .w_full()
                .max_h(460.0)
                .min_h(0.0)
                .scroll(ScrollSpec {
                    stick_bottom: false,
                })
                .child(col().w_full().px(20.0).pb(16.0).child(content)),
        )
        .child(footer);

    modal_backdrop(&p, panel)
}

fn general_tab<'a>(app: &'a App, form: &'a ProfileForm) -> El {
    let p = app.palette();
    let protocol_button = |proto: Protocol, active: bool| {
        let p2 = p;
        el().key(format!("proto-{}", proto.badge()))
            .role("button")
            .focusable(true)
            .focus_on_press()
            .cursor(Cursor::Pointer)
            .h(36.0)
            .px(12.0)
            .center()
            .radius(theme::RADIUS_SM)
            .fill(if active {
                p2.accent.alpha(0.14)
            } else {
                p2.input
            })
            .border(
                1.0,
                if active {
                    p2.accent.alpha(0.4)
                } else {
                    p2.border
                },
            )
            .hover_fill(p2.card_hover)
            .on_press(move |s: &mut App| {
                if let Some(form) = s.profile.as_mut() {
                    form.protocol = proto;
                    if matches!(proto, Protocol::Serial | Protocol::Local) {
                        form.auth = "None".into();
                        if form.port.text == "22" {
                            form.port.replace_text("0");
                        }
                    } else if form.auth == "None" {
                        form.auth = "Password".into();
                    }
                }
            })
            .child(
                text(proto.label())
                    .font(if active { theme::BODY_MED } else { theme::BODY })
                    .color(if active { p2.accent } else { p2.text_secondary }),
            )
    };

    let host_label = if form.protocol == Protocol::Serial {
        "Serial port"
    } else if form.protocol == Protocol::Local {
        "Local shell / WSL"
    } else {
        "Host"
    };
    let host_placeholder = if form.protocol == Protocol::Serial {
        "COM4 or /dev/ttyUSB0"
    } else if form.protocol == Protocol::Local {
        "default, wsl, wsl:Ubuntu, or command"
    } else {
        "hostname or IP"
    };
    col()
        .w_full()
        .gap(16.0)
        .child(
            row()
                .w_full()
                .gap(16.0)
                .items_start()
                .child(
                    labeled(
                        &p,
                        "Profile name",
                        field(&form.name, "Profile name", theme::BODY, &p)
                            .on_edit(|s: &mut App| &mut s.profile.as_mut().unwrap().name)
                            .label("Profile name"),
                    )
                    .grow(1.0),
                )
                .child(
                    labeled(
                        &p,
                        "Folder",
                        field(&form.folder, "User sessions", theme::BODY, &p)
                            .on_edit(|s: &mut App| &mut s.profile.as_mut().unwrap().folder)
                            .label("Folder"),
                    )
                    .grow(1.0),
                ),
        )
        .child(
            row()
                .w_full()
                .gap(16.0)
                .items_start()
                .child(
                    labeled(
                        &p,
                        host_label,
                        field(&form.host, host_placeholder, theme::BODY, &p)
                            .on_edit(|s: &mut App| &mut s.profile.as_mut().unwrap().host)
                            .label(host_label),
                    )
                    .grow(1.0),
                )
                .child(if form.protocol == Protocol::Serial {
                    labeled(
                        &p,
                        "Baud rate",
                        field(&form.baud, "9600", theme::BODY, &p)
                            .on_edit(|s: &mut App| &mut s.profile.as_mut().unwrap().baud)
                            .label("Baud rate"),
                    )
                    .w(130.0)
                } else {
                    labeled(
                        &p,
                        "Port",
                        field(&form.port, "22", theme::BODY, &p)
                            .on_edit(|s: &mut App| &mut s.profile.as_mut().unwrap().port)
                            .label("Port"),
                    )
                    .w(130.0)
                }),
        )
        .child(
            row()
                .w_full()
                .gap(16.0)
                .items_start()
                .child(if form.protocol == Protocol::Serial {
                    labeled(
                        &p,
                        "Serial framing",
                        field(&TextEdit::new("8N1"), "8N1", theme::BODY, &p),
                    )
                    .grow(1.0)
                } else {
                    labeled(
                        &p,
                        "User",
                        field(&form.user, "username", theme::BODY, &p)
                            .on_edit(|s: &mut App| &mut s.profile.as_mut().unwrap().user)
                            .label("User"),
                    )
                    .grow(1.0)
                })
                .child(
                    labeled(
                        &p,
                        "Protocol",
                        row()
                            .w_full()
                            .gap(8.0)
                            .child(
                                protocol_button(Protocol::Ssh, form.protocol == Protocol::Ssh)
                                    .grow(1.0),
                            )
                            .child(
                                protocol_button(
                                    Protocol::Serial,
                                    form.protocol == Protocol::Serial,
                                )
                                .grow(1.0),
                            )
                            .child(
                                protocol_button(Protocol::Local, form.protocol == Protocol::Local)
                                    .grow(1.0),
                            )
                            .child(
                                protocol_button(
                                    Protocol::Telnet,
                                    form.protocol == Protocol::Telnet,
                                )
                                .grow(1.0),
                            ),
                    )
                    .grow(1.0),
                ),
        )
        .child(labeled(
            &p,
            "Tags",
            field(&form.tags, "tags, comma separated", theme::BODY, &p)
                .on_edit(|s: &mut App| &mut s.profile.as_mut().unwrap().tags)
                .label("Tags"),
        ))
        .child(device_preset_picker(&p, form))
}

fn device_preset_picker<'a>(p: &'a Palette, form: &'a ProfileForm) -> El {
    let matches = device_creds::search_credentials(&form.preset_query.text, None);
    let mut chips = row().w_full().gap(6.0).scroll_x().items_center();
    for cred in matches.into_iter().take(4) {
        let cred_id = cred.id;
        chips = chips.child(
            el().key(format!("profile-preset-{cred_id}"))
                .role("button")
                .label(format!("Apply {}", cred.display_title()))
                .help(format!(
                    "{} · {}/{} (password kept in memory only)",
                    cred.model,
                    cred.username,
                    cred.password_display()
                ))
                .focusable(true)
                .cursor(Cursor::Pointer)
                .h(26.0)
                .px(8.0)
                .center()
                .radius(5.0)
                .fill(p.input)
                .border(1.0, p.border)
                .hover_fill(p.card_hover)
                .on_press(move |s: &mut App| s.apply_credential_to_profile_form(cred_id))
                .child(
                    text(format!("{} ({})", cred.brand, cred.username))
                        .font(theme::TINY)
                        .color(p.text_secondary),
                ),
        );
    }
    col()
        .w_full()
        .gap(6.0)
        .child(
            row()
                .w_full()
                .items_center()
                .justify_between()
                .child(
                    text("Default device preset")
                        .font(theme::SMALL)
                        .color(p.text_secondary),
                )
                .child(if form.preset_password.is_some() {
                    text("preset password held in memory")
                        .font(theme::TINY)
                        .color(p.accent)
                } else {
                    el().size(0.0, 0.0)
                }),
        )
        .child(
            field(
                &form.preset_query,
                "Search MikroTik, UniFi, Raspberry Pi, Cisco…",
                theme::BODY,
                p,
            )
            .key("profile-preset-search")
            .h(32.0)
            .on_edit(|s: &mut App| &mut s.profile.as_mut().unwrap().preset_query)
            .label("Default device preset search"),
        )
        .child(chips)
}

fn auth_tab<'a>(app: &'a App, form: &'a ProfileForm) -> El {
    let p = app.palette();
    let methods = ["Password", "Public key", "SSH agent", "None"];
    let mut method_row = row().w_full().gap(8.0);
    for method in methods {
        let active = form.auth == method;
        method_row = method_row.child(
            el().key(format!("auth-{method}"))
                .grow(1.0)
                .role("button")
                .focusable(true)
                .focus_on_press()
                .cursor(Cursor::Pointer)
                .h(34.0)
                .px(12.0)
                .center()
                .radius(theme::RADIUS_SM)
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
                    if let Some(form) = s.profile.as_mut() {
                        form.auth = method.into();
                    }
                })
                .child(
                    text(method)
                        .font(if active { theme::BODY_MED } else { theme::BODY })
                        .color(if active { p.accent } else { p.text_secondary }),
                ),
        );
    }

    let toggle_row = |label: &'static str,
                      desc: &'static str,
                      on: bool,
                      key: &'static str,
                      apply: fn(&mut ProfileForm)| {
        row()
            .key(key)
            .w_full()
            .px(12.0)
            .py(10.0)
            .items_center()
            .justify_between()
            .radius(theme::RADIUS_MD)
            .fill(p.card)
            .border(1.0, p.border_soft)
            .child(
                col()
                    .gap(2.0)
                    .child(text(label).font(theme::BODY_MED).color(p.text))
                    .child(text(desc).font(theme::TINY).color(p.muted)),
            )
            .child(switch(&p, on).label(label).on_press(move |s: &mut App| {
                if let Some(form) = s.profile.as_mut() {
                    apply(form);
                }
            }))
    };

    col()
        .w_full()
        .gap(16.0)
        .child(labeled(&p, "Authentication", method_row))
        .child(
            row()
                .w_full()
                .gap(16.0)
                .items_start()
                .child(
                    labeled(
                        &p,
                        "Private key path",
                        field(
                            &form.key_path,
                            "~/.tether/keys/id_ed25519.ppk",
                            theme::MONO_SMALL,
                            &p,
                        )
                        .on_edit(|s: &mut App| &mut s.profile.as_mut().unwrap().key_path)
                        .label("Private key path"),
                    )
                    .grow(1.0),
                )
                .child(
                    labeled(
                        &p,
                        "Vault reference",
                        field(&form.password_ref, "prod/web/login", theme::MONO_SMALL, &p)
                            .on_edit(|s: &mut App| &mut s.profile.as_mut().unwrap().password_ref)
                            .label("Vault reference"),
                    )
                    .grow(1.0),
                ),
        )
        .child(labeled(
            &p,
            "Certificate file",
            field(
                &form.certificate_path,
                "~/.ssh/id_ed25519-cert.pub",
                theme::MONO_SMALL,
                &p,
            )
            .on_edit(|s: &mut App| &mut s.profile.as_mut().unwrap().certificate_path)
            .label("Certificate file"),
        ))
        .child(toggle_row(
            "Agent forwarding",
            "Forward the local SSH agent to this host.",
            form.agent_forward,
            "toggle-agent-forward",
            |form| form.agent_forward = !form.agent_forward,
        ))
        .child(toggle_row(
            "X11 forwarding",
            "Forward remote X11 connections to the local DISPLAY.",
            form.x11_forward,
            "toggle-x11-forward",
            |form| form.x11_forward = !form.x11_forward,
        ))
        .child(toggle_row(
            "SSH compression",
            "Prefer zlib compression when the server offers it.",
            form.compression,
            "toggle-compression",
            |form| form.compression = !form.compression,
        ))
}

fn network_tab<'a>(app: &'a App, form: &'a ProfileForm) -> El {
    let p = app.palette();
    let name = form.name.text.trim().to_string();
    let matching: Vec<_> = app
        .tunnels
        .iter()
        .filter(|t| !name.is_empty() && t.session == name)
        .collect();
    let mut forwards = col().w_full().gap(5.0);
    if matching.is_empty() {
        forwards = forwards.child(
            text("No saved forwards for this profile yet.")
                .font(theme::SMALL)
                .color(p.muted),
        );
    }
    for tunnel in matching {
        forwards = forwards.child(
            row()
                .w_full()
                .gap(8.0)
                .items_center()
                .px(9.0)
                .py(7.0)
                .radius(theme::RADIUS_SM)
                .fill(p.input)
                .child(super::dot(
                    if tunnel.active { p.success } else { p.muted },
                    6.0,
                ))
                .child(
                    text(tunnel.name.clone())
                        .font(theme::BODY_MED)
                        .color(p.text)
                        .grow(1.0)
                        .truncate(),
                )
                .child(pill(&p, tunnel.kind.label(), p.accent))
                .child(
                    text(format!("{} → {}", tunnel.bind, tunnel.dest))
                        .font(theme::MONO_TINY)
                        .color(p.text_secondary)
                        .truncate(),
                ),
        );
    }

    col()
        .w_full()
        .gap(16.0)
        .child(
            row()
                .w_full()
                .gap(16.0)
                .items_start()
                .child(
                    labeled(
                        &p,
                        "ProxyJump",
                        field(&form.proxy_jump, "user@bastion:22", theme::BODY, &p)
                            .on_edit(|s: &mut App| &mut s.profile.as_mut().unwrap().proxy_jump)
                            .label("ProxyJump"),
                    )
                    .grow(1.0),
                )
                .child(
                    labeled(
                        &p,
                        "ProxyCommand",
                        field(
                            &form.proxy_command,
                            "connect.exe -H proxy:8080 %h %p",
                            theme::BODY,
                            &p,
                        )
                        .on_edit(|s: &mut App| &mut s.profile.as_mut().unwrap().proxy_command)
                        .label("ProxyCommand"),
                    )
                    .grow(1.0),
                ),
        )
        .child(labeled(
            &p,
            "Startup command",
            field(&form.startup_command, "tmux attach", theme::BODY, &p)
                .on_edit(|s: &mut App| &mut s.profile.as_mut().unwrap().startup_command)
                .label("Startup command"),
        ))
        .child(
            col()
                .w_full()
                .px(12.0)
                .py(12.0)
                .gap(8.0)
                .radius(theme::RADIUS_MD)
                .fill(p.card)
                .border(1.0, p.border_soft)
                .child(
                    row()
                        .gap(7.0)
                        .center_y()
                        .child(glyph(&icons::TUNNEL, 15.0, p.accent))
                        .child(
                            text("Port forwards for this session")
                                .font(theme::BODY_MED)
                                .color(p.text),
                        ),
                )
                .child(forwards)
                .child(
                    text("Start, stop or add forwards in the Tunnels & diagnostics drawer.")
                        .font(theme::TINY)
                        .color(p.muted),
                ),
        )
}

fn appearance_tab<'a>(app: &'a App, form: &'a ProfileForm) -> El {
    let p = app.palette();
    col()
        .w_full()
        .gap(16.0)
        .child(
            row()
                .w_full()
                .gap(16.0)
                .items_start()
                .child(
                    labeled(
                        &p,
                        "Terminal type",
                        field(&form.terminal_type, "xterm-256color", theme::MONO_SMALL, &p)
                            .on_edit(|s: &mut App| &mut s.profile.as_mut().unwrap().terminal_type).label("Terminal type"),
                    )
                    .grow(1.0),
                )
                .child(
                    labeled(
                        &p,
                        "Font size",
                        field(&form.font_size, "14", theme::BODY, &p)
                            .on_edit(|s: &mut App| &mut s.profile.as_mut().unwrap().font_size).label("Font size"),
                    )
                    .w(120.0),
                )
                .child(
                    labeled(
                        &p,
                        "Line height",
                        field(&form.line_height, "1.35", theme::BODY, &p)
                            .on_edit(|s: &mut App| &mut s.profile.as_mut().unwrap().line_height).label("Line height"),
                    )
                    .w(120.0),
                ),
        )
        .child(
            row()
                .w_full()
                .px(12.0)
                .py(10.0)
                .items_center()
                .justify_between()
                .radius(theme::RADIUS_MD)
                .fill(p.card)
                .border(1.0, p.border_soft)
                .child(
                    col()
                        .gap(2.0)
                        .child(text("Inherit global theme").font(theme::BODY_MED).color(p.text))
                        .child(
                            text("Use the application appearance and palette instead of a profile override.")
                                .font(theme::TINY)
                                .color(p.muted),
                        ),
                )
                .child(
                    switch(&p, form.inherit_theme)
                        .label("Inherit global theme")
                        .on_press(|s: &mut App| {
                    if let Some(form) = s.profile.as_mut() {
                        form.inherit_theme = !form.inherit_theme;
                    }
                })),
        )
}

fn quick_view<'a>(app: &'a App, form: &'a QuickConnectForm) -> El {
    let p = app.palette();
    let mut footer = row()
        .w_full()
        .px(20.0)
        .py(12.0)
        .items_center()
        .justify_between()
        .border_sides([1.0, 0.0, 0.0, 0.0], p.border_soft);
    if let Some(error) = &form.error {
        footer = footer.child(
            text(error.clone())
                .font(theme::SMALL)
                .color(p.error)
                .grow(1.0),
        );
    } else {
        footer = footer.child(
            text("Supports user@host:port syntax.")
                .font(theme::TINY)
                .color(p.muted)
                .grow(1.0),
        );
    }
    footer = footer.child(
        row()
            .gap(8.0)
            .child(secondary_button(&p, "Cancel").on_press(|s: &mut App| s.quick_connect = None))
            .child(primary_button(&p, "Connect").on_press(|s: &mut App| s.submit_quick_connect())),
    );

    let panel = col()
        .key("quick-panel")
        .role("dialog")
        .label("Quick connect")
        .w(460.0)
        .max_w_frac(0.92)
        .radius(theme::RADIUS_XL)
        .fill(p.elevated)
        .border(1.0, p.border_strong)
        .shadow(18.0, 48.0, Color::BLACK.alpha(0.48))
        .on_escape(|s: &mut App, _| s.quick_connect = None)
        .child(
            row()
                .w_full()
                .px(20.0)
                .pt(16.0)
                .pb(12.0)
                .items_center()
                .justify_between()
                .child(
                    col()
                        .gap(2.0)
                        .child(text("Quick connect").font(theme::TITLE).color(p.text))
                        .child(
                            text("Open a one-off SSH session without saving a profile.")
                                .font(theme::SMALL)
                                .color(p.muted),
                        ),
                )
                .child(
                    icon_button(&p, &icons::CLOSE, "Close (Esc)", false)
                        .key("quick-close")
                        .on_press(|s: &mut App| s.quick_connect = None),
                ),
        )
        .child(
            col()
                .w_full()
                .px(20.0)
                .pb(8.0)
                .gap(16.0)
                .child(labeled(
                    &p,
                    "Host or user@host:port",
                    field(&form.target, "user@host or host:port", theme::BODY, &p)
                        .on_edit(|s: &mut App| &mut s.quick_connect.as_mut().unwrap().target)
                        .label("Host or user at host")
                        .on_submit(|s: &mut App, _| s.submit_quick_connect()),
                ))
                .child(
                    row()
                        .w_full()
                        .gap(16.0)
                        .items_start()
                        .child(
                            labeled(
                                &p,
                                "User (optional)",
                                field(&form.user, "Optional user", theme::BODY, &p)
                                    .on_edit(|s: &mut App| {
                                        &mut s.quick_connect.as_mut().unwrap().user
                                    })
                                    .label("User"),
                            )
                            .grow(1.0),
                        )
                        .child(
                            labeled(
                                &p,
                                "Port",
                                field(&form.port, "22", theme::BODY, &p)
                                    .on_edit(|s: &mut App| {
                                        &mut s.quick_connect.as_mut().unwrap().port
                                    })
                                    .label("Port"),
                            )
                            .w(110.0),
                        ),
                )
                .child(labeled(
                    &p,
                    "Password (optional, memory only)",
                    field(&form.password, "Leave blank for agent or prompt", theme::BODY, &p)
                        .key("quick-password")
                        .secure()
                        .on_edit(|s: &mut App| &mut s.quick_connect.as_mut().unwrap().password)
                        .on_submit(|s: &mut App, _| s.submit_quick_connect())
                        .label("Quick connect password"),
                )),
        )
        .child(footer);

    modal_backdrop(&p, panel)
}

fn close_confirm_view(app: &App, tab_id: u64) -> El {
    let p = app.palette();
    let title = app
        .tabs
        .iter()
        .find(|tab| tab.id == tab_id)
        .map(|tab| tab.title.clone())
        .unwrap_or_else(|| "this tab".into());
    let panel = col()
        .key("close-confirm-panel")
        .role("alertdialog")
        .label("Close tab with an active session")
        .w(420.0)
        .max_w_frac(0.92)
        .radius(theme::RADIUS_XL)
        .fill(p.elevated)
        .border(1.0, p.border_strong)
        .shadow(18.0, 48.0, Color::BLACK.alpha(0.48))
        .on_escape(|s: &mut App, _| s.pending_close = None)
        .child(
            col()
                .w_full()
                .px(20.0)
                .pt(16.0)
                .pb(12.0)
                .gap(6.0)
                .child(text("Close this session?").font(theme::TITLE).color(p.text))
                .child(
                    text(format!(
                        "{title} is still connected. Closing the tab ends the session."
                    ))
                    .font(theme::SMALL)
                    .color(p.muted)
                    .wrap(),
                ),
        )
        .child(
            row()
                .w_full()
                .px(20.0)
                .py(12.0)
                .gap(8.0)
                .items_center()
                .justify_end()
                .border_sides([1.0, 0.0, 0.0, 0.0], p.border_soft)
                .child(
                    secondary_button(&p, "Keep open")
                        .key("close-confirm-cancel")
                        .on_press(|s: &mut App| s.pending_close = None),
                )
                .child(
                    primary_button(&p, "Close tab")
                        .key("close-confirm-ok")
                        .on_press(|s: &mut App| s.confirm_close_tab()),
                ),
        );
    modal_backdrop(&p, panel)
}

fn password_view<'a>(app: &'a App, prompt: &'a PasswordPrompt) -> El {
    let p = app.palette();
    let mut footer = row()
        .w_full()
        .px(20.0)
        .py(12.0)
        .items_center()
        .justify_between()
        .border_sides([1.0, 0.0, 0.0, 0.0], p.border_soft);
    if let Some(error) = &prompt.error {
        footer = footer.child(
            text(error.clone())
                .font(theme::SMALL)
                .color(p.error)
                .grow(1.0),
        );
    } else {
        footer = footer.child(
            text("Stays in memory for this session only.")
                .font(theme::SMALL)
                .color(p.muted)
                .grow(1.0),
        );
    }
    footer = footer.child(
        row()
            .gap(8.0)
            .child(secondary_button(&p, "Cancel").on_press(|s: &mut App| s.password_prompt = None))
            .child(
                primary_button(&p, "Connect").on_press(|s: &mut App| s.submit_password_prompt()),
            ),
    );
    let panel = col()
        .key("password-panel")
        .role("dialog")
        .label("SSH password")
        .w(420.0)
        .max_w_frac(0.92)
        .radius(theme::RADIUS_XL)
        .fill(p.elevated)
        .border(1.0, p.border_strong)
        .shadow(18.0, 48.0, Color::BLACK.alpha(0.48))
        .on_escape(|s: &mut App, _| s.password_prompt = None)
        .child(
            row()
                .w_full()
                .px(20.0)
                .pt(16.0)
                .pb(12.0)
                .items_center()
                .justify_between()
                .child(
                    col()
                        .gap(4.0)
                        .child(text("Password required").font(theme::TITLE).color(p.text))
                        .child(
                            text(format!("Sign in to {}", prompt.target))
                                .font(theme::SMALL)
                                .color(p.muted),
                        ),
                )
                .child(
                    icon_button(&p, &icons::CLOSE, "Close (Esc)", false)
                        .key("password-close")
                        .on_press(|s: &mut App| s.password_prompt = None),
                ),
        )
        .child(
            col()
                .w_full()
                .px(20.0)
                .pb(8.0)
                .gap(10.0)
                .child(labeled(
                    &p,
                    "Password",
                    field(&prompt.password, "SSH password", theme::BODY, &p)
                        .secure()
                        .on_edit(|s: &mut App| &mut s.password_prompt.as_mut().unwrap().password)
                        .on_submit(|s: &mut App, _| s.submit_password_prompt())
                        .label("SSH password"),
                ))
                .child(password_default_hints(&p, prompt)),
        )
        .child(footer);
    modal_backdrop(&p, panel)
}

fn password_default_hints<'a>(p: &'a Palette, prompt: &'a PasswordPrompt) -> El {
    let hints = device_creds::suggest_for_device(&prompt.session, &prompt.target);
    if hints.is_empty() {
        return el().size(0.0, 0.0);
    }
    let mut chips = row().w_full().gap(6.0).scroll_x().items_center();
    for cred in hints.into_iter().take(3) {
        let pw = cred.password.to_string();
        chips = chips.child(
            el().key(format!("pw-hint-{}", cred.id))
                .role("button")
                .label(format!("Fill {} default password", cred.brand))
                .focusable(true)
                .cursor(Cursor::Pointer)
                .h(24.0)
                .px(8.0)
                .center()
                .radius(5.0)
                .fill(p.input)
                .border(1.0, p.border)
                .hover_fill(p.card_hover)
                .on_press(move |s: &mut App| {
                    if let Some(pm) = s.password_prompt.as_mut() {
                        pm.password.replace_text(&pw);
                    }
                })
                .child(
                    text(format!("{} · {}", cred.brand, cred.password_display()))
                        .font(theme::MONO_TINY)
                        .color(p.text_secondary),
                ),
        );
    }
    col()
        .w_full()
        .gap(5.0)
        .child(
            text("Default credential hints")
                .font(theme::TINY)
                .color(p.muted),
        )
        .child(chips)
}

fn workflow_view<'a>(app: &'a App, prompt: &'a WorkflowPrompt) -> El {
    let p = app.palette();
    let mut fields = col().w_full().gap(12.0);
    for (index, param) in prompt.params.iter().enumerate() {
        let input = field(&param.value, &param.name, theme::BODY, &p)
            .key(format!("workflow-param-{index}"))
            .h(36.0)
            .on_edit(move |s: &mut App| {
                &mut s.workflow_prompt.as_mut().unwrap().params[index].value
            })
            .on_submit(|s: &mut App, _| s.submit_workflow_prompt())
            .label(format!("Workflow input {}", param.name));
        fields = fields.child(labeled(&p, &param.name, input));
    }
    let footer = row()
        .w_full()
        .px(20.0)
        .py(12.0)
        .items_center()
        .justify_between()
        .border_sides([1.0, 0.0, 0.0, 0.0], p.border_soft)
        .child(
            text("Fill the placeholders and run the snippet.")
                .font(theme::SMALL)
                .color(p.muted)
                .grow(1.0),
        )
        .child(
            row()
                .gap(8.0)
                .child(
                    secondary_button(&p, "Cancel")
                        .on_press(|s: &mut App| s.cancel_workflow_prompt()),
                )
                .child(
                    primary_button(&p, "Run").on_press(|s: &mut App| s.submit_workflow_prompt()),
                ),
        );
    let panel = col()
        .key("workflow-panel")
        .role("dialog")
        .label("Run parameterized snippet")
        .w(460.0)
        .max_w_frac(0.92)
        .max_h(560.0)
        .radius(theme::RADIUS_XL)
        .fill(p.elevated)
        .border(1.0, p.border_strong)
        .shadow(18.0, 48.0, Color::BLACK.alpha(0.48))
        .on_escape(|s: &mut App, _| s.cancel_workflow_prompt())
        .child(
            row()
                .w_full()
                .px(20.0)
                .pt(16.0)
                .pb(12.0)
                .items_center()
                .justify_between()
                .child(
                    col()
                        .gap(4.0)
                        .child(
                            text(prompt.snippet_name.clone())
                                .font(theme::TITLE)
                                .color(p.text),
                        )
                        .child(
                            text(prompt.template.clone())
                                .font(theme::SMALL)
                                .color(p.muted)
                                .wrap(),
                        ),
                )
                .child(
                    icon_button(&p, &icons::CLOSE, "Close (Esc)", false)
                        .key("workflow-close")
                        .on_press(|s: &mut App| s.cancel_workflow_prompt()),
                ),
        )
        .child(
            col()
                .w_full()
                .px(20.0)
                .pb(12.0)
                .scroll(ScrollSpec {
                    stick_bottom: false,
                })
                .child(fields),
        )
        .child(footer);
    modal_backdrop(&p, panel)
}

fn keyboard_view<'a>(app: &'a App, prompt: &'a KeyboardPromptState) -> El {
    let p = app.palette();
    let mut fields = col().w_full().gap(12.0);
    for (index, field_state) in prompt.fields.iter().enumerate() {
        let label = if field_state.prompt.trim().is_empty() {
            format!("Response {}", index + 1)
        } else {
            field_state.prompt.trim().trim_end_matches(':').to_string()
        };
        let mut input = field(&field_state.value, &label, theme::BODY, &p)
            .key(format!("keyboard-answer-{index}"))
            .h(36.0)
            .on_edit(move |s: &mut App| {
                &mut s.keyboard_prompt.as_mut().unwrap().fields[index].value
            })
            .on_submit(|s: &mut App, _| s.submit_keyboard_prompt())
            .label(format!("Response {}", index + 1));
        if !field_state.echo {
            input = input.secure();
        }
        fields = fields.child(labeled(&p, &label, input));
    }
    let mut footer = row()
        .w_full()
        .px(20.0)
        .py(12.0)
        .items_center()
        .justify_between()
        .border_sides([1.0, 0.0, 0.0, 0.0], p.border_soft);
    if let Some(error) = &prompt.error {
        footer = footer.child(
            text(error.clone())
                .font(theme::SMALL)
                .color(p.error)
                .grow(1.0),
        );
    } else {
        footer = footer.child(
            text(format!("{} response(s) requested.", prompt.fields.len()))
                .font(theme::SMALL)
                .color(p.muted)
                .grow(1.0),
        );
    }
    footer = footer.child(
        row()
            .gap(8.0)
            .child(
                secondary_button(&p, "Cancel").on_press(|s: &mut App| s.cancel_keyboard_prompt()),
            )
            .child(
                primary_button(&p, "Continue").on_press(|s: &mut App| s.submit_keyboard_prompt()),
            ),
    );
    let subtitle = if prompt.instructions.trim().is_empty() {
        format!("Session {}", prompt.session)
    } else {
        prompt.instructions.clone()
    };
    let panel = col()
        .key("keyboard-panel")
        .role("dialog")
        .label("Authentication challenge")
        .w(440.0)
        .max_w_frac(0.92)
        .max_h(560.0)
        .radius(theme::RADIUS_XL)
        .fill(p.elevated)
        .border(1.0, p.border_strong)
        .shadow(18.0, 48.0, Color::BLACK.alpha(0.48))
        .on_escape(|s: &mut App, _| s.cancel_keyboard_prompt())
        .child(
            row()
                .w_full()
                .px(20.0)
                .pt(16.0)
                .pb(12.0)
                .items_center()
                .justify_between()
                .child(
                    col()
                        .gap(4.0)
                        .child(text(prompt.name.clone()).font(theme::TITLE).color(p.text))
                        .child(text(subtitle).font(theme::SMALL).color(p.muted).wrap()),
                )
                .child(
                    icon_button(&p, &icons::CLOSE, "Close (Esc)", false)
                        .key("keyboard-close")
                        .on_press(|s: &mut App| s.cancel_keyboard_prompt()),
                ),
        )
        .child(
            col()
                .w_full()
                .px(20.0)
                .pb(12.0)
                .scroll(ScrollSpec {
                    stick_bottom: false,
                })
                .child(fields),
        )
        .child(footer);
    modal_backdrop(&p, panel)
}
