use super::{dot, glyph, pill, protocol_tile, status_color};
use crate::ui::icons;
use crate::ui::state::{App, SidebarSection};
use crate::ui::theme::{self};
use rune::{col, el, row, text, text_input, Align, Color, Cursor, El, ScrollSpec};

pub fn view(app: &App) -> El {
    let p = app.palette();
    col()
        .key("sidebar")
        .w(theme::SIDEBAR_W)
        .h_full()
        .min_h(0.0)
        .fill(p.sidebar)
        .child(header(app))
        .child(section_nav(app))
        .child(el().w_full().h(1.0).fill(p.border_soft))
        .child(section_body(app))
}

fn header(app: &App) -> El {
    let p = app.palette();
    row()
        .w_full()
        .px(12.0)
        .py(12.0)
        .gap(8.0)
        .items_center()
        .child(
            row()
                .grow(1.0)
                .min_w(0.0)
                .h(36.0)
                .px(10.0)
                .gap(8.0)
                .center_y()
                .radius(theme::RADIUS_SM)
                .fill(p.input)
                .border(1.0, p.border)
                .child(glyph(&icons::SEARCH, 15.0, p.muted))
                .child(
                    text_input(&app.search, theme::BODY)
                        .key("sidebar-search")
                        .single_line()
                        .align_y(Align::Center)
                        .placeholder("Filter hosts", p.muted)
                        .color(p.text)
                        .grow(1.0)
                        .min_w(0.0)
                        .h(32.0)
                        .px(0.0)
                        .border(0.0, Color::TRANSPARENT)
                        .fill(Color::TRANSPARENT)
                        .on_edit(|s: &mut App| &mut s.search)
                        .label("Filter hosts"),
                ),
        )
        .child(
            el().key("new-host")
                .role("button")
                .label("New session profile")
                .help("New session profile")
                .focusable(true)
                .focus_on_press()
                .cursor(Cursor::Pointer)
                .size(36.0, 36.0)
                .center()
                .radius(theme::RADIUS_SM)
                .border(1.0, p.border)
                .hover_fill(p.card_hover)
                .on_press(|s: &mut App| s.open_new_profile())
                .child(glyph(&icons::PLUS, 15.0, p.muted)),
        )
}

fn section_nav(app: &App) -> El {
    let p = app.palette();
    let mut nav = col().w_full().px(8.0).py(8.0).gap(2.0);
    for section in SidebarSection::ALL {
        let active = app.sidebar_section == section;
        let count = match section {
            SidebarSection::Hosts => app.sessions.len(),
            SidebarSection::Scanner => app.netscan_hosts.len(),
            SidebarSection::Sftp => 0,
            SidebarSection::Tunnels => app.tunnels.len(),
            SidebarSection::Keys => app.agent_keys.len(),
            SidebarSection::Snippets => app.macros.len(),
            SidebarSection::KnownHosts => app.known_hosts.len(),
        };
        nav = nav.child(
            el().key(format!("nav-{}", section.label()))
                .role("button")
                .label(section.label())
                .focusable(true)
                .focus_on_press()
                .cursor(Cursor::Pointer)
                .w_full()
                .h(32.0)
                .px(8.0)
                .items_center()
                .justify_between()
                .radius(theme::RADIUS_SM)
                .fill(if active {
                    p.card_hover
                } else {
                    Color::TRANSPARENT
                })
                .hover_fill(p.card_hover)
                .on_press(move |s: &mut App| s.select_sidebar_section(section))
                .child(
                    row()
                        .gap(10.0)
                        .center_y()
                        .child(glyph(
                            section.icon(),
                            16.0,
                            if active { p.text } else { p.muted },
                        ))
                        .child(text(section.label()).font(theme::BODY).color(if active {
                            p.text
                        } else {
                            p.text_secondary
                        })),
                )
                .child(
                    text(if count > 0 {
                        count.to_string()
                    } else {
                        String::new()
                    })
                    .font(theme::TINY)
                    .color(p.muted),
                ),
        );
    }
    nav
}
fn section_body(app: &App) -> El {
    match app.sidebar_section {
        SidebarSection::Hosts => hosts_body(app),
        SidebarSection::Scanner => scanner_body(app),
        SidebarSection::Sftp => sftp_body(app),
        SidebarSection::Tunnels => tunnels_body(app),
        SidebarSection::Keys => keys_body(app),
        SidebarSection::Snippets => snippets_body(app),
        SidebarSection::KnownHosts => known_hosts_body(app),
    }
}

fn known_hosts_body(app: &App) -> El {
    let p = app.palette();
    let mut body = col().w_full().px(8.0).py(8.0).gap(4.0);
    body = body.child(
        row()
            .w_full()
            .px(8.0)
            .py(4.0)
            .items_center()
            .justify_between()
            .child(text("Known hosts").font(theme::BODY_MED).color(p.text))
            .child(
                el().role("button")
                    .label("Refresh known hosts")
                    .help("Refresh known hosts")
                    .focusable(true)
                    .cursor(Cursor::Pointer)
                    .size(24.0, 24.0)
                    .center()
                    .radius(5.0)
                    .hover_fill(p.card_hover)
                    .on_press(|s: &mut App| s.refresh_known_hosts())
                    .child(glyph(&icons::REFRESH, 13.0, p.muted)),
            ),
    );
    if app.known_hosts.is_empty() {
        body = body.child(empty_panel(
            &p,
            &icons::SHIELD,
            "No trusted host keys",
            "Host keys are added automatically on first connection.",
        ));
    }
    for entry in &app.known_hosts {
        let line = entry.line;
        body = body.child(
            row()
                .key(format!("known-host-{line}"))
                .w_full()
                .px(8.0)
                .py(8.0)
                .gap(8.0)
                .items_start()
                .radius(theme::RADIUS_SM)
                .hover_fill(p.card_hover)
                .child(el().pt(5.0).child(glyph(&icons::SHIELD, 14.0, p.muted)))
                .child(
                    col()
                        .grow(1.0)
                        .min_w(0.0)
                        .gap(2.0)
                        .child(
                            text(entry.hosts.clone())
                                .font(theme::BODY)
                                .color(p.text)
                                .truncate(),
                        )
                        .child(
                            text(format!("{} · {}", entry.key_type, entry.comment))
                                .font(theme::TINY)
                                .color(p.muted)
                                .truncate(),
                        ),
                )
                .child(
                    el().role("button")
                        .label("Remove host key")
                        .help("Remove trusted key")
                        .focusable(true)
                        .cursor(Cursor::Pointer)
                        .size(24.0, 24.0)
                        .center()
                        .radius(5.0)
                        .hover_fill(p.card_hover)
                        .on_press(move |s: &mut App| s.remove_known_host(line))
                        .child(glyph(&icons::TRASH, 12.0, p.muted)),
                ),
        );
    }
    col()
        .key("sidebar-known-hosts")
        .w_full()
        .grow(1.0)
        .min_h(0.0)
        .scroll(ScrollSpec {
            stick_bottom: false,
        })
        .child(body)
}

fn hosts_body(app: &App) -> El {
    let p = app.palette();
    let query = app.search.text.trim();
    let folders = app.folder_names();
    let has_folders = !folders.is_empty();
    let mut list = col().w_full().px(8.0).py(8.0).gap(2.0);

    for folder in folders {
        let rows = app.filtered_sessions(&folder);
        if !query.is_empty() && rows.is_empty() {
            continue;
        }
        let expanded = app.expanded.iter().any(|f| f == &folder) || !query.is_empty();
        let chevron = if expanded {
            &icons::CHEVRON_DOWN
        } else {
            &icons::CHEVRON_RIGHT
        };
        list = list.child(
            el().key(format!("folder-{folder}"))
                .w_full()
                .h(28.0)
                .px(6.0)
                .gap(6.0)
                .center_y()
                .radius(theme::RADIUS_SM)
                .hover_fill(p.card_hover)
                .cursor(Cursor::Pointer)
                .on_press({
                    let folder = folder.clone();
                    move |s: &mut App| s.toggle_folder(&folder)
                })
                .child(glyph(chevron, 12.0, p.muted))
                .child(
                    text(folder.clone())
                        .font(theme::BODY_MED)
                        .color(p.text_secondary)
                        .grow(1.0)
                        .truncate(),
                )
                .child(
                    text(rows.len().to_string())
                        .font(theme::TINY)
                        .color(p.muted),
                ),
        );
        if !expanded {
            continue;
        }
        for session in rows {
            let name = session.name.clone();
            let edit_name = session.name.clone();
            let selected = app.selected_session.as_deref() == Some(session.name.as_str());
            let status = status_color(&p, session.status);
            let row_bg = if selected {
                p.card_hover
            } else {
                Color::TRANSPARENT
            };
            list = list.child(
                row()
                    .key(format!("session-row-{}", session.name))
                    .w_full()
                    .h(48.0)
                    .px(6.0)
                    .gap(4.0)
                    .center_y()
                    .radius(theme::RADIUS_SM)
                    .fill(row_bg)
                    .hover_fill(p.card_hover)
                    .child(
                        el().key(format!("session-{}", session.name))
                            .role("button")
                            .label(format!("Connect to {}", session.name))
                            .focusable(true)
                            .focus_on_press()
                            .cursor(Cursor::Pointer)
                            .grow(1.0)
                            .min_w(0.0)
                            .h_full()
                            .px(2.0)
                            .gap(10.0)
                            .center_y()
                            .on_press(move |s: &mut App| s.open_session(&name))
                            .child(protocol_tile(&p, session.protocol, 24.0, 0.0))
                            .child(
                                col()
                                    .grow(1.0)
                                    .min_w(0.0)
                                    .gap(2.0)
                                    .child(
                                        text(session.name.clone())
                                            .font(theme::BODY_MED)
                                            .color(p.text)
                                            .truncate(),
                                    )
                                    .child(
                                        text(session.endpoint())
                                            .font(theme::TINY)
                                            .color(p.muted)
                                            .truncate(),
                                    ),
                            )
                            .child(dot(status, 7.0)),
                    )
                    .child(
                        el().key(format!("edit-session-{}", session.name))
                            .role("button")
                            .label(format!("Edit {}", session.name))
                            .help("Edit host")
                            .focusable(true)
                            .focus_on_press()
                            .cursor(Cursor::Pointer)
                            .size(26.0, 26.0)
                            .center()
                            .radius(5.0)
                            .hover_fill(p.border)
                            .on_press(move |s: &mut App| s.open_profile(&edit_name))
                            .child(glyph(&icons::EDIT, 13.0, p.muted)),
                    ),
            );
        }
    }
    if has_folders && !query.is_empty() && list_is_empty(app) {
        list = list.child(
            col()
                .w_full()
                .py(24.0)
                .center()
                .gap(6.0)
                .child(glyph(&icons::SEARCH, 22.0, p.muted))
                .child(
                    text("No hosts match")
                        .font(theme::BODY_MED)
                        .color(p.text_secondary),
                )
                .child(text("Try another filter").font(theme::TINY).color(p.muted)),
        );
    }
    if has_folders {
        list = list.child(
            el().key("new-host-wrap").w_full().pt(8.0).child(
                row()
                    .w_full()
                    .h(36.0)
                    .center()
                    .gap(7.0)
                    .radius(theme::RADIUS_SM)
                    .hover_fill(p.card_hover)
                    .cursor(Cursor::Pointer)
                    .on_press(|s: &mut App| s.open_new_profile())
                    .child(glyph(&icons::PLUS, 14.0, p.accent))
                    .child(
                        text("New host")
                            .font(theme::BODY_MED)
                            .color(p.text_secondary),
                    ),
            ),
        );
    }
    col()
        .key("hosts-scroll")
        .w_full()
        .grow(1.0)
        .min_h(0.0)
        .scroll(ScrollSpec {
            stick_bottom: false,
        })
        .child(list)
}

fn list_is_empty(app: &App) -> bool {
    let query = app.search.text.trim();
    let count: usize = app
        .folder_names()
        .iter()
        .map(|folder| app.filtered_sessions(folder).len())
        .sum();
    count == 0 && !query.is_empty()
}

fn scanner_body(app: &App) -> El {
    let p = app.palette();
    let mut body = col().w_full().px(8.0).py(8.0).gap(6.0);
    if app.netscan_hosts.is_empty() {
        body = body.child(empty_panel(
            &p,
            &icons::RADAR,
            "No scanned devices",
            "Scan a subnet to discover IPs, MAC vendors, and default credentials.",
        ));
    } else {
        for host in app.netscan_hosts.iter().take(12) {
            let ip = host.ip.clone();
            let port = if host.open_ports.contains(&22) {
                22
            } else if host.open_ports.contains(&23) {
                23
            } else {
                22
            };
            body = body.child(
                row()
                    .key(format!("side-scan-{}", host.ip))
                    .w_full()
                    .px(8.0)
                    .py(7.0)
                    .gap(8.0)
                    .center_y()
                    .radius(theme::RADIUS_SM)
                    .hover_fill(p.card_hover)
                    .cursor(Cursor::Pointer)
                    .on_press(move |s: &mut App| {
                        s.netscan_selected_ip = Some(ip.clone());
                        s.cred_target_host.replace_text(&ip);
                        s.connect_discovered_host(&ip, port, None);
                    })
                    .child(dot(
                        if host.open_ports.is_empty() {
                            p.warning
                        } else {
                            p.success
                        },
                        6.0,
                    ))
                    .child(
                        col()
                            .grow(1.0)
                            .min_w(0.0)
                            .gap(1.0)
                            .child(
                                text(host.ip.clone())
                                    .font(theme::MONO_SMALL)
                                    .color(p.text)
                                    .truncate(),
                            )
                            .child(
                                text(
                                    host.hostname
                                        .clone()
                                        .unwrap_or_else(|| host.vendor.clone()),
                                )
                                .font(theme::TINY)
                                .color(p.muted)
                                .truncate(),
                            ),
                    )
                    .child(
                        text(host.device_type.label())
                            .font(theme::TINY)
                            .color(p.muted),
                    ),
            );
        }
    }
    body = body.child(
        super::secondary_button(&p, "Default credentials")
            .key("sidebar-open-creds")
            .on_press(|s: &mut App| s.open_credentials_tab()),
    );
    col()
        .key("sidebar-scanner")
        .w_full()
        .grow(1.0)
        .min_h(0.0)
        .scroll(ScrollSpec {
            stick_bottom: false,
        })
        .child(body)
}

fn sftp_body(app: &App) -> El {
    let p = app.palette();
    let mut body = col().w_full().px(8.0).py(8.0).gap(6.0);
    body = body.child(
        row()
            .w_full()
            .px(8.0)
            .py(6.0)
            .gap(8.0)
            .center_y()
            .child(glyph(&icons::FOLDER, 14.0, p.blue))
            .child(
                text("Local files")
                    .font(theme::BODY_MED)
                    .color(p.text)
                    .grow(1.0),
            )
            .child(pill(&p, "HOME", p.blue)),
    );
    let entries = app.sftp_local.entries(false);
    if entries.is_empty() {
        body = body.child(
            row()
                .w_full()
                .px(8.0)
                .py(10.0)
                .gap(8.0)
                .items_center()
                .child(glyph(&icons::FOLDER, 14.0, p.muted))
                .child(
                    text("Home folder is empty")
                        .font(theme::TINY)
                        .color(p.muted),
                ),
        );
    }
    for entry in entries.into_iter().take(10) {
        let name = entry.name.clone();
        body = body.child(
            row()
                .key(format!("side-file-{name}"))
                .w_full()
                .h(32.0)
                .px(8.0)
                .gap(8.0)
                .center_y()
                .radius(theme::RADIUS_SM)
                .hover_fill(p.card_hover)
                .cursor(Cursor::Pointer)
                .on_press(move |s: &mut App| {
                    if entry.is_dir {
                        s.sftp_local.open(&name);
                        s.open_sftp_tab();
                    }
                })
                .child(glyph(
                    if entry.is_dir {
                        &icons::FOLDER
                    } else {
                        &icons::FILE
                    },
                    14.0,
                    if entry.is_dir { p.blue } else { p.muted },
                ))
                .child(
                    text(entry.name.clone())
                        .font(theme::BODY)
                        .color(p.text)
                        .grow(1.0)
                        .truncate(),
                )
                .child(text(entry.size_label()).font(theme::TINY).color(p.muted)),
        );
    }
    col()
        .key("sidebar-sftp")
        .w_full()
        .grow(1.0)
        .min_h(0.0)
        .scroll(ScrollSpec {
            stick_bottom: false,
        })
        .child(body)
}

fn tunnels_body(app: &App) -> El {
    let p = app.palette();
    let mut body = col().w_full().px(8.0).py(8.0).gap(4.0);
    if app.tunnels.is_empty() {
        body = body.child(empty_panel(
            &p,
            &icons::TUNNEL,
            "No port forwards",
            "Saved forwards from sessions.toml appear here.",
        ));
    }
    for tunnel in &app.tunnels {
        body = body.child(
            row()
                .w_full()
                .h(40.0)
                .px(8.0)
                .gap(8.0)
                .center_y()
                .radius(theme::RADIUS_SM)
                .hover_fill(p.card_hover)
                .child(dot(if tunnel.active { p.success } else { p.muted }, 6.0))
                .child(
                    col()
                        .grow(1.0)
                        .min_w(0.0)
                        .gap(1.0)
                        .child(
                            text(tunnel.name.clone())
                                .font(theme::BODY_MED)
                                .color(p.text)
                                .truncate(),
                        )
                        .child(
                            text(tunnel.bind.clone())
                                .font(theme::MONO_TINY)
                                .color(p.muted)
                                .truncate(),
                        ),
                )
                .child(text(tunnel.kind.label()).font(theme::TINY).color(p.muted)),
        );
    }
    col()
        .key("sidebar-tunnels")
        .w_full()
        .grow(1.0)
        .min_h(0.0)
        .scroll(ScrollSpec {
            stick_bottom: false,
        })
        .child(body)
}

fn keys_body(app: &App) -> El {
    let p = app.palette();
    let mut body = col().w_full().px(8.0).py(8.0).gap(4.0);
    if app.agent_keys.is_empty() {
        body = body.child(empty_panel(
            &p,
            &icons::KEY,
            "No identities loaded",
            "Generate a key pair or load keys into the SSH agent.",
        ));
    }
    for key in &app.agent_keys {
        body = body.child(
            row()
                .w_full()
                .h(40.0)
                .px(8.0)
                .gap(8.0)
                .center_y()
                .radius(theme::RADIUS_SM)
                .hover_fill(p.card_hover)
                .child(glyph(
                    &icons::KEY,
                    15.0,
                    if key.loaded { p.purple } else { p.muted },
                ))
                .child(
                    col()
                        .grow(1.0)
                        .min_w(0.0)
                        .gap(1.0)
                        .child(
                            text(key.comment.clone())
                                .font(theme::BODY_MED)
                                .color(p.text)
                                .truncate(),
                        )
                        .child(
                            text(key.key_type.clone())
                                .font(theme::MONO_TINY)
                                .color(p.muted),
                        ),
                )
                .child(
                    text(if key.loaded { "loaded" } else { "off" })
                        .font(theme::TINY)
                        .color(if key.loaded { p.success } else { p.muted }),
                ),
        );
    }
    col()
        .key("sidebar-keys")
        .w_full()
        .grow(1.0)
        .min_h(0.0)
        .scroll(ScrollSpec {
            stick_bottom: false,
        })
        .child(body)
}

fn snippets_body(app: &App) -> El {
    let p = app.palette();
    let mut body = col().w_full().px(8.0).py(8.0).gap(6.0);
    if app.macros.is_empty() {
        body = body.child(empty_panel(
            &p,
            &icons::CODE,
            "No snippets yet",
            "Save a reusable command below for one-click runs.",
        ));
    }
    for (index, snippet) in app.macros.iter().enumerate() {
        body = body.child(
            row()
                .key(format!("sidebar-snippet-{index}"))
                .w_full()
                .px(8.0)
                .py(8.0)
                .gap(8.0)
                .items_start()
                .radius(theme::RADIUS_SM)
                .hover_fill(p.card_hover)
                .child(glyph(&icons::CODE, 14.0, p.accent))
                .child(
                    col()
                        .grow(1.0)
                        .min_w(0.0)
                        .gap(3.0)
                        .child(
                            text(snippet.name.clone())
                                .font(theme::BODY_MED)
                                .color(p.text),
                        )
                        .child(
                            text(snippet.command.clone())
                                .font(theme::MONO_TINY)
                                .color(p.muted)
                                .wrap(),
                        ),
                )
                .child(
                    el().role("button")
                        .label("Run snippet")
                        .help("Run snippet")
                        .focusable(true)
                        .cursor(Cursor::Pointer)
                        .size(24.0, 24.0)
                        .center()
                        .radius(5.0)
                        .fill(p.input)
                        .hover_fill(p.accent.alpha(0.18))
                        .on_press(move |s: &mut App| {
                            let _ = s.run_snippet(index);
                        })
                        .child(glyph(&icons::PLAY, 11.0, p.accent)),
                )
                .child(
                    el().role("button")
                        .label("Delete snippet")
                        .help("Delete snippet")
                        .focusable(true)
                        .cursor(Cursor::Pointer)
                        .size(24.0, 24.0)
                        .center()
                        .radius(5.0)
                        .fill(Color::TRANSPARENT)
                        .hover_fill(p.card_hover)
                        .on_press(move |s: &mut App| s.delete_snippet(index))
                        .child(glyph(&icons::CLOSE, 11.0, p.muted)),
                ),
        );
    }
    let form = col()
        .w_full()
        .pt(6.0)
        .gap(6.0)
        .border_sides([1.0, 0.0, 0.0, 0.0], p.border_soft)
        .child(
            text("New snippet")
                .font(theme::TINY)
                .color(p.muted)
                .px(4.0)
                .pt(8.0),
        )
        .child(
            super::field(&app.snippet_name, "Snippet name", theme::BODY, &p)
                .key("snippet-name")
                .h(32.0)
                .on_edit(|s: &mut App| &mut s.snippet_name)
                .label("Snippet name"),
        )
        .child(
            super::field(
                &app.snippet_command,
                "Command to run",
                theme::MONO_SMALL,
                &p,
            )
            .key("snippet-command")
            .h(32.0)
            .on_edit(|s: &mut App| &mut s.snippet_command)
            .label("Snippet command"),
        )
        .child(super::primary_button(&p, "Add snippet").on_press(|s: &mut App| s.add_snippet()));
    body = body.child(form);
    col()
        .key("sidebar-snippets")
        .w_full()
        .grow(1.0)
        .min_h(0.0)
        .scroll(ScrollSpec {
            stick_bottom: false,
        })
        .child(body)
}

fn empty_panel<'a>(
    p: &'a crate::ui::theme::Palette,
    icon_name: &'static rune::Icon,
    title: &str,
    body: &str,
) -> El {
    col()
        .w_full()
        .px(10.0)
        .py(18.0)
        .gap(6.0)
        .center()
        .child(glyph(icon_name, 20.0, p.muted))
        .child(text(title).font(theme::BODY_MED).color(p.text_secondary))
        .child(text(body).font(theme::TINY).color(p.muted).wrap())
}
