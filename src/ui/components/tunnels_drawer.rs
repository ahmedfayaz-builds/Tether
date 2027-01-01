use super::{dot, field, glyph, icon_button, primary_button, secondary_button, switch};
use crate::ui::backend::ProbeState;
use crate::ui::icons;
use crate::ui::state::App;
use crate::ui::theme::{self, Palette};
use rune::{col, el, row, text, Cursor, El, ScrollSpec};

fn port_forwards_section(app: &App, p: &Palette, card_style: bool) -> El {
    let mut section = col().w_full().gap(12.0);
    if !card_style {
        section = section.child(
            row()
                .w_full()
                .items_center()
                .justify_between()
                .child(
                    col()
                        .gap(4.0)
                        .child(text("Port forwards").font(theme::HEADING).color(p.text))
                        .child(
                            text(format!(
                                "{} active · {} saved",
                                app.tunnels.iter().filter(|t| t.active).count(),
                                app.tunnels.len()
                            ))
                            .font(theme::SMALL)
                            .color(p.muted),
                        ),
                )
                .child(
                    secondary_button(p, "Add forward")
                        .on_press(|s: &mut App| s.open_tunnel_form(None)),
                ),
        );
    } else {
        section = section.child(
            row()
                .w_full()
                .items_center()
                .justify_between()
                .child(
                    row()
                        .gap(8.0)
                        .center_y()
                        .child(glyph(&icons::TUNNEL, 16.0, p.muted))
                        .child(text("Port forwards").font(theme::HEADING).color(p.text)),
                )
                .child(
                    text(format!(
                        "{} active · {} saved",
                        app.tunnels.iter().filter(|t| t.active).count(),
                        app.tunnels.len()
                    ))
                    .font(theme::SMALL)
                    .color(p.muted),
                ),
        );
    }

    if app.tunnels.is_empty() {
        section = section.child(
            col()
                .w_full()
                .py(if card_style { 8.0 } else { 12.0 })
                .gap(4.0)
                .child(
                    text("No port forwards")
                        .font(theme::BODY)
                        .color(p.text_secondary),
                )
                .child(
                    text("Saved forwards from sessions.toml appear here.")
                        .font(theme::SMALL)
                        .color(p.muted)
                        .wrap(),
                ),
        );
    }

    for tunnel in &app.tunnels {
        let id = tunnel.id;
        let active = tunnel.active;
        section = section.child(
            col()
                .key(format!("tunnel-{}", tunnel.id))
                .w_full()
                .py(8.0)
                .gap(4.0)
                .border_sides([1.0, 0.0, 0.0, 0.0], p.border_soft)
                .child(
                    row()
                        .w_full()
                        .gap(8.0)
                        .items_center()
                        .child(dot(if active { p.success } else { p.muted }, 6.0))
                        .child(
                            text(tunnel.name.clone())
                                .font(theme::BODY_MED)
                                .color(p.text)
                                .grow(1.0)
                                .truncate(),
                        )
                        .child(
                            text(tunnel.kind.label().to_lowercase())
                                .font(theme::TINY)
                                .color(p.muted),
                        )
                        .child(
                            icon_button(p, &icons::EDIT, "Edit forward", false)
                                .key(format!("tunnel-edit-{id}"))
                                .on_press(move |s: &mut App| s.open_tunnel_form(Some(id))),
                        )
                        .child(
                            icon_button(p, &icons::TRASH, "Delete forward", false)
                                .key(format!("tunnel-delete-{id}"))
                                .on_press(move |s: &mut App| s.delete_tunnel(id)),
                        )
                        .child(
                            switch(p, tunnel.active)
                                .label("Toggle forward")
                                .key(format!("tunnel-switch-{id}"))
                                .on_press(move |s: &mut App| s.toggle_tunnel(id)),
                        ),
                )
                .child(
                    row()
                        .w_full()
                        .gap(6.0)
                        .items_center()
                        .child(
                            text(tunnel.bind.clone())
                                .font(theme::MONO_SMALL)
                                .color(p.text_secondary),
                        )
                        .child(glyph(&icons::ARROW_RIGHT, 12.0, p.muted))
                        .child(
                            text(tunnel.dest.clone())
                                .font(theme::MONO_SMALL)
                                .color(p.text_secondary)
                                .grow(1.0)
                                .truncate(),
                        ),
                )
                .child(
                    row()
                        .w_full()
                        .items_center()
                        .justify_between()
                        .child(
                            text(format!("via {}", tunnel.session))
                                .font(theme::TINY)
                                .color(p.muted),
                        )
                        .child(if active {
                            text("running").font(theme::TINY).color(p.success)
                        } else {
                            text("stopped").font(theme::TINY).color(p.muted)
                        }),
                ),
        );
    }

    if card_style {
        section
            .px(16.0)
            .py(16.0)
            .radius(theme::RADIUS_LG)
            .fill(p.card)
    } else {
        section
    }
}

fn diagnostics_section(app: &App, p: &Palette, card_style: bool) -> El {
    let mut diag_rows = col().w_full().gap(8.0);
    if app.diag_rows.is_empty() {
        diag_rows = diag_rows.child(
            text("Run checks to probe saved hosts and active forwards.")
                .font(theme::SMALL)
                .color(p.muted)
                .wrap(),
        );
    }
    for row_data in &app.diag_rows {
        let (tone, label) = match row_data.state {
            ProbeState::Healthy => (p.success, format!("{} ms", row_data.latency_ms)),
            ProbeState::Slow => (p.warning, format!("{} ms", row_data.latency_ms)),
            ProbeState::Down => (p.error, "down".into()),
        };
        diag_rows = diag_rows.child(
            row()
                .w_full()
                .gap(8.0)
                .items_start()
                .child(el().pt(6.0).child(dot(tone, 6.0)))
                .child(
                    col()
                        .grow(1.0)
                        .min_w(0.0)
                        .gap(2.0)
                        .child(
                            text(row_data.target.clone())
                                .font(theme::BODY)
                                .color(p.text)
                                .truncate(),
                        )
                        .child(
                            text(row_data.detail.clone())
                                .font(theme::SMALL)
                                .color(p.muted)
                                .truncate(),
                        ),
                )
                .child(text(label).font(theme::TINY).color(tone)),
        );
    }

    let mut diag_card = col().w_full().gap(10.0);
    if !card_style {
        diag_card = diag_card
            .pt(12.0)
            .border_sides([1.0, 0.0, 0.0, 0.0], p.border_soft);
    }
    diag_card = diag_card
        .child(
            row()
                .w_full()
                .items_center()
                .justify_between()
                .child(
                    row()
                        .gap(8.0)
                        .center_y()
                        .child(if card_style {
                            glyph(&icons::ACTIVITY, 16.0, p.muted)
                        } else {
                            el().size(0.0, 0.0)
                        })
                        .child(
                            text("Diagnostics")
                                .font(if card_style {
                                    theme::HEADING
                                } else {
                                    theme::BODY_MED
                                })
                                .color(p.text),
                        ),
                )
                .child(
                    text(if app.diag_running {
                        "Checking"
                    } else {
                        app.diag_last.as_str()
                    })
                    .font(theme::TINY)
                    .color(p.muted),
                ),
        )
        .child(diag_rows);

    if app.diag_running {
        diag_card = diag_card.child(
            text("Running TCP probes...")
                .font(theme::SMALL)
                .color(p.muted),
        );
    } else {
        diag_card = diag_card
            .child(primary_button(p, "Run checks").on_press(|s: &mut App| s.start_diagnostics()));
    }

    if card_style {
        diag_card
            .px(16.0)
            .py(16.0)
            .radius(theme::RADIUS_LG)
            .fill(p.card)
    } else {
        diag_card
    }
}

fn port_scan_section(app: &App, p: &Palette, card_style: bool) -> El {
    let mut scan = col().w_full().gap(10.0);
    if !card_style {
        scan = scan
            .pt(12.0)
            .border_sides([1.0, 0.0, 0.0, 0.0], p.border_soft);
    }
    scan = scan
        .child(
            row()
                .w_full()
                .items_center()
                .justify_between()
                .child(
                    text("Port scan")
                        .font(if card_style {
                            theme::HEADING
                        } else {
                            theme::BODY_MED
                        })
                        .color(p.text),
                )
                .child(
                    text(if app.scan_running { "Scanning" } else { "" })
                        .font(theme::TINY)
                        .color(p.muted),
                ),
        )
        .child(
            col()
                .w_full()
                .gap(8.0)
                .child(
                    super::field(&app.scan_host, "hostname or IP", theme::BODY, p)
                        .key("scan-host")
                        .h(36.0)
                        .on_edit(|s: &mut App| &mut s.scan_host)
                        .label("Scan host"),
                )
                .child(
                    super::field(&app.scan_ports, "22,80,443", theme::MONO_SMALL, p)
                        .key("scan-ports")
                        .h(36.0)
                        .on_edit(|s: &mut App| &mut s.scan_ports)
                        .label("Scan ports"),
                ),
        )
        .child(secondary_button(p, "Scan ports").on_press(|s: &mut App| s.start_port_scan()));
    for result in &app.scan_results {
        let (tone, label) = if result.open {
            (p.success, "open".to_string())
        } else {
            (p.muted, "closed".to_string())
        };
        scan = scan.child(
            row()
                .w_full()
                .items_center()
                .justify_between()
                .child(
                    text(format!("port {}", result.port))
                        .font(theme::MONO_SMALL)
                        .color(p.text),
                )
                .child(text(label).font(theme::TINY).color(tone)),
        );
    }

    if card_style {
        scan.px(16.0)
            .py(16.0)
            .radius(theme::RADIUS_LG)
            .fill(p.card)
    } else {
        scan
    }
}

fn wol_section(app: &App, p: &Palette, card_style: bool) -> El {
    let mut section = col().w_full().gap(10.0);
    if !card_style {
        section = section
            .pt(12.0)
            .border_sides([1.0, 0.0, 0.0, 0.0], p.border_soft);
    }
    section = section
        .child(
            text("Wake-on-LAN")
                .font(if card_style {
                    theme::HEADING
                } else {
                    theme::BODY_MED
                })
                .color(p.text),
        )
        .child(
            col()
                .w_full()
                .gap(8.0)
                .child(
                    super::field(&app.wol_mac, "MAC address", theme::MONO_SMALL, p)
                        .key("wol-mac")
                        .h(36.0)
                        .on_edit(|s: &mut App| &mut s.wol_mac)
                        .label("MAC address"),
                )
                .child(
                    super::field(&app.wol_target, "broadcast or IP", theme::MONO_SMALL, p)
                        .key("wol-target")
                        .h(36.0)
                        .on_edit(|s: &mut App| &mut s.wol_target)
                        .label("Broadcast address"),
                ),
        )
        .child(secondary_button(p, "Send magic packet").on_press(|s: &mut App| s.send_wol()));

    if card_style {
        section
            .px(16.0)
            .py(16.0)
            .radius(theme::RADIUS_LG)
            .fill(p.card)
    } else {
        section
    }
}

pub fn center_view(app: &App) -> El {
    let p = app.palette();
    let header = row()
        .w_full()
        .px(20.0)
        .py(14.0)
        .gap(12.0)
        .items_center()
        .justify_between()
        .border_sides([0.0, 0.0, 1.0, 0.0], p.border_soft)
        .child(
            col()
                .grow(1.0)
                .min_w(0.0)
                .gap(3.0)
                .child(
                    text("Tunnels & diagnostics")
                        .font(theme::TITLE)
                        .color(p.text),
                )
                .child(
                    text("SSH port forwards (-L / -R / -D), host reachability checks, TCP port scan, and Wake-on-LAN.")
                        .font(theme::SMALL)
                        .color(p.muted)
                        .wrap(),
                ),
        )
        .child(
            primary_button(&p, "Add forward")
                .key("tunnels-add-forward")
                .on_press(|s: &mut App| s.open_tunnel_form(None)),
        );

    let body = row()
        .key("tunnels-body")
        .w_full()
        .grow(1.0)
        .min_w(0.0)
        .min_h(0.0)
        .items_stretch()
        .child(
            col()
                .key("tunnels-main-col")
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
                        .px(20.0)
                        .py(20.0)
                        .gap(14.0)
                        .child(port_forwards_section(app, &p, true))
                        .child(diagnostics_section(app, &p, true)),
                ),
        )
        .child(el().w(1.0).h_full().fill(p.border_soft))
        .child(
            col()
                .key("tunnels-tools-col")
                .w(400.0)
                .min_w(0.0)
                .h_full()
                .min_h(0.0)
                .scroll(ScrollSpec {
                    stick_bottom: false,
                })
                .child(
                    col()
                        .w_full()
                        .px(20.0)
                        .py(20.0)
                        .gap(14.0)
                        .child(port_scan_section(app, &p, true))
                        .child(wol_section(app, &p, true)),
                ),
        );

    col()
        .key("tunnels-view")
        .w_full()
        .grow(1.0)
        .min_w(0.0)
        .min_h(0.0)
        .fill(p.bg)
        .child(header)
        .child(body)
}

pub fn view(app: &App) -> El {
    let p = app.palette();
    let list = col()
        .w_full()
        .px(16.0)
        .py(16.0)
        .gap(16.0)
        .child(port_forwards_section(app, &p, false))
        .child(diagnostics_section(app, &p, false))
        .child(
            col()
                .key("drawer-network-discovery")
                .w_full()
                .pt(12.0)
                .gap(8.0)
                .border_sides([1.0, 0.0, 0.0, 0.0], p.border_soft)
                .child(
                    row()
                        .w_full()
                        .items_center()
                        .justify_between()
                        .child(text("Network discovery").font(theme::BODY_MED).color(p.text))
                        .child(if app.netscan_hosts.is_empty() {
                            el().size(0.0, 0.0)
                        } else {
                            text(format!("{} found", app.netscan_hosts.len()))
                                .font(theme::TINY)
                                .color(p.muted)
                        }),
                )
                .child(
                    text("Scan LAN IPs with IEEE MAC OUI & default credentials.")
                        .font(theme::SMALL)
                        .color(p.muted)
                        .wrap(),
                )
                .child(
                    row()
                        .w_full()
                        .gap(8.0)
                        .child(
                            secondary_button(&p, "Network scanner")
                                .key("drawer-open-scanner")
                                .on_press(|s: &mut App| {
                                    s.drawer_open = false;
                                    s.open_scanner_tab();
                                }),
                        )
                        .child(
                            secondary_button(&p, "Defaults")
                                .key("drawer-open-creds")
                                .on_press(|s: &mut App| {
                                    s.drawer_open = false;
                                    s.open_credentials_tab();
                                }),
                        ),
                ),
        )
        .child(port_scan_section(app, &p, false))
        .child(wol_section(app, &p, false));

    col()
        .key("tunnels-drawer")
        .w_full()
        .grow(1.0)
        .min_h(0.0)
        .fill(p.surface)
        .scroll(ScrollSpec {
            stick_bottom: false,
        })
        .child(list)
}

pub fn modal(app: &App) -> El {
    let p = app.palette();
    let Some(form) = app.tunnel_form.as_ref() else {
        return el().size(0.0, 0.0);
    };
    let kind_button = |kind: crate::ui::state::TunnelKind, active: bool| {
        el().key(format!("tunnel-kind-{}", kind.label()))
            .role("button")
            .focusable(true)
            .focus_on_press()
            .cursor(Cursor::Pointer)
            .h(36.0)
            .px(12.0)
            .center()
            .radius(theme::RADIUS_SM)
            .fill(if active { p.card_hover } else { p.input })
            .hover_fill(p.card_hover)
            .on_press(move |s: &mut App| {
                if let Some(form) = s.tunnel_form.as_mut() {
                    form.kind = kind;
                }
            })
            .child(
                text(kind.label().to_lowercase())
                    .font(theme::BODY)
                    .color(if active { p.text } else { p.text_secondary }),
            )
    };
    let mut footer = row()
        .w_full()
        .px(20.0)
        .py(14.0)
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
            text("Forward profiles are saved to sessions.toml.")
                .font(theme::SMALL)
                .color(p.muted)
                .grow(1.0),
        );
    }
    footer = footer.child(
        row()
            .gap(8.0)
            .child(secondary_button(&p, "Cancel").on_press(|s: &mut App| s.tunnel_form = None))
            .child(primary_button(&p, "Save forward").on_press(|s: &mut App| s.save_tunnel())),
    );
    let panel = col()
        .key("tunnel-panel")
        .role("dialog")
        .label("Port forward")
        .w(560.0)
        .max_w_frac(0.92)
        .radius(theme::RADIUS_XL)
        .fill(p.elevated)
        .border(1.0, p.border_strong)
        .shadow(18.0, 48.0, rune::Color::BLACK.alpha(0.48))
        .on_escape(|s: &mut App, _| s.tunnel_form = None)
        .child(
            row()
                .w_full()
                .px(20.0)
                .pt(16.0)
                .pb(10.0)
                .items_center()
                .justify_between()
                .child(
                    text(if form.editing.is_some() {
                        "Edit port forward"
                    } else {
                        "New port forward"
                    })
                    .font(theme::TITLE)
                    .color(p.text),
                )
                .child(
                    icon_button(&p, &icons::CLOSE, "Close (Esc)", false)
                        .key("tunnel-close")
                        .on_press(|s: &mut App| s.tunnel_form = None),
                ),
        )
        .child(
            col()
                .w_full()
                .px(20.0)
                .pb(14.0)
                .gap(12.0)
                .child(
                    row()
                        .w_full()
                        .gap(12.0)
                        .items_start()
                        .child(
                            super::labeled_opt(
                                &p,
                                "Name",
                                field(&form.name, "postgres-staging", theme::BODY, &p)
                                    .on_edit(|s: &mut App| {
                                        &mut s.tunnel_form.as_mut().unwrap().name
                                    })
                                    .label("Forward name"),
                            )
                            .grow(1.0),
                        )
                        .child(
                            super::labeled_opt(
                                &p,
                                "Session",
                                field(&form.session, "host profile name", theme::BODY, &p)
                                    .on_edit(|s: &mut App| {
                                        &mut s.tunnel_form.as_mut().unwrap().session
                                    })
                                    .label("Session"),
                            )
                            .grow(1.0),
                        ),
                )
                .child(super::labeled_opt(
                    &p,
                    "Type",
                    row()
                        .gap(6.0)
                        .child(kind_button(
                            crate::ui::state::TunnelKind::Local,
                            form.kind == crate::ui::state::TunnelKind::Local,
                        ))
                        .child(kind_button(
                            crate::ui::state::TunnelKind::Remote,
                            form.kind == crate::ui::state::TunnelKind::Remote,
                        ))
                        .child(kind_button(
                            crate::ui::state::TunnelKind::Dynamic,
                            form.kind == crate::ui::state::TunnelKind::Dynamic,
                        )),
                ))
                .child(
                    row()
                        .w_full()
                        .gap(12.0)
                        .items_start()
                        .child(
                            super::labeled_opt(
                                &p,
                                "Bind",
                                field(&form.bind, "127.0.0.1:5433", theme::MONO_SMALL, &p)
                                    .on_edit(|s: &mut App| {
                                        &mut s.tunnel_form.as_mut().unwrap().bind
                                    })
                                    .label("Bind address"),
                            )
                            .grow(1.0),
                        )
                        .child(
                            super::labeled_opt(
                                &p,
                                "Destination",
                                field(&form.dest, "10.40.2.14:5432", theme::MONO_SMALL, &p)
                                    .on_edit(|s: &mut App| {
                                        &mut s.tunnel_form.as_mut().unwrap().dest
                                    })
                                    .label("Destination address"),
                            )
                            .grow(1.0),
                        ),
                ),
        )
        .child(footer);
    el().key("tunnel-backdrop")
        .pin(Some(0.0), Some(0.0), Some(0.0), Some(0.0))
        .fill(p.overlay)
        .center()
        .child(panel)
}
