use super::{dot, field, glyph, primary_button, secondary_button};
use crate::device_creds::{self, DefaultCredential, DeviceCategory};
use crate::netscan::DiscoveredHost;
use crate::ui::icons;
use crate::ui::state::{App, ScannerViewTab};
use crate::ui::theme::{self, Palette};
use rune::{col, el, row, text, Cursor, El, ScrollSpec};

pub fn view(app: &App) -> El {
    let p = app.palette();
    let scan_active = app.scanner_tab == ScannerViewTab::Scan;

    let subtab = |label: &str, key: &str, active: bool, target: ScannerViewTab| {
        el().key(key)
            .role("tab")
            .label(label)
            .focusable(true)
            .focus_on_press()
            .cursor(Cursor::Pointer)
            .h(34.0)
            .px(12.0)
            .center_y()
            .border_sides([0.0, 0.0, if active { 2.0 } else { 0.0 }, 0.0], p.accent)
            .hover_fill(p.card_hover)
            .on_press(move |s: &mut App| s.scanner_tab = target)
            .child(
                text(label)
                    .font(if active { theme::BODY_MED } else { theme::BODY })
                    .color(if active { p.text } else { p.muted }),
            )
    };

    let header = row()
        .w_full()
        .h(48.0)
        .px(20.0)
        .items_center()
        .justify_between()
        .fill(p.surface)
        .border_sides([0.0, 0.0, 1.0, 0.0], p.border_soft)
        .child(
            row()
                .gap(4.0)
                .items_center()
                .child(subtab(
                    "Network scan",
                    "scanner-subtab-scan",
                    scan_active,
                    ScannerViewTab::Scan,
                ))
                .child(subtab(
                    "Default credentials",
                    "scanner-subtab-creds",
                    !scan_active,
                    ScannerViewTab::Credentials,
                )),
        )
        .child(
            text(if scan_active {
                format!("{} device(s)", app.netscan_hosts.len())
            } else {
                format!("{} preset(s)", device_creds::all_credentials().len())
            })
            .font(theme::MONO_TINY)
            .color(p.muted),
        );

    let body = match app.scanner_tab {
        ScannerViewTab::Scan => scan_view(app, &p),
        ScannerViewTab::Credentials => credentials_view(app, &p),
    };

    col()
        .key("scanner-view")
        .w_full()
        .grow(1.0)
        .min_w(0.0)
        .min_h(0.0)
        .fill(p.bg)
        .child(header)
        .child(body)
}

fn scan_view(app: &App, p: &Palette) -> El {
    let controls = col()
        .w_full()
        .px(24.0)
        .py(18.0)
        .gap(10.0)
        .fill(p.surface)
        .border_sides([0.0, 0.0, 1.0, 0.0], p.border_soft)
        .child(
            row()
                .w_full()
                .gap(8.0)
                .items_end()
                .child(
                    col()
                        .grow(1.0)
                        .min_w(0.0)
                        .gap(5.0)
                        .child(
                            text("Subnet CIDR, IP range, or host")
                                .font(theme::SMALL)
                                .color(p.text_secondary),
                        )
                        .child(
                            field(
                                &app.netscan_target,
                                "192.168.1.0/24 or 10.0.0.1-50",
                                theme::MONO_SMALL,
                                p,
                            )
                            .key("netscan-target")
                            .h(34.0)
                            .on_edit(|s: &mut App| &mut s.netscan_target)
                            .on_submit(|s: &mut App, _| s.start_network_scan())
                            .label("Scan subnet or IP range"),
                        ),
                )
                .child(
                    col()
                        .w(290.0)
                        .gap(5.0)
                        .child(text("Ports").font(theme::SMALL).color(p.text_secondary))
                        .child(
                            field(
                                &app.netscan_ports,
                                "22,23,80,443,8080,8291",
                                theme::MONO_SMALL,
                                p,
                            )
                            .key("netscan-ports")
                            .h(34.0)
                            .on_edit(|s: &mut App| &mut s.netscan_ports)
                            .on_submit(|s: &mut App, _| s.start_network_scan())
                            .label("Scan ports"),
                        ),
                )
                .child(
                    secondary_button(p, "Auto")
                        .key("netscan-auto")
                        .on_press(|s: &mut App| s.detect_netscan_subnet()),
                )
                .child(
                    primary_button(
                        p,
                        if app.netscan_running {
                            "Scanning…"
                        } else {
                            "Scan network"
                        },
                    )
                    .key("netscan-start")
                    .on_press(|s: &mut App| s.start_network_scan()),
                ),
        )
        .child(
            row()
                .w_full()
                .items_center()
                .justify_between()
                .child(
                    text(format!(
                        "{} discovered · Last scan: {} · {} IEEE OUIs + ARP/DNS + SSH banner",
                        app.netscan_hosts.len(),
                        app.netscan_last,
                        crate::netscan::oui_database_len()
                    ))
                    .font(theme::TINY)
                    .color(p.muted),
                )
                .child(if let Some(err) = &app.netscan_error {
                    text(err.clone()).font(theme::TINY).color(p.error)
                } else {
                    el().size(0.0, 0.0)
                }),
        );

    let mut list = col().w_full().max_w(980.0).px(24.0).py(18.0).gap(10.0);
    if app.netscan_hosts.is_empty() {
        let (title, desc) = if app.netscan_running {
            (
                "Scanning subnet…",
                "Probing TCP ports, SSH banners, and local ARP/MAC OUI entries.",
            )
        } else {
            (
                "No devices discovered yet",
                "Enter a subnet like 192.168.1.0/24 or click Auto, then run Scan network to detect devices by MAC OUI and open ports.",
            )
        };
        list = list.child(
            col()
                .w_full()
                .py(48.0)
                .center()
                .gap(8.0)
                .child(glyph(&icons::RADAR, 28.0, p.muted))
                .child(text(title).font(theme::HEADING).color(p.text))
                .child(
                    text(desc)
                        .font(theme::BODY)
                        .color(p.muted)
                        .max_w(460.0)
                        .wrap(),
                ),
        );
    } else {
        for host in &app.netscan_hosts {
            list = list.child(host_card(app, p, host));
        }
    }

    col()
        .key("scanner-scan-body")
        .w_full()
        .grow(1.0)
        .min_w(0.0)
        .min_h(0.0)
        .child(controls)
        .child(
            col()
                .key("netscan-results")
                .w_full()
                .grow(1.0)
                .min_w(0.0)
                .min_h(0.0)
                .scroll(ScrollSpec {
                    stick_bottom: false,
                })
                .child(list),
        )
}

fn host_card(app: &App, p: &Palette, host: &DiscoveredHost) -> El {
    let selected = app.netscan_selected_ip.as_deref() == Some(host.ip.as_str());
    let creds = device_creds::suggest_for_device(
        &host.vendor,
        &format!(
            "{} {}",
            host.device_hint,
            host.hostname.as_deref().unwrap_or("")
        ),
    );
    let ip_select = host.ip.clone();
    let ip_connect = host.ip.clone();
    let connect_port = if host.open_ports.contains(&22) {
        22
    } else if host.open_ports.contains(&23) {
        23
    } else {
        22
    };
    let host_for_save = host.clone();
    let first_cred_id = creds.first().map(|c| c.id);

    let mut ports_row = row().gap(4.0).items_center();
    for port in host.open_ports.iter().take(8) {
        ports_row = ports_row.child(
            el().px(6.0)
                .py(2.0)
                .radius(4.0)
                .fill(p.input)
                .border(1.0, p.border_soft)
                .child(text(port.to_string()).font(theme::MONO_TINY).color(p.success)),
        );
    }
    if host.open_ports.is_empty() {
        ports_row = ports_row.child(text("no open ports").font(theme::TINY).color(p.muted));
    }

    let mut cred_row = row().gap(6.0).items_center();
    for cred in creds.iter().take(2) {
        let cred_id = cred.id;
        let ip = host.ip.clone();
        cred_row = cred_row.child(
            el().key(format!("host-cred-{}-{cred_id}", host.ip))
                .role("button")
                .label(format!("Try default {}", cred.display_title()))
                .help(format!(
                    "Connect as {} / {} ({}:{})",
                    cred.username,
                    cred.password_display(),
                    cred.protocol,
                    cred.port
                ))
                .focusable(true)
                .cursor(Cursor::Pointer)
                .h(24.0)
                .px(8.0)
                .center_y()
                .radius(5.0)
                .fill(p.accent.alpha(0.12))
                .border(1.0, p.accent.alpha(0.3))
                .hover_fill(p.accent.alpha(0.22))
                .on_press(move |s: &mut App| s.connect_discovered_host(&ip, connect_port, Some(cred_id)))
                .child(
                    text(format!(
                        "{}: {}/{}",
                        cred.brand,
                        cred.username,
                        cred.password_display()
                    ))
                    .font(theme::MONO_TINY)
                    .color(p.accent),
                ),
        );
    }

    let meta_parts = {
        let mac_text = host.mac.as_deref().unwrap_or("no ARP / routed");
        if host.device_hint.is_empty() {
            mac_text.to_string()
        } else {
            format!("{mac_text} · {}", host.device_hint)
        }
    };

    col()
        .key(format!("netscan-host-{}", host.ip))
        .w_full()
        .px(14.0)
        .py(12.0)
        .gap(8.0)
        .radius(theme::RADIUS_MD)
        .fill(if selected { p.card_hover } else { p.card })
        .border(
            1.0,
            if selected {
                p.accent.alpha(0.45)
            } else {
                p.border_soft
            },
        )
        .cursor(Cursor::Pointer)
        .on_press(move |s: &mut App| {
            s.netscan_selected_ip = Some(ip_select.clone());
            s.cred_target_host.replace_text(&ip_select);
        })
        .child(
            row()
                .w_full()
                .gap(10.0)
                .items_center()
                .child(dot(
                    if host.open_ports.is_empty() {
                        p.warning
                    } else {
                        p.success
                    },
                    7.0,
                ))
                .child(
                    text(host.ip.clone())
                        .font(theme::MONO_MED)
                        .color(p.text),
                )
                .child(if let Some(name) = &host.hostname {
                    text(name.clone())
                        .font(theme::SMALL)
                        .color(p.text_secondary)
                        .truncate()
                } else {
                    el().size(0.0, 0.0)
                })
                .child(
                    el().px(6.0)
                        .py(2.0)
                        .radius(4.0)
                        .fill(p.input)
                        .border(1.0, p.border_soft)
                        .child(
                            text(host.device_type.label())
                                .font(theme::TINY)
                                .color(p.text_secondary),
                        ),
                )
                .child(
                    text(host.vendor.clone())
                        .font(theme::BODY_MED)
                        .color(p.text)
                        .grow(1.0)
                        .truncate(),
                )
                .child(
                    text(
                        host.latency_ms
                            .map(|ms| format!("{ms} ms"))
                            .unwrap_or_else(|| "ARP".into()),
                    )
                    .font(theme::MONO_TINY)
                    .color(p.muted),
                )
                .child(
                    secondary_button(p, "Save host")
                        .h(28.0)
                        .px(10.0)
                        .on_press(move |s: &mut App| {
                            s.save_discovered_host_profile(&host_for_save, first_cred_id);
                        }),
                )
                .child(
                    primary_button(p, "Connect")
                        .h(28.0)
                        .px(10.0)
                        .on_press(move |s: &mut App| {
                            s.connect_discovered_host(&ip_connect, connect_port, None);
                        }),
                ),
        )
        .child(
            row()
                .w_full()
                .gap(12.0)
                .items_center()
                .justify_between()
                .child(
                    text(meta_parts)
                        .font(theme::MONO_TINY)
                        .color(p.muted)
                        .grow(1.0)
                        .truncate(),
                )
                .child(ports_row),
        )
        .child(if let Some(banner) = &host.ssh_banner {
            text(banner.clone())
                .font(theme::MONO_TINY)
                .color(p.text_secondary)
                .truncate()
        } else {
            el().size(0.0, 0.0)
        })
        .child(if creds.is_empty() {
            el().size(0.0, 0.0)
        } else {
            row()
                .w_full()
                .gap(8.0)
                .items_center()
                .child(
                    text("Default creds")
                        .font(theme::TINY)
                        .color(p.muted),
                )
                .child(cred_row)
        })
}

fn credentials_view(app: &App, p: &Palette) -> El {
    let matches = device_creds::search_credentials(&app.cred_query.text, app.cred_category);

    let mut chips = row().w_full().gap(4.0).scroll_x().items_center();
    let all_active = app.cred_category.is_none();
    chips = chips.child(category_chip(p, "All", all_active, None));
    for cat in DeviceCategory::ALL {
        chips = chips.child(category_chip(
            p,
            cat.label(),
            app.cred_category == Some(cat),
            Some(cat),
        ));
    }

    let controls = col()
        .w_full()
        .px(24.0)
        .py(18.0)
        .gap(10.0)
        .fill(p.surface)
        .border_sides([0.0, 0.0, 1.0, 0.0], p.border_soft)
        .child(
            row()
                .w_full()
                .gap(10.0)
                .items_end()
                .child(
                    col()
                        .grow(1.0)
                        .min_w(0.0)
                        .gap(5.0)
                        .child(
                            text("Filter by brand, model, type, or user")
                                .font(theme::SMALL)
                                .color(p.text_secondary),
                        )
                        .child(
                            field(
                                &app.cred_query,
                                "Search MikroTik, UniFi, Raspberry Pi, iDRAC, admin…",
                                theme::BODY,
                                p,
                            )
                            .key("cred-search")
                            .h(34.0)
                            .on_edit(|s: &mut App| &mut s.cred_query)
                            .label("Filter default credentials"),
                        ),
                )
                .child(
                    col()
                        .w(240.0)
                        .gap(5.0)
                        .child(
                            text("Target host / IP (optional)")
                                .font(theme::SMALL)
                                .color(p.text_secondary),
                        )
                        .child(
                            field(
                                &app.cred_target_host,
                                "192.168.1.1",
                                theme::MONO_SMALL,
                                p,
                            )
                            .key("cred-target-host")
                            .h(34.0)
                            .on_edit(|s: &mut App| &mut s.cred_target_host)
                            .label("Target host or IP"),
                        ),
                ),
        )
        .child(chips)
        .child(
            text("Reference factory defaults only — passwords stay in memory and are never written to sessions.toml.")
                .font(theme::TINY)
                .color(p.muted),
        );

    let mut list = col().w_full().max_w(980.0).px(24.0).py(18.0).gap(8.0);
    if matches.is_empty() {
        list = list.child(
            col()
                .w_full()
                .py(40.0)
                .center()
                .gap(6.0)
                .child(glyph(&icons::KEY, 24.0, p.muted))
                .child(text("No matching presets").font(theme::HEADING).color(p.text))
                .child(
                    text("Try another brand, model, or category filter.")
                        .font(theme::SMALL)
                        .color(p.muted),
                ),
        );
    } else {
        let target_host = app.cred_target_host.text.trim().to_string();
        for cred in matches {
            list = list.child(credential_row(p, cred, &target_host));
        }
    }

    col()
        .key("scanner-creds-body")
        .w_full()
        .grow(1.0)
        .min_w(0.0)
        .min_h(0.0)
        .child(controls)
        .child(
            col()
                .key("cred-list")
                .w_full()
                .grow(1.0)
                .min_w(0.0)
                .min_h(0.0)
                .scroll(ScrollSpec {
                    stick_bottom: false,
                })
                .child(list),
        )
}

fn category_chip(p: &Palette, label: &str, active: bool, cat: Option<DeviceCategory>) -> El {
    el().key(format!("cred-cat-{label}"))
        .role("button")
        .label(label)
        .focusable(true)
        .cursor(Cursor::Pointer)
        .h(26.0)
        .px(10.0)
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
        .on_press(move |s: &mut App| s.cred_category = cat)
        .child(
            text(label)
                .font(theme::TINY)
                .color(if active { p.accent } else { p.text_secondary }),
        )
}

fn credential_row(p: &Palette, cred: &DefaultCredential, target_host: &str) -> El {
    let cred_id = cred.id;
    let host_owned = target_host.to_string();
    let host_for_profile = target_host.to_string();
    let host_for_quick = target_host.to_string();
    let has_host = !target_host.is_empty();

    col()
        .key(format!("cred-row-{cred_id}"))
        .w_full()
        .px(14.0)
        .py(11.0)
        .gap(5.0)
        .radius(theme::RADIUS_MD)
        .fill(p.card)
        .border(1.0, p.border_soft)
        .child(
            row()
                .w_full()
                .gap(10.0)
                .items_center()
                .child(
                    col()
                        .grow(1.0)
                        .min_w(0.0)
                        .gap(2.0)
                        .child(
                            row()
                                .gap(8.0)
                                .items_center()
                                .child(
                                    text(cred.display_title())
                                        .font(theme::BODY_MED)
                                        .color(p.text)
                                        .truncate(),
                                )
                                .child(
                                    el().px(6.0)
                                        .py(1.0)
                                        .radius(4.0)
                                        .fill(p.input)
                                        .border(1.0, p.border_soft)
                                        .child(
                                            text(cred.category.label())
                                                .font(theme::TINY)
                                                .color(p.text_secondary),
                                        ),
                                )
                                .child(
                                    text(format!("{}:{}", cred.protocol, cred.port))
                                        .font(theme::MONO_TINY)
                                        .color(p.muted),
                                ),
                        )
                        .child(
                            row()
                                .gap(12.0)
                                .items_center()
                                .child(
                                    text(format!(
                                        "user: {}  ·  pass: {}",
                                        cred.username,
                                        cred.password_display()
                                    ))
                                    .font(theme::MONO_TINY)
                                    .color(p.accent),
                                )
                                .child(
                                    text(cred.notes)
                                        .font(theme::TINY)
                                        .color(p.muted)
                                        .grow(1.0)
                                        .truncate(),
                                ),
                        ),
                )
                .child(
                    row()
                        .gap(6.0)
                        .items_center()
                        .child(if has_host {
                            primary_button(p, "Connect")
                                .h(28.0)
                                .px(10.0)
                                .on_press(move |s: &mut App| {
                                    s.connect_with_credential(cred_id, &host_owned);
                                })
                        } else {
                            el().size(0.0, 0.0)
                        })
                        .child(
                            secondary_button(p, "Quick")
                                .h(28.0)
                                .px(10.0)
                                .on_press(move |s: &mut App| {
                                    let opt = (!host_for_quick.is_empty())
                                        .then_some(host_for_quick.as_str());
                                    s.open_quick_connect_with_credential(cred_id, opt);
                                }),
                        )
                        .child(
                            secondary_button(p, "New profile")
                                .h(28.0)
                                .px(10.0)
                                .on_press(move |s: &mut App| {
                                    let opt = (!host_for_profile.is_empty())
                                        .then_some(host_for_profile.as_str());
                                    s.open_profile_with_credential(cred_id, opt);
                                }),
                        ),
                ),
        )
}
