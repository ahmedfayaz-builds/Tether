pub mod command_palette;
pub mod editor_modal;
pub mod keygen_view;
pub mod profile_modal;
pub mod scanner_view;
pub mod settings_view;
pub mod sftp_drawer;
pub mod sidebar;
pub mod tab_bar;
pub mod terminal_pane;
pub mod tunnels_drawer;

use crate::ui::icons;
use crate::ui::state::{App, PaletteAction, Protocol, TabKind};
use crate::ui::theme::{self, Palette};
use rune::tok::motion;
use rune::{col, el, icon, row, text, text_input, Align, Color, Cursor, El, Icon, TextStyle};

pub fn glyph(name: &'static Icon, size: f32, color: Color) -> El {
    icon(name, size).color(color)
}

pub fn kbd(p: &Palette, label: &str) -> El {
    el().h(22.0)
        .px(6.0)
        .center()
        .radius(5.0)
        .fill(p.input)
        .border(1.0, p.border)
        .child(text(label).font(theme::MONO_TINY).color(p.muted))
}

pub fn dot(color: Color, size: f32) -> El {
    el().size(size, size).radius(size / 2.0).fill(color)
}

pub fn protocol_color(p: &Palette, protocol: Protocol) -> Color {
    match protocol {
        Protocol::Ssh => p.accent,
        Protocol::Sftp => p.blue,
        Protocol::Serial => p.orange,
        Protocol::Local => p.accent,
        Protocol::Telnet => p.success,
        Protocol::Scanner => p.blue,
        Protocol::Tunnels => p.accent,
        Protocol::Keys => p.purple,
        Protocol::Settings => p.muted,
    }
}

pub fn status_color(p: &Palette, status: crate::ui::state::Status) -> Color {
    match status {
        crate::ui::state::Status::Connected => p.success,
        crate::ui::state::Status::Connecting => p.warning,
        crate::ui::state::Status::Idle => p.muted,
        crate::ui::state::Status::Error => p.error,
    }
}

pub fn protocol_tile(p: &Palette, protocol: Protocol, size: f32, _radius: f32) -> El {
    el().size(size, size)
        .center()
        .child(glyph(protocol.icon(), (size * 0.68).round(), p.muted))
}

pub fn icon_button(p: &Palette, name: &'static Icon, help: &str, active: bool) -> El {
    let ink = if active { p.text } else { p.muted };
    el().role("button")
        .label(help)
        .help(help)
        .focusable(true)
        .focus_on_press()
        .press_on_return()
        .focus_fill(p.card_hover)
        .cursor(Cursor::Pointer)
        .size(32.0, 32.0)
        .center()
        .radius(theme::RADIUS_SM)
        .fill(Color::TRANSPARENT)
        .hover_fill(p.card_hover)
        .press_fill(p.border)
        .child(glyph(name, 16.0, ink))
}

pub fn primary_button(p: &Palette, label: &str) -> El {
    el().role("button")
        .focusable(true)
        .focus_on_press()
        .press_on_return()
        .cursor(Cursor::Pointer)
        .h(34.0)
        .px(14.0)
        .center()
        .radius(theme::RADIUS_SM)
        .fill(p.accent)
        .hover_fill(p.accent_hover)
        .press_fill(p.accent)
        .child(text(label).font(theme::UI_MED).color(p.accent_ink))
}

pub fn secondary_button(p: &Palette, label: &str) -> El {
    el().role("button")
        .focusable(true)
        .focus_on_press()
        .press_on_return()
        .cursor(Cursor::Pointer)
        .h(34.0)
        .px(13.0)
        .center()
        .radius(theme::RADIUS_SM)
        .fill(p.card)
        .border(1.0, p.border)
        .hover_fill(p.card_hover)
        .press_fill(p.border)
        .child(text(label).font(theme::BODY_MED).color(p.text))
}

pub fn ghost_button(p: &Palette, label: &str) -> El {
    el().role("button")
        .focusable(true)
        .focus_on_press()
        .press_on_return()
        .cursor(Cursor::Pointer)
        .h(32.0)
        .px(10.0)
        .center()
        .radius(theme::RADIUS_SM)
        .fill(Color::TRANSPARENT)
        .hover_fill(p.card_hover)
        .press_fill(p.border)
        .child(text(label).font(theme::BODY_MED).color(p.text_secondary))
}

pub fn pill(_p: &Palette, label: impl Into<String>, color: Color) -> El {
    let label = label.into();
    text(label).font(theme::MONO_TINY).color(color)
}

pub fn switch(p: &Palette, on: bool) -> El {
    let knob = el()
        .size(14.0, 14.0)
        .radius(7.0)
        .fill(Color::WHITE)
        .absolute(if on { 16.0 } else { 2.0 }, 2.0)
        .motion(motion::SNAPPY);
    el().role("switch")
        .focusable(true)
        .press_on_return()
        .cursor(Cursor::Pointer)
        .size(32.0, 18.0)
        .radius(9.0)
        .fill(if on { p.accent } else { p.border_strong })
        .child(knob)
}

pub fn field(edit: &rune::TextEdit, placeholder: &str, style: TextStyle, p: &Palette) -> El {
    text_input(edit, style)
        .single_line()
        .align_y(Align::Center)
        .placeholder(placeholder, p.muted)
        .color(p.text)
        .w_full()
        .h(36.0)
        .px(11.0)
        .radius(theme::RADIUS_SM)
        .fill(p.input)
        .border(1.0, p.border)
        .focus_border(p.accent)
}

pub fn input_with_icon(
    p: &Palette,
    name: &'static Icon,
    edit: &rune::TextEdit,
    placeholder: &str,
) -> El {
    row()
        .w_full()
        .h(36.0)
        .items_center()
        .gap(8.0)
        .px(10.0)
        .radius(theme::RADIUS_SM)
        .fill(p.input)
        .border(1.0, p.border)
        .child(glyph(name, 15.0, p.muted))
        .child(
            text_input(edit, theme::BODY)
                .key("input-field")
                .single_line()
                .align_y(Align::Center)
                .placeholder(placeholder, p.muted)
                .color(p.text)
                .grow(1.0)
                .min_w(0.0)
                .h(32.0)
                .border(0.0, Color::TRANSPARENT)
                .fill(Color::TRANSPARENT)
                .px(0.0),
        )
}

pub fn divider(p: &Palette) -> El {
    el().w_full().h(1.0).fill(p.border_soft)
}

pub fn labeled_row<'a>(p: &'a Palette, label: &str, control: El) -> El {
    col()
        .min_w(0.0)
        .gap(6.0)
        .items_stretch()
        .child(text(label).font(theme::SMALL).color(p.text_secondary))
        .child(control)
}

pub fn labeled_opt<'a>(p: &'a Palette, label: &str, control: El) -> El {
    labeled_row(p, label, control).w_full()
}

pub fn card(p: &Palette) -> El {
    col()
        .w_full()
        .radius(theme::RADIUS_LG)
        .fill(p.card)
        .border(1.0, p.border_soft)
}

pub fn view(app: &App) -> El {
    let p = app.palette();

    let mut root = col()
        .key("app-root")
        .w_full()
        .h_full()
        .fill(p.bg)
        .min_h(0.0)
        .child(tab_bar::view(app))
        .child(
            row()
                .key("app-body")
                .w_full()
                .grow(1.0)
                .min_h(0.0)
                .items_stretch()
                .child(sidebar_pane(app))
                .child(
                    col()
                        .key("app-main-col")
                        .grow(1.0)
                        .min_w(0.0)
                        .min_h(0.0)
                        .items_stretch()
                        .child(main_workspace(app)),
                )
                .child(drawer_pane(app)),
        )
        .child(footer_bar(app));

    if app.palette_open {
        root = root.child(command_palette::view(app));
    }
    if app.profile.is_some()
        || app.quick_connect.is_some()
        || app.password_prompt.is_some()
        || app.keyboard_prompt.is_some()
        || app.pending_close.is_some()
        || app.workflow_prompt.is_some()
    {
        root = root.child(profile_modal::view(app));
    }
    if app.tunnel_form.is_some() {
        root = root.child(tunnels_drawer::modal(app));
    }
    if app.editor.is_some() {
        root = root.child(editor_modal::view(app));
    }
    if let Some(toast) = &app.toast {
        root = root.child(toast_view(app, toast));
    }
    root
}

fn sidebar_pane<'a>(app: &'a App) -> El {
    if !app.sidebar_open {
        return el().key("sidebar-closed").hidden(true);
    }
    let p = app.palette();
    row()
        .key("sidebar-wrap")
        .h_full()
        .items_stretch()
        .child(sidebar::view(app))
        .child(el().w(1.0).h_full().fill(p.border_soft))
}

fn drawer_pane<'a>(app: &'a App) -> El {
    if !app.drawer_open {
        return el().key("drawer-closed").hidden(true);
    }
    drawer_frame(app)
}

fn main_workspace<'a>(app: &'a App) -> El {
    let p = app.palette();
    let Some(tab) = app.active_tab() else {
        let has_hosts = !app.sessions.is_empty();
        return col()
            .key("welcome")
            .w_full()
            .h_full()
            .padding(48.0)
            .justify_center()
            .fill(p.bg)
            .child(
                col()
                    .w_full()
                    .max_w(420.0)
                    .gap(12.0)
                    .child(
                        text(if has_hosts {
                            "Pick a host"
                        } else {
                            "No hosts yet"
                        })
                        .font(theme::TITLE)
                        .color(p.text),
                    )
                    .child(
                        text(if has_hosts {
                            "Choose a saved host from the sidebar to open a terminal session."
                        } else {
                            "Add a host to open a terminal session, or connect once with a quick SSH target."
                        })
                        .font(theme::BODY)
                        .color(p.muted)
                        .wrap(),
                    )
                    .child(el().h(8.0))
                    .child(
                        row()
                            .gap(8.0)
                            .child(
                                primary_button(&p, "New host")
                                    .key("welcome-new-host")
                                    .on_press(|s: &mut App| s.open_new_profile()),
                            )
                            .child(
                                secondary_button(&p, "Quick connect")
                                    .key("welcome-quick-connect")
                                    .on_press(|s: &mut App| {
                                        s.quick_connect =
                                            Some(crate::ui::state::QuickConnectForm::new());
                                    }),
                            ),
                    )
                    .child(
                        el()
                            .key("welcome-sftp")
                            .role("button")
                            .label("Browse local files")
                            .focusable(true)
                            .focus_on_press()
                            .cursor(Cursor::Pointer)
                            .w_fit()
                            .pt(4.0)
                            .on_press(|s: &mut App| s.open_sftp_tab())
                            .child(
                                text("Browse local files")
                                    .font(theme::SMALL)
                                    .color(p.muted),
                            ),
                    ),
            );
    };
    match tab.kind {
        TabKind::Terminal => terminal_pane::view(app),
        TabKind::Sftp => sftp_drawer::center_view(app),
        TabKind::Scanner => scanner_view::view(app),
        TabKind::Tunnels => tunnels_drawer::center_view(app),
        TabKind::Keys => keygen_view::view(app),
        TabKind::Settings => settings_view::view(app),
    }
}

fn drawer_frame<'a>(app: &'a App) -> El {
    let p = app.palette();
    let sftp_active = app.drawer_tab == crate::ui::state::DrawerTab::Sftp;
    let tab_button =
        |label: &str, name: &'static Icon, active: bool, tab: crate::ui::state::DrawerTab| {
            el().key(format!("drawer-tab-{label}"))
                .role("tab")
                .focusable(true)
                .focus_on_press()
                .cursor(Cursor::Pointer)
                .h(32.0)
                .px(8.0)
                .center_y()
                .radius(theme::RADIUS_SM)
                .fill(Color::TRANSPARENT)
                .hover_fill(p.card_hover)
                .on_press(move |s: &mut App| s.drawer_tab = tab)
                .child(
                    row()
                        .gap(8.0)
                        .center_y()
                        .child(glyph(name, 14.0, if active { p.text } else { p.muted }))
                        .child(text(label).font(theme::BODY).color(if active {
                            p.text
                        } else {
                            p.muted
                        })),
                )
        };
    let header = row()
        .w_full()
        .h(48.0)
        .px(12.0)
        .items_center()
        .justify_between()
        .border_sides([0.0, 0.0, 1.0, 0.0], p.border_soft)
        .child(
            row()
                .gap(2.0)
                .center_y()
                .child(tab_button(
                    "SFTP",
                    &icons::FOLDER,
                    sftp_active,
                    crate::ui::state::DrawerTab::Sftp,
                ))
                .child(tab_button(
                    "Tunnels & diagnostics",
                    &icons::TUNNEL,
                    !sftp_active,
                    crate::ui::state::DrawerTab::Tunnels,
                )),
        )
        .child(
            icon_button(&p, &icons::CLOSE, "Close drawer", false)
                .on_press(|s: &mut App| s.drawer_open = false),
        );

    let body = match app.drawer_tab {
        crate::ui::state::DrawerTab::Sftp => sftp_drawer::drawer_view(app),
        crate::ui::state::DrawerTab::Tunnels => tunnels_drawer::view(app),
    };

    col()
        .key("drawer")
        .w(theme::DRAWER_W)
        .h_full()
        .min_h(0.0)
        .fill(p.surface)
        .border_sides([0.0, 0.0, 0.0, 1.0], p.border_soft)
        .child(header)
        .child(body)
}

fn toast_view<'a>(app: &'a App, toast: &'a crate::ui::state::Toast) -> El {
    let p = app.palette();
    let (tone_color, icon_name) = match toast.tone {
        crate::ui::state::ToastTone::Info => (p.accent, &icons::ACTIVITY),
        crate::ui::state::ToastTone::Success => (p.success, &icons::CHECK),
        crate::ui::state::ToastTone::Error => (p.error, &icons::ALERT),
    };
    el().key("toast")
        .pin(None, None, Some(22.0), Some(42.0))
        .child(
            row()
                .w_fit()
                .max_w(420.0)
                .px(14.0)
                .py(10.0)
                .gap(10.0)
                .center_y()
                .radius(theme::RADIUS_MD)
                .fill(p.elevated)
                .border(1.0, p.border_strong)
                .shadow(10.0, 26.0, Color::BLACK.alpha(0.35))
                .child(glyph(icon_name, 15.0, tone_color))
                .child(
                    text(toast.message.clone())
                        .font(theme::BODY_MED)
                        .color(p.text)
                        .truncate(),
                ),
        )
}

fn footer_bar<'a>(app: &'a App) -> El {
    let p = app.palette();
    row()
        .key("footer-bar")
        .w_full()
        .h(theme::STATUS_H)
        .px(12.0)
        .items_center()
        .justify_between()
        .fill(p.sidebar)
        .border_sides([1.0, 0.0, 0.0, 0.0], p.border_soft)
        .child(
            text(format!(
                "Tether {} · {} host(s) · {} tab(s)",
                env!("CARGO_PKG_VERSION"),
                app.sessions.len(),
                app.tabs.len()
            ))
            .font(theme::TINY)
            .color(p.muted),
        )
        .child(
            row()
                .gap(6.0)
                .center_y()
                .child(
                    el().key("footer-kofi")
                        .role("link")
                        .label("Support on Ko-fi")
                        .help("Support on Ko-fi (ko-fi.com/F7J22B3NTP)")
                        .focusable(true)
                        .focus_on_press()
                        .press_on_return()
                        .cursor(Cursor::Pointer)
                        .size(24.0, 22.0)
                        .radius(4.0)
                        .center()
                        .hover_fill(p.card_hover)
                        .on_press(|s: &mut App| {
                            s.open_external_url("https://ko-fi.com/F7J22B3NTP")
                        })
                        .child(glyph(&icons::KOFI, 14.0, Color::srgb(0xFF5E5B))),
                )
                .child(
                    el().key("footer-link")
                        .role("link")
                        .label("ahmedfayaz.com")
                        .help("Open https://ahmedfayaz.com")
                        .focusable(true)
                        .focus_on_press()
                        .press_on_return()
                        .cursor(Cursor::Pointer)
                        .h(22.0)
                        .px(6.0)
                        .radius(4.0)
                        .center_y()
                        .hover_fill(p.card_hover)
                        .on_press(|s: &mut App| s.open_external_url("https://ahmedfayaz.com"))
                        .child(
                            row()
                                .gap(5.0)
                                .center_y()
                                .child(
                                    text("ahmedfayaz.com")
                                        .font(theme::TINY)
                                        .color(p.text_secondary),
                                )
                                .child(glyph(&icons::EXTERNAL_LINK, 11.0, p.muted)),
                        ),
                ),
        )
}

pub fn empty_state<'a>(app: &'a App, title: &str, body: &str, icon_name: &'static Icon) -> El {
    let p = app.palette();
    col()
        .w_full()
        .grow(1.0)
        .center()
        .gap(10.0)
        .padding(24.0)
        .child(glyph(icon_name, 28.0, p.muted))
        .child(text(title).font(theme::HEADING).color(p.text))
        .child(text(body).font(theme::BODY).color(p.muted).wrap())
}

pub fn palette_action_button(p: &Palette, label: &str, action: PaletteAction) -> El {
    secondary_button(p, label).on_press(move |s: &mut App| s.run_palette(action.clone()))
}
