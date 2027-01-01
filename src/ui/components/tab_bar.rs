use super::{dot, glyph, icon_button, kbd, protocol_tile, status_color};
use crate::ui::icons;
use crate::ui::state::{App, QuickConnectForm, TabKind};
use crate::ui::theme::{self};
use rune::{el, row, text, Color, Cursor, El};

pub fn view(app: &App) -> El {
    let p = app.palette();

    let mark = el()
        .key("tether-logo-badge")
        .size(24.0, 24.0)
        .radius(6.0)
        .center()
        .fill(p.accent.alpha(0.14))
        .border(1.0, p.accent.alpha(0.32))
        .child(glyph(&icons::TETHER_LOGO, 16.0, p.accent));
    let wordmark = row()
        .gap(8.0)
        .center_y()
        .child(mark)
        .child(text("Tether").font(theme::HEADING).color(p.text));

    let sidebar_btn = icon_button(
        &p,
        &icons::PANEL_LEFT,
        if app.sidebar_open {
            "Hide sidebar (Ctrl B)"
        } else {
            "Show sidebar (Ctrl B)"
        },
        app.sidebar_open,
    )
    .key("toggle-sidebar")
    .on_press(|s: &mut App| s.sidebar_open = !s.sidebar_open);

    let mut tabs = row()
        .key("tabs-row")
        .h(theme::TAB_H)
        .gap(4.0)
        .items_center()
        .scroll_x()
        .grow(1.0)
        .min_w(0.0);
    for (index, tab) in app.tabs.iter().enumerate() {
        let active = index == app.active_tab;
        let title_color = if active { p.text } else { p.text_secondary };
        let chip = row()
            .h(theme::TAB_H)
            .px(8.0)
            .gap(8.0)
            .center_y()
            .radius(theme::RADIUS_SM)
            .fill(if active {
                p.card_hover
            } else {
                Color::TRANSPARENT
            })
            .hover_fill(p.card_hover)
            .cursor(Cursor::Pointer)
            .on_press(move |s: &mut App| s.select_tab(index))
            .child(protocol_tile(&p, tab.protocol, 20.0, 0.0))
            .child(
                text(tab.title.clone())
                    .font(theme::BODY)
                    .color(title_color)
                    .truncate(),
            )
            .child(dot(status_color(&p, tab.status), 6.0))
            .child(
                el().role("button")
                    .label("Close tab")
                    .focusable(true)
                    .cursor(Cursor::Pointer)
                    .size(18.0, 18.0)
                    .center()
                    .radius(4.0)
                    .fill(Color::TRANSPARENT)
                    .hover_fill(p.border)
                    .on_press(move |s: &mut App| s.request_close_tab(index))
                    .child(glyph(&icons::CLOSE, 11.0, p.muted)),
            );
        tabs = tabs.child(el().key(format!("tab-{index}")).child(chip));
    }

    let add_btn = icon_button(&p, &icons::PLUS, "Quick connect", false)
        .key("quick-connect")
        .on_press(|s: &mut App| s.quick_connect = Some(QuickConnectForm::new()));

    let command_btn = el()
        .key("command-palette")
        .role("button")
        .label("Open command palette")
        .help("Command palette (Ctrl K)")
        .focusable(true)
        .focus_on_press()
        .press_on_return()
        .cursor(Cursor::Pointer)
        .h(32.0)
        .px(8.0)
        .center_y()
        .radius(theme::RADIUS_SM)
        .fill(Color::TRANSPARENT)
        .hover_fill(p.card_hover)
        .on_press(|s: &mut App, tx: &mut rune::Tx| {
            s.open_palette();
            tx.focus("palette-input", true);
        })
        .child(
            row()
                .gap(8.0)
                .center_y()
                .child(glyph(&icons::SEARCH, 15.0, p.muted))
                .child(text("Search").font(theme::BODY).color(p.muted))
                .child(kbd(&p, "Ctrl K")),
        );

    let settings_active = app
        .active_tab()
        .map(|tab| tab.kind == TabKind::Settings)
        .unwrap_or(false);
    let settings_btn = icon_button(&p, &icons::SLIDERS, "Settings", settings_active)
        .key("open-settings")
        .on_press(|s: &mut App| s.open_settings_tab());

    row()
        .key("top-bar")
        .w_full()
        .h(theme::TOP_BAR_H)
        .px(12.0)
        .gap(8.0)
        .items_center()
        .fill(p.sidebar)
        .border_sides([0.0, 0.0, 1.0, 0.0], p.border_soft)
        .child(wordmark)
        .child(sidebar_btn)
        .child(tabs)
        .child(
            row()
                .gap(4.0)
                .center_y()
                .child(add_btn)
                .child(command_btn)
                .child(settings_btn),
        )
}
