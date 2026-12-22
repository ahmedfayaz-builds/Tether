use super::{dot, glyph, icon_button, primary_button, protocol_tile, status_color};
use crate::ui::icons;
use crate::ui::state::{App, Protocol, SplitDir, TerminalPane, ToastTone};
use crate::ui::theme::{self, Palette};
use rune::tok::TextStyle;
use rune::{col, el, row, text, text_input, Align, Color, Cursor, El, ScrollSpec};

pub fn view(app: &App) -> El {
    let p = app.palette();
    let Some(tab) = app.active_tab() else {
        return super::empty_state(
            app,
            "No session open",
            "Connect to a host to start a terminal session.",
            &icons::TERMINAL,
        );
    };
    let Some(terminal) = tab.active_pane_ref() else {
        return super::empty_state(
            app,
            "No terminal",
            "This tab has no terminal pane.",
            &icons::TERMINAL,
        );
    };
    let tab_index = app.active_tab;
    let broadcast = app.broadcast;
    let is_split = matches!(tab.layout, Some(crate::ui::state::PaneNode::Split { .. }));
    let body = match tab.layout.as_ref() {
        Some(node) => render_node(app, &p, tab_index, tab, node, is_split),
        None => col().w_full().grow(1.0),
    };

    col()
        .key("terminal-pane")
        .w_full()
        .grow(1.0)
        .min_w(0.0)
        .min_h(0.0)
        .fill(p.bg)
        .child(body)
        .child(quick_bar(app, &p, terminal, broadcast))
}

fn render_node<'a>(
    app: &'a App,
    p: &'a Palette,
    tab_index: usize,
    tab: &'a crate::ui::state::UiTab,
    node: &crate::ui::state::PaneNode,
    compact: bool,
) -> El {
    match node {
        crate::ui::state::PaneNode::Leaf(pane_id) => {
            let Some(pane) = tab.pane(*pane_id) else {
                return el().key(format!("missing-pane-{pane_id}"));
            };
            col()
                .key(format!("pane-col-{pane_id}"))
                .grow(1.0)
                .min_w(0.0)
                .h_full()
                .min_h(0.0)
                .items_stretch()
                .child(pane_header(app, p, tab_index, tab, pane, compact))
                .child(terminal_view(app, p, pane))
        }
        crate::ui::state::PaneNode::Split { dir, first, second } => {
            let first_id = first.first_id();
            match dir {
                SplitDir::Vertical => row()
                    .key(format!("split-vertical-{first_id}"))
                    .w_full()
                    .grow(1.0)
                    .min_w(0.0)
                    .min_h(0.0)
                    .items_stretch()
                    .child(render_node(app, p, tab_index, tab, first, true))
                    .child(el().w(1.0).h_full().fill(p.border_soft))
                    .child(render_node(app, p, tab_index, tab, second, true)),
                SplitDir::Horizontal => col()
                    .key(format!("split-horizontal-{first_id}"))
                    .w_full()
                    .grow(1.0)
                    .min_w(0.0)
                    .min_h(0.0)
                    .items_stretch()
                    .child(render_node(app, p, tab_index, tab, first, true))
                    .child(el().w_full().h(1.0).fill(p.border_soft))
                    .child(render_node(app, p, tab_index, tab, second, true)),
            }
        }
    }
}

fn pane_header<'a>(
    _app: &'a App,
    p: &'a Palette,
    tab_index: usize,
    tab: &'a crate::ui::state::UiTab,
    terminal: &'a TerminalPane,
    compact: bool,
) -> El {
    let pane = terminal.pane_id;
    let active_pane = tab.active_pane == pane;
    row()
        .key(format!("pane-header-{pane}"))
        .w_full()
        .h(if compact { 40.0 } else { 48.0 })
        .px(14.0)
        .items_center()
        .justify_between()
        .fill(p.bg)
        .border_sides(
            [0.0, 0.0, 1.0, 0.0],
            if active_pane && compact {
                p.border_strong
            } else {
                p.border_soft
            },
        )
        .on_press(move |s: &mut App| s.select_pane(tab_index, pane))
        .child(
            row()
                .gap(8.0)
                .center_y()
                .min_w(0.0)
                .shrink()
                .child(protocol_tile(p, tab.protocol, 22.0, 0.0))
                .child(
                    text(tab.title.clone())
                        .font(theme::BODY_MED)
                        .color(p.text)
                        .truncate(),
                )
                .child(dot(status_color(p, tab.status), 6.0))
                .child(
                    text(terminal_host_line(terminal))
                        .font(theme::SMALL)
                        .color(p.muted)
                        .truncate(),
                ),
        )
        .child(
            row()
                .gap(2.0)
                .center_y()
                .child({
                    let copy_text = terminal.vt.all_text();
                    icon_button(p, &icons::COPY, "Copy terminal output", false)
                        .key(format!("pane-copy-{pane}"))
                        .on_press(move |s: &mut App, tx: &mut rune::Tx| {
                            tx.copy(copy_text.clone());
                            s.toast("Copied terminal output", ToastTone::Info);
                        })
                })
                .child(
                    icon_button(p, &icons::REFRESH, "Reconnect session", false)
                        .key(format!("pane-reconnect-{pane}"))
                        .on_press(move |s: &mut App| s.reconnect_pane(tab_index, pane)),
                )
                .child(
                    icon_button(p, &icons::SPLIT_VERTICAL, "Split pane right", false)
                        .key(format!("pane-split-v-{pane}"))
                        .on_press(move |s: &mut App| {
                            s.split_pane(tab_index, pane, SplitDir::Vertical)
                        }),
                )
                .child(
                    icon_button(p, &icons::SPLIT_HORIZONTAL, "Split pane down", false)
                        .key(format!("pane-split-h-{pane}"))
                        .on_press(move |s: &mut App| {
                            s.split_pane(tab_index, pane, SplitDir::Horizontal)
                        }),
                )
                .child(
                    icon_button(p, &icons::CLOSE, "Close pane", false)
                        .key(format!("pane-close-{pane}"))
                        .on_press(move |s: &mut App| s.close_pane(tab_index, pane)),
                ),
        )
}
fn terminal_host_line(terminal: &TerminalPane) -> String {
    if terminal.protocol == Protocol::Serial {
        terminal.host.clone()
    } else if terminal.user.is_empty() {
        format!("{} · {}×{}", terminal.host, terminal.cols, terminal.rows)
    } else {
        format!(
            "{}@{} · {}×{}",
            terminal.user, terminal.host, terminal.cols, terminal.rows
        )
    }
}

fn terminal_view<'a>(_app: &'a App, p: &'a Palette, terminal: &'a TerminalPane) -> El {
    let lines = terminal.lines();
    let style = TextStyle::new(terminal.font_size.max(10) as f32, 400.0).mono();
    let mut body = col().w_full().px(16.0).py(16.0).gap(2.0);
    for (index, line) in lines.iter().enumerate() {
        if line.is_empty() {
            body = body.child(text(" ").font(style).color(p.text));
            continue;
        }
        let trimmed = line.trim_start();
        let lowered = trimmed.to_ascii_lowercase();
        let color = if line.starts_with("[error]")
            || lowered.starts_with("error")
            || lowered.contains("error:")
        {
            p.error
        } else if line.starts_with("[disconnected]") || line.starts_with("Connecting to") {
            p.muted
        } else if line.starts_with("Opening ") || trimmed.starts_with('$') {
            p.accent
        } else if lowered.starts_with("warn") || lowered.starts_with("warning") {
            p.warning
        } else if lowered.starts_with("ok") || lowered.starts_with("success") {
            p.success
        } else if trimmed.starts_with('#') || trimmed.starts_with("//") {
            p.muted
        } else if trimmed.starts_with('+') && !trimmed.starts_with("++") {
            p.success
        } else if trimmed.starts_with('-') && !trimmed.starts_with("--") {
            p.error
        } else {
            p.text
        };
        body = body.child(
            text(line.clone())
                .key(format!("term-line-{index}"))
                .font(style)
                .color(color)
                .w_full(),
        );
    }
    col()
        .key("terminal-viewport")
        .w_full()
        .grow(1.0)
        .min_h(0.0)
        .scroll(ScrollSpec::stick_bottom())
        .child(body)
}

fn quick_bar<'a>(app: &'a App, p: &'a Palette, terminal: &'a TerminalPane, broadcast: bool) -> El {
    let prompt = if terminal.protocol == Protocol::Serial {
        "›"
    } else {
        "$"
    };
    row()
        .key("quick-bar")
        .w_full()
        .h(56.0)
        .px(16.0)
        .items_center()
        .gap(8.0)
        .fill(p.bg)
        .border_sides([1.0, 0.0, 0.0, 0.0], p.border_soft)
        .child(
            row()
                .grow(1.0)
                .min_w(0.0)
                .h(36.0)
                .px(12.0)
                .gap(8.0)
                .center_y()
                .radius(theme::RADIUS_MD)
                .fill(p.input)
                .border(1.0, p.border)
                .child(text(prompt).font(theme::MONO_MED).color(p.accent))
                .child(
                    text_input(&app.quick_cmd, theme::MONO)
                        .key("quick-cmd")
                        .single_line()
                        .align_y(Align::Center)
                        .placeholder(
                            if broadcast {
                                "Broadcast command to all sessions"
                            } else {
                                "Type a command and press Enter"
                            },
                            p.muted,
                        )
                        .color(p.text)
                        .grow(1.0)
                        .min_w(0.0)
                        .h(32.0)
                        .px(0.0)
                        .border(0.0, Color::TRANSPARENT)
                        .fill(Color::TRANSPARENT)
                        .on_edit(|s: &mut App| &mut s.quick_cmd)
                        .on_input_key(|s: &mut App, ev, _| s.handle_history_key(ev))
                        .on_submit(|s: &mut App, _| s.submit_command())
                        .label("Terminal command input"),
                )
                .child(
                    text(terminal.status.clone())
                        .font(theme::TINY)
                        .color(if terminal.error.is_some() {
                            p.error
                        } else if terminal.connected {
                            p.success
                        } else {
                            p.muted
                        })
                        .truncate(),
                ),
        )
        .child(
            el().key("toggle-broadcast")
                .role("button")
                .label("Broadcast input")
                .help("Send commands to every connected session")
                .focusable(true)
                .focus_on_press()
                .cursor(Cursor::Pointer)
                .h(36.0)
                .px(10.0)
                .center_y()
                .radius(theme::RADIUS_SM)
                .fill(if broadcast {
                    p.card_hover
                } else {
                    Color::TRANSPARENT
                })
                .hover_fill(p.card_hover)
                .on_press(|s: &mut App| s.toggle_broadcast())
                .child(
                    row()
                        .gap(6.0)
                        .center_y()
                        .child(glyph(
                            &icons::ACTIVITY,
                            14.0,
                            if broadcast { p.accent } else { p.muted },
                        ))
                        .child(text("Broadcast").font(theme::BODY).color(if broadcast {
                            p.text
                        } else {
                            p.muted
                        })),
                ),
        )
        .child(primary_button(p, "Send").on_press(|s: &mut App| s.submit_command()))
}
