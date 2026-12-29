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

fn line_color(p: &Palette, line: &str) -> Color {
    let trimmed = line.trim_start();
    let lowered = trimmed.to_ascii_lowercase();
    if line.starts_with("[error]") || lowered.starts_with("error") || lowered.contains("error:") {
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
    }
}

fn terminal_view<'a>(_app: &'a App, p: &'a Palette, terminal: &'a TerminalPane) -> El {
    if terminal.show_blocks {
        return blocks_view(p, terminal);
    }
    let lines = terminal.lines();
    let style = TextStyle::new(terminal.font_size.max(10) as f32, 400.0).mono();
    let mut body = col().w_full().px(16.0).py(16.0).gap(2.0);
    for (index, line) in lines.iter().enumerate() {
        if line.is_empty() {
            body = body.child(text(" ").font(style).color(p.text));
            continue;
        }
        let color = line_color(p, line);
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

fn blocks_view<'a>(p: &'a Palette, terminal: &'a TerminalPane) -> El {
    let style = TextStyle::new(terminal.font_size.max(10) as f32, 400.0).mono();
    let count = terminal.command_blocks.len();
    let selected = terminal.selected_block;
    let header = row()
        .key("blocks-header")
        .w_full()
        .px(16.0)
        .py(10.0)
        .items_center()
        .justify_between()
        .border_sides([0.0, 0.0, 1.0, 0.0], p.border_soft)
        .child(
            text(format!("Command blocks ({count})"))
                .font(theme::BODY_MED)
                .color(p.text),
        )
        .child(
            row()
                .gap(6.0)
                .center_y()
                .child(
                    el().key("blocks-prev")
                        .role("button")
                        .label("Previous command block")
                        .help("Select previous command block")
                        .focusable(true)
                        .focus_on_press()
                        .cursor(Cursor::Pointer)
                        .h(28.0)
                        .px(10.0)
                        .center_y()
                        .radius(theme::RADIUS_SM)
                        .hover_fill(p.card_hover)
                        .on_press(|s: &mut App| s.block_prev())
                        .child(text("Prev").font(theme::SMALL).color(p.text_secondary)),
                )
                .child(
                    el().key("blocks-next")
                        .role("button")
                        .label("Next command block")
                        .help("Select next command block")
                        .focusable(true)
                        .focus_on_press()
                        .cursor(Cursor::Pointer)
                        .h(28.0)
                        .px(10.0)
                        .center_y()
                        .radius(theme::RADIUS_SM)
                        .hover_fill(p.card_hover)
                        .on_press(|s: &mut App| s.block_next())
                        .child(text("Next").font(theme::SMALL).color(p.text_secondary)),
                ),
        );
    let mut list = col().w_full().grow(1.0).px(16.0).py(12.0).gap(10.0);
    if terminal.command_blocks.is_empty() {
        list = list.child(
            text("Commands sent from the command bar appear here as blocks.")
                .font(theme::BODY)
                .color(p.muted),
        );
    }
    for (index, block) in terminal.command_blocks.iter().enumerate() {
        let is_selected = selected == Some(index);
        let command_copy = block.command.clone();
        let output_copy = block.output.clone();
        let lines = block.output_lines();
        let (status_color, status_label) = match block.exit_code {
            Some(0) => (p.success, "exit 0".to_string()),
            Some(code) => (p.error, format!("exit {code}")),
            None if block.finished => (p.muted, "done".to_string()),
            None => (p.warning, "running".to_string()),
        };
        let shown = lines.len().saturating_sub(200);
        let mut output_col = col().w_full().gap(2.0).pl(12.0).pt(8.0).pb(10.0);
        if shown > 0 {
            output_col = output_col.child(
                text(format!("... {} earlier lines", shown))
                    .font(theme::SMALL)
                    .color(p.muted),
            );
        }
        if lines.is_empty() {
            output_col = output_col.child(
                text(if block.finished {
                    "(no output)"
                } else {
                    "(running)"
                })
                .font(theme::SMALL)
                .color(p.muted),
            );
        }
        for (line_index, line) in lines.iter().skip(shown).enumerate() {
            let color = line_color(p, line);
            output_col = output_col.child(
                text(if line.is_empty() { " " } else { line.as_str() })
                    .key(format!("block-{index}-line-{line_index}"))
                    .font(style)
                    .color(color)
                    .w_full(),
            );
        }
        let card = col()
            .key(format!("block-{index}"))
            .w_full()
            .radius(theme::RADIUS_MD)
            .fill(p.card)
            .border(
                if is_selected { 1.5 } else { 1.0 },
                if is_selected { p.accent } else { p.border_soft },
            )
            .on_press(move |s: &mut App| s.select_block(index))
            .child(
                row()
                    .w_full()
                    .px(12.0)
                    .h(38.0)
                    .items_center()
                    .gap(8.0)
                    .child(text("$").font(theme::MONO_MED).color(p.accent))
                    .child(
                        text(block.command.clone())
                            .key(format!("block-{index}-cmd"))
                            .font(theme::MONO_MED)
                            .color(p.text)
                            .grow(1.0)
                            .truncate(),
                    )
                    .child(text(status_label).font(theme::TINY).color(status_color))
                    .child(dot(status_color, 6.0))
                    .child(
                        icon_button(p, &icons::COPY, "Copy command", false)
                            .key(format!("block-{index}-copy-cmd"))
                            .on_press(move |s: &mut App, tx: &mut rune::Tx| {
                                tx.copy(command_copy.clone());
                                s.toast("Copied block command", ToastTone::Info);
                            }),
                    )
                    .child(
                        icon_button(p, &icons::COPY, "Copy output", false)
                            .key(format!("block-{index}-copy-out"))
                            .on_press(move |s: &mut App, tx: &mut rune::Tx| {
                                tx.copy(output_copy.clone());
                                s.toast("Copied block output", ToastTone::Info);
                            }),
                    ),
            )
            .child(el().w_full().h(1.0).fill(p.border_soft))
            .child(output_col);
        list = list.child(card);
    }
    col()
        .key("blocks-viewport")
        .w_full()
        .grow(1.0)
        .min_h(0.0)
        .child(header)
        .child(
            col()
                .w_full()
                .grow(1.0)
                .min_h(0.0)
                .scroll(ScrollSpec::stick_bottom())
                .child(list),
        )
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
            el().key("toggle-blocks")
                .role("button")
                .label("Command blocks")
                .help("Show structured command/output blocks")
                .focusable(true)
                .focus_on_press()
                .cursor(Cursor::Pointer)
                .h(36.0)
                .px(10.0)
                .center_y()
                .radius(theme::RADIUS_SM)
                .fill(if terminal.show_blocks {
                    p.card_hover
                } else {
                    Color::TRANSPARENT
                })
                .hover_fill(p.card_hover)
                .on_press(|s: &mut App| s.toggle_blocks())
                .child(
                    row()
                        .gap(6.0)
                        .center_y()
                        .child(glyph(
                            &icons::LAYERS,
                            14.0,
                            if terminal.show_blocks {
                                p.accent
                            } else {
                                p.muted
                            },
                        ))
                        .child(
                            text("Blocks")
                                .font(theme::BODY)
                                .color(if terminal.show_blocks {
                                    p.text
                                } else {
                                    p.muted
                                }),
                        ),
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
