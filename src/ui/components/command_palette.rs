use super::{glyph, kbd};
use crate::ui::icons;
use crate::ui::state::App;
use crate::ui::theme::{self};
use rune::{col, el, row, text, text_input, Align, Color, Cursor, El, ScrollSpec};

/// Most results the palette draws; keyboard selection stays within these.
pub const PALETTE_MAX_RESULTS: usize = 48;

pub fn view(app: &App) -> El {
    let p = app.palette();
    let items = app.palette_items();
    let count = items.len();

    let mut results = col().w_full().gap(2.0);
    if items.is_empty() {
        results = results.child(
            col()
                .w_full()
                .h(180.0)
                .center()
                .gap(8.0)
                .child(glyph(&icons::SEARCH, 22.0, p.muted))
                .child(text("No results").font(theme::BODY_MED).color(p.text))
                .child(
                    text("Try a host, tab, snippet, or command name.")
                        .font(theme::TINY)
                        .color(p.muted),
                ),
        );
    }
    for (index, item) in items.iter().take(PALETTE_MAX_RESULTS).enumerate() {
        let selected = index == app.palette_selected.min(count.saturating_sub(1));
        let action = item.action.clone();
        let group_color = if selected { p.accent } else { p.muted };
        let show_group = index == 0 || items[index - 1].group != item.group;
        results = results.child(
            el().key(format!("palette-item-{index}"))
                .role("option")
                .focusable(true)
                .cursor(Cursor::Pointer)
                .w_full()
                .h(48.0)
                .px(10.0)
                .gap(8.0)
                .items_center()
                .radius(theme::RADIUS_SM)
                .fill(if selected {
                    p.card_hover
                } else {
                    Color::TRANSPARENT
                })
                .hover_fill(p.card_hover)
                .on_press(move |s: &mut App| s.run_palette(action.clone()))
                .child(
                    el().size(24.0, 24.0)
                        .center()
                        .child(glyph(item.icon, 16.0, group_color)),
                )
                .child(
                    col()
                        .grow(1.0)
                        .min_w(0.0)
                        .gap(2.0)
                        .child(if show_group {
                            text(item.group).font(theme::TINY).color(group_color)
                        } else {
                            el().size(0.0, 0.0)
                        })
                        .child(
                            text(item.label.clone())
                                .font(theme::BODY_MED)
                                .color(p.text)
                                .truncate(),
                        ),
                )
                .child(
                    text(item.hint.clone())
                        .font(theme::SMALL)
                        .color(p.muted)
                        .max_w(220.0)
                        .truncate(),
                )
                .child(if selected {
                    kbd(&p, "Enter")
                } else {
                    el().size(0.0, 0.0)
                }),
        );
    }

    let search = row()
        .w_full()
        .h(52.0)
        .px(16.0)
        .gap(8.0)
        .items_center()
        .border_sides([0.0, 0.0, 1.0, 0.0], p.border_soft)
        .child(glyph(&icons::SEARCH, 17.0, p.accent))
        .child(
            text_input(&app.palette_query, theme::UI)
                .key("palette-input")
                .single_line()
                .align_y(Align::Center)
                .autofocus()
                .placeholder("Search hosts, tabs, snippets, commands…", p.muted)
                .color(p.text)
                .grow(1.0)
                .min_w(0.0)
                .h(40.0)
                .px(0.0)
                .border(0.0, Color::TRANSPARENT)
                .fill(Color::TRANSPARENT)
                .on_edit(|s: &mut App| &mut s.palette_query)
                .on_input_change(|s: &mut App, _| s.palette_selected = 0)
                .label("Command palette search"),
        )
        .child(kbd(&p, "Esc"));

    let footer = row()
        .w_full()
        .h(36.0)
        .px(16.0)
        .items_center()
        .justify_between()
        .fill(p.surface)
        .border_sides([1.0, 0.0, 0.0, 0.0], p.border_soft)
        .child(
            row()
                .gap(8.0)
                .center_y()
                .child(kbd(&p, "↑↓"))
                .child(text("Navigate").font(theme::TINY).color(p.muted))
                .child(kbd(&p, "Enter"))
                .child(text("Run").font(theme::TINY).color(p.muted))
                .child(kbd(&p, "Esc"))
                .child(text("Close").font(theme::TINY).color(p.muted)),
        )
        .child(
            text(format!("{count} results"))
                .font(theme::TINY)
                .color(p.muted),
        );

    let panel = col()
        .key("palette-panel")
        .role("dialog")
        .label("Command palette")
        .w(660.0)
        .h(520.0)
        .max_w_frac(0.92)
        .max_h_frac(0.88)
        .radius(theme::RADIUS_XL)
        .fill(p.elevated)
        .border(1.0, p.border_strong)
        .shadow(18.0, 48.0, Color::BLACK.alpha(0.48))
        .on_escape(|s: &mut App, _| s.palette_open = false)
        .on_key_preview(
            |s: &mut App, ev: &rune::KeyEvent, _: &mut rune::Tx| match ev.key {
                rune::Key::Down => {
                    s.palette_move(1);
                    true
                }
                rune::Key::Up => {
                    s.palette_move(-1);
                    true
                }
                rune::Key::Enter => s.palette_run_selected(),
                rune::Key::Escape => {
                    s.palette_open = false;
                    true
                }
                _ => false,
            },
        )
        .child(search)
        .child(
            // The results list itself scrolls inside the panel, so long lists stay
            // between the search box and the footer instead of spilling out below.
            col()
                .key("palette-results")
                .w_full()
                .grow(1.0)
                .min_h(0.0)
                .px(8.0)
                .py(8.0)
                .scroll(ScrollSpec {
                    stick_bottom: false,
                })
                .child(results),
        )
        .child(footer);

    el().key("palette-backdrop")
        .pin(Some(0.0), Some(0.0), Some(0.0), Some(0.0))
        .fill(p.overlay)
        .items_start()
        .justify_center()
        .pt(92.0)
        .child(panel)
}
