use super::{dot, icon_button, primary_button, secondary_button};
use crate::ui::icons;
use crate::ui::state::App;
use crate::ui::theme::{self, Palette};
use rune::{col, el, row, text, text_input, Color, El};

pub fn view(app: &App) -> El {
    let p = app.palette();
    let Some(state) = app.editor.as_ref() else {
        return el().key("editor-none").size(0.0, 0.0);
    };
    let dirty = state.dirty();
    let conflict = state
        .error
        .as_deref()
        .map(|error| error.contains("changed on disk"))
        .unwrap_or(false);
    let mut actions = row()
        .gap(8.0)
        .center_y()
        .child(if conflict {
            secondary_button(&p, "Force save").on_press(|s: &mut App| s.force_save_editor())
        } else {
            el().size(0.0, 0.0)
        })
        .child(
            primary_button(&p, if state.saving { "Saving..." } else { "Save" })
                .key("editor-save")
                .on_press(|s: &mut App| s.save_editor()),
        )
        .child(
            secondary_button(&p, "Discard")
                .key("editor-discard")
                .on_press(|s: &mut App| s.discard_editor()),
        )
        .child(
            icon_button(&p, &icons::CLOSE, "Close editor", false)
                .key("editor-close")
                .on_press(|s: &mut App| s.close_editor()),
        );
    if state.saving {
        actions = actions.child(text("Working...").font(theme::TINY).color(p.muted));
    }
    let header = row()
        .w_full()
        .px(18.0)
        .py(12.0)
        .items_center()
        .justify_between()
        .border_sides([0.0, 0.0, 1.0, 0.0], p.border_soft)
        .child(
            row()
                .gap(8.0)
                .center_y()
                .min_w(0.0)
                .child(dot(if dirty { p.warning } else { p.success }, 7.0))
                .child(
                    col()
                        .min_w(0.0)
                        .gap(2.0)
                        .child(
                            text(state.doc.label())
                                .font(theme::BODY_MED)
                                .color(p.text)
                                .truncate(),
                        )
                        .child(
                            text(if dirty {
                                "Modified - unsaved changes"
                            } else {
                                state.status.as_str()
                            })
                            .font(theme::TINY)
                            .color(if dirty {
                                p.warning
                            } else {
                                p.muted
                            }),
                        ),
                ),
        )
        .child(actions);
    let mut body = col().w_full().grow(1.0).min_h(0.0).px(18.0).py(12.0);
    if let Some(error) = &state.error {
        body = body.child(
            row()
                .w_full()
                .px(10.0)
                .py(8.0)
                .radius(theme::RADIUS_SM)
                .fill(p.error.alpha(0.12))
                .border(1.0, p.error.alpha(0.4))
                .child(text(error.clone()).font(theme::SMALL).color(p.error).wrap()),
        );
    }
    body = body.child(
        col()
            .w_full()
            .grow(1.0)
            .min_h(0.0)
            .radius(theme::RADIUS_MD)
            .fill(p.input)
            .border(1.0, p.border)
            .px(8.0)
            .py(8.0)
            .child(
                text_input(&state.buffer, theme::MONO)
                    .key("editor-text")
                    .color(p.text)
                    .w_full()
                    .grow(1.0)
                    .min_h(0.0)
                    .border(0.0, Color::TRANSPARENT)
                    .fill(Color::TRANSPARENT)
                    .on_edit(|s: &mut App| &mut s.editor.as_mut().unwrap().buffer)
                    .label("File contents"),
            ),
    );
    let panel = col()
        .key("editor-panel")
        .role("dialog")
        .label("Text editor")
        .w(1000.0)
        .max_w_frac(0.94)
        .h(720.0)
        .max_h_frac(0.92)
        .radius(theme::RADIUS_XL)
        .fill(p.elevated)
        .border(1.0, p.border_strong)
        .shadow(18.0, 48.0, Color::BLACK.alpha(0.48))
        .on_escape(|s: &mut App, _| s.close_editor())
        .child(header)
        .child(body);
    modal_backdrop(&p, panel)
}

fn modal_backdrop<'a>(p: &'a Palette, panel: El) -> El {
    el().key("editor-backdrop")
        .pin(Some(0.0), Some(0.0), Some(0.0), Some(0.0))
        .fill(p.overlay)
        .center()
        .child(panel)
}
