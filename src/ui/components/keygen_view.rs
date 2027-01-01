use super::{dot, field, glyph, icon_button, labeled_opt, pill, primary_button, switch};
use crate::ui::backend::{KeyAlgorithm, KeyFormat};
use crate::ui::icons;
use crate::ui::state::{App, KeygenState, ToastTone};
use crate::ui::theme::{self, Palette};
use rune::{col, el, row, text, Cursor, El, ScrollSpec};

pub fn view(app: &App) -> El {
    let p = app.palette();
    let body = row()
        .key("keys-body")
        .w_full()
        .grow(1.0)
        .min_w(0.0)
        .min_h(0.0)
        .items_stretch()
        .child(
            col()
                .key("keygen-col")
                .w(430.0)
                .h_full()
                .min_h(0.0)
                .scroll(ScrollSpec {
                    stick_bottom: false,
                })
                .child(
                    col()
                        .w_full()
                        .px(16.0)
                        .py(20.0)
                        .gap(14.0)
                        .child(keygen_form(app, &p, &app.keygen)),
                ),
        )
        .child(el().w(1.0).h_full().fill(p.border_soft))
        .child(
            col()
                .key("agent-col")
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
                        .px(16.0)
                        .py(20.0)
                        .gap(12.0)
                        .child(agent_panel(app, &p)),
                ),
        );

    col()
        .key("keys-view")
        .w_full()
        .grow(1.0)
        .min_w(0.0)
        .min_h(0.0)
        .fill(p.bg)
        .child(body)
}

fn keygen_form<'a>(_app: &'a App, p: &'a Palette, keygen: &'a KeygenState) -> El {
    let segmented = |label: String, active: bool, key: String| {
        el().key(key)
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
            .child(
                text(label)
                    .font(if active { theme::BODY_MED } else { theme::BODY })
                    .color(if active { p.accent } else { p.text_secondary }),
            )
    };

    let mut algo_row = row().gap(6.0);
    for algo in KeyAlgorithm::ALL {
        algo_row = algo_row.child(
            segmented(
                algo.label().to_string(),
                keygen.algorithm == algo,
                format!("algo-{}", algo.label()),
            )
            .on_press(move |s: &mut App| s.keygen.algorithm = algo),
        );
    }
    let mut format_row = row().gap(6.0);
    for format in KeyFormat::ALL {
        format_row = format_row.child(
            segmented(
                format.label().to_string(),
                keygen.format == format,
                format!("format-{}", format.label()),
            )
            .on_press(move |s: &mut App| s.keygen.format = format),
        );
    }

    let bits_row = if matches!(keygen.algorithm, KeyAlgorithm::Rsa | KeyAlgorithm::Dsa) {
        let mut bits = row().gap(6.0);
        let choices: &[u16] = if keygen.algorithm == KeyAlgorithm::Dsa {
            &[1024, 2048, 3072]
        } else {
            &[2048, 3072, 4096]
        };
        for value in choices.iter().copied() {
            bits = bits.child(
                segmented(
                    value.to_string(),
                    keygen.bits == value,
                    format!("bits-{value}"),
                )
                .on_press(move |s: &mut App| s.keygen.bits = value),
            );
        }
        labeled_opt(p, "Key size", bits)
    } else {
        el().size(0.0, 0.0)
    };

    let mut result: El = el().size(0.0, 0.0);
    if let Some(outcome) = &keygen.result {
        match outcome {
            Ok(preview) => {
                result = col()
                    .w_full()
                    .px(12.0)
                    .py(11.0)
                    .gap(6.0)
                    .radius(theme::RADIUS_MD)
                    .fill(p.success.alpha(0.08))
                    .border(1.0, p.success.alpha(0.28))
                    .child(
                        row()
                            .gap(7.0)
                            .center_y()
                            .child(glyph(&icons::CHECK, 14.0, p.success))
                            .child(
                                text(format!(
                                    "{} · {} · {} bits",
                                    preview.algorithm, preview.format, preview.bits
                                ))
                                .font(theme::BODY_MED)
                                .color(p.text),
                            ),
                    )
                    .child(
                        text(preview.fingerprint.clone())
                            .font(theme::MONO_TINY)
                            .color(p.success)
                            .wrap(),
                    )
                    .child(
                        text(preview.path.clone())
                            .font(theme::MONO_TINY)
                            .color(p.muted)
                            .wrap(),
                    )
                    .child({
                        let fingerprint = preview.fingerprint.clone();
                        secondary_small(p, "Copy fingerprint").on_press(
                            move |s: &mut App, tx: &mut rune::Tx| {
                                tx.copy(fingerprint.clone());
                                s.toast("Fingerprint copied", ToastTone::Info);
                            },
                        )
                    });
            }
            Err(err) => {
                result = col()
                    .w_full()
                    .px(12.0)
                    .py(10.0)
                    .radius(theme::RADIUS_MD)
                    .fill(p.error.alpha(0.08))
                    .border(1.0, p.error.alpha(0.3))
                    .child(text(err.clone()).font(theme::BODY).color(p.error));
            }
        }
    }

    col()
        .key("keygen-card")
        .w_full()
        .px(16.0)
        .py(16.0)
        .gap(12.0)
        .radius(theme::RADIUS_LG)
        .fill(p.card)
        .child(
            row()
                .gap(8.0)
                .center_y()
                .child(glyph(&icons::KEY, 16.0, p.muted))
                .child(
                    text("Generate a key pair")
                        .font(theme::HEADING)
                        .color(p.text),
                ),
        )
        .child(labeled_opt(
            p,
            "Comment",
            field(&keygen.comment, "Key comment, e.g. laptop", theme::BODY, p)
                .on_edit(|s: &mut App| &mut s.keygen.comment)
                .label("Key comment"),
        ))
        .child(labeled_opt(p, "Algorithm", algo_row))
        .child(bits_row)
        .child(labeled_opt(p, "Format", format_row))
        .child(labeled_opt(
            p,
            "Passphrase (optional)",
            field(&keygen.passphrase, "At least 8 characters", theme::BODY, p)
                .secure()
                .on_edit(|s: &mut App| &mut s.keygen.passphrase)
                .label("Passphrase"),
        ))
        .child(labeled_opt(
            p,
            "Output path",
            field(
                &keygen.output,
                "~/.tether/keys/id_ed25519.ppk",
                theme::MONO_SMALL,
                p,
            )
            .on_edit(|s: &mut App| &mut s.keygen.output)
            .label("Output path"),
        ))
        .child(primary_button(p, "Generate key pair").on_press(|s: &mut App| s.generate_key()))
        .child(result)
}

fn agent_panel<'a>(app: &'a App, p: &'a Palette) -> El {
    let mut list = col().w_full().gap(8.0);
    for key in &app.agent_keys {
        let id = key.id.clone();
        let loaded = key.loaded;
        list = list.child(
            col()
                .key(format!("agent-key-{}", key.id))
                .w_full()
                .px(12.0)
                .py(10.0)
                .gap(6.0)
                .radius(theme::RADIUS_MD)
                .fill(p.card)
                .border(
                    1.0,
                    if loaded {
                        p.purple.alpha(0.3)
                    } else {
                        p.border_soft
                    },
                )
                .child(
                    row()
                        .w_full()
                        .gap(9.0)
                        .items_center()
                        .child(
                            el().size(30.0, 30.0)
                                .radius(8.0)
                                .center()
                                .fill(p.purple.alpha(if loaded { 0.16 } else { 0.06 }))
                                .child(glyph(
                                    &icons::KEY,
                                    15.0,
                                    if loaded { p.purple } else { p.muted },
                                )),
                        )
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
                                    text(format!("{} · {}", key.key_type, key.last_used))
                                        .font(theme::MONO_TINY)
                                        .color(p.muted),
                                ),
                        )
                        .child(pill(
                            p,
                            if loaded { "LOADED" } else { "OFF" },
                            if loaded { p.success } else { p.muted },
                        ))
                        .child(
                            switch(p, loaded)
                                .label("Load key in agent")
                                .key(format!("agent-switch-{id}"))
                                .on_press(move |s: &mut App| s.toggle_agent_key(&id)),
                        ),
                )
                .child(
                    row()
                        .w_full()
                        .items_center()
                        .gap(8.0)
                        .px(8.0)
                        .py(5.0)
                        .radius(theme::RADIUS_SM)
                        .fill(p.input)
                        .child(
                            text(key.fingerprint.clone())
                                .font(theme::MONO_TINY)
                                .color(p.text_secondary)
                                .grow(1.0)
                                .truncate(),
                        )
                        .child(
                            el().role("button")
                                .label("Copy fingerprint")
                                .help("Copy fingerprint")
                                .focusable(true)
                                .cursor(Cursor::Pointer)
                                .size(22.0, 22.0)
                                .center()
                                .radius(5.0)
                                .hover_fill(p.card_hover)
                                .on_press({
                                    let fingerprint = key.fingerprint.clone();
                                    move |s: &mut App, tx: &mut rune::Tx| {
                                        tx.copy(fingerprint.clone());
                                        s.toast("Fingerprint copied", ToastTone::Info);
                                    }
                                })
                                .child(glyph(&icons::COPY, 12.0, p.muted)),
                        ),
                ),
        );
    }

    col()
        .key("agent-card")
        .w_full()
        .px(16.0)
        .py(16.0)
        .gap(12.0)
        .radius(theme::RADIUS_LG)
        .fill(p.card)
        .child(
            row()
                .w_full()
                .items_center()
                .justify_between()
                .child(
                    row()
                        .gap(8.0)
                        .center_y()
                        .child(glyph(&icons::SHIELD, 16.0, p.muted))
                        .child(text("SSH agent").font(theme::HEADING).color(p.text))
                        .child(dot(p.success, 6.0)),
                )
                .child(
                    row()
                        .gap(7.0)
                        .center_y()
                        .child(
                            text(app.agent_status.clone())
                                .font(theme::SMALL)
                                .color(p.text_secondary),
                        )
                        .child(
                            icon_button(p, &icons::REFRESH, "Refresh agent keys", false)
                                .key("agent-refresh")
                                .on_press(|s: &mut App| s.refresh_agent()),
                        )
                        .child(if app.agent_keys.is_empty() {
                            el().size(0.0, 0.0)
                        } else {
                            secondary_small(p, "Clear all")
                                .key("agent-clear-all")
                                .on_press(|s: &mut App| s.agent_remove_all())
                        }),
                ),
        )
        .child(
            text("Identities held by the local SSH agent for this session.")
                .font(theme::TINY)
                .color(p.muted)
                .wrap(),
        )
        .child(if app.agent_keys.is_empty() {
            col().w_full().pt(4.0).gap(4.0).child(
                text(
                    "Generated keys can be loaded into the local agent to manage identities here.",
                )
                .font(theme::SMALL)
                .color(p.muted)
                .wrap(),
            )
        } else {
            list
        })
}

pub fn secondary_small<'a>(p: &'a Palette, label: &str) -> El {
    el().w_fit()
        .role("button")
        .focusable(true)
        .cursor(Cursor::Pointer)
        .h(28.0)
        .px(9.0)
        .center()
        .radius(theme::RADIUS_SM)
        .fill(p.surface)
        .border(1.0, p.border)
        .hover_fill(p.card_hover)
        .child(text(label).font(theme::SMALL).color(p.text_secondary))
}
