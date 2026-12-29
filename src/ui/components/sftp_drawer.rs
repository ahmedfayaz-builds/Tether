use super::{glyph, secondary_button, switch};
use crate::ui::icons;
use crate::ui::state::{App, FileEntry, SftpBrowser, ToastTone};
use crate::ui::theme::{self};
use rune::{col, el, row, text, text_input, Align, Color, Cursor, El, ScrollSpec};

pub fn drawer_view(app: &App) -> El {
    let p = app.palette();
    col()
        .key("sftp-drawer")
        .w_full()
        .grow(1.0)
        .min_h(0.0)
        .fill(p.surface)
        .child(local_breadcrumb(&p, &app.sftp_local))
        .child(local_table(app, &p))
}

pub fn center_view(app: &App) -> El {
    let p = app.palette();
    row()
        .key("sftp-tab")
        .w_full()
        .grow(1.0)
        .min_w(0.0)
        .min_h(0.0)
        .fill(p.bg)
        .items_stretch()
        .child(local_panel(app, &p))
        .child(el().w(1.0).h_full().fill(p.border_soft))
        .child(remote_panel(app, &p))
}

fn local_breadcrumb<'a>(p: &'a crate::ui::theme::Palette, browser: &'a SftpBrowser) -> El {
    let mut crumbs = row().gap(4.0).items_center().min_w(0.0).grow(1.0).shrink();
    crumbs = crumbs.child(
        el().role("button")
            .label("Home directory")
            .help("Go to home directory")
            .focusable(true)
            .cursor(Cursor::Pointer)
            .px(6.0)
            .py(4.0)
            .radius(5.0)
            .hover_fill(p.card_hover)
            .on_press(|s: &mut App| s.sftp_local.go_root())
            // The local pane starts at the home folder, so show "~", not "/".
            .child(text("~").font(theme::MONO_SMALL).color(p.text_secondary)),
    );
    for (index, segment) in browser.path.iter().enumerate() {
        let segment_label = segment.clone();
        crumbs = crumbs
            .child(glyph(&icons::CHEVRON_RIGHT, 10.0, p.muted))
            .child(
                el().role("button")
                    .label(segment.clone())
                    .focusable(true)
                    .cursor(Cursor::Pointer)
                    .px(6.0)
                    .py(4.0)
                    .radius(5.0)
                    .hover_fill(p.card_hover)
                    .on_press(move |s: &mut App| s.sftp_local.go_crumb(index + 1))
                    .child(text(segment_label).font(theme::MONO_SMALL).color(
                        if index + 1 == browser.path.len() {
                            p.text
                        } else {
                            p.text_secondary
                        },
                    )),
            );
    }
    row()
        .key("local-breadcrumb")
        .w_full()
        .h(40.0)
        .px(12.0)
        .gap(4.0)
        .items_center()
        .border_sides([0.0, 0.0, 1.0, 0.0], p.border_soft)
        .child(
            el().role("button")
                .label("Up one folder")
                .help("Up one folder")
                .focusable(true)
                .cursor(Cursor::Pointer)
                .size(24.0, 24.0)
                .center()
                .radius(5.0)
                .hover_fill(p.card_hover)
                .on_press(|s: &mut App| s.sftp_local.up())
                .child(glyph(&icons::ARROW_LEFT, 13.0, p.muted)),
        )
        .child(crumbs)
}

fn remote_breadcrumb<'a>(app: &'a App, p: &'a crate::ui::theme::Palette) -> El {
    let mut crumbs = row().gap(4.0).items_center().min_w(0.0).grow(1.0).shrink();
    crumbs = crumbs.child(
        el().role("button")
            .label("Remote home")
            .help("Go to remote home")
            .focusable(true)
            .cursor(Cursor::Pointer)
            .px(6.0)
            .py(4.0)
            .radius(5.0)
            .hover_fill(p.card_hover)
            .on_press(|s: &mut App| s.sftp_remote_root())
            .child(text("/").font(theme::MONO_SMALL).color(p.text_secondary)),
    );
    for (index, segment) in app.sftp_remote.path.iter().enumerate() {
        let segment_label = segment.clone();
        crumbs = crumbs
            .child(glyph(&icons::CHEVRON_RIGHT, 10.0, p.muted))
            .child(
                el().role("button")
                    .label(segment.clone())
                    .focusable(true)
                    .cursor(Cursor::Pointer)
                    .px(6.0)
                    .py(4.0)
                    .radius(5.0)
                    .hover_fill(p.card_hover)
                    .on_press(move |s: &mut App| s.sftp_crumb(index + 1))
                    .child(text(segment_label).font(theme::MONO_SMALL).color(
                        if index + 1 == app.sftp_remote.path.len() {
                            p.text
                        } else {
                            p.text_secondary
                        },
                    )),
            );
    }
    row()
        .key("remote-breadcrumb")
        .w_full()
        .h(40.0)
        .px(12.0)
        .gap(4.0)
        .items_center()
        .border_sides([0.0, 0.0, 1.0, 0.0], p.border_soft)
        .child(
            el().role("button")
                .label("Up one folder")
                .help("Up one folder")
                .focusable(true)
                .cursor(Cursor::Pointer)
                .size(24.0, 24.0)
                .center()
                .radius(5.0)
                .hover_fill(p.card_hover)
                .on_press(|s: &mut App| s.sftp_remote_up())
                .child(glyph(&icons::ARROW_LEFT, 13.0, p.muted)),
        )
        .child(crumbs)
}

fn local_table<'a>(app: &'a App, p: &'a crate::ui::theme::Palette) -> El {
    let entries = app.sftp_local.entries(false);
    let selected = app.sftp_local.selected.clone();
    let empty_hint = (!app.sftp_local.show_hidden)
        .then_some("Hidden files are not shown. Turn on Hidden to see them.");
    table(app, p, &entries, selected, false, empty_hint)
}

fn table<'a>(
    app: &'a App,
    p: &'a crate::ui::theme::Palette,
    entries: &[FileEntry],
    selected: Option<String>,
    remote: bool,
    empty_hint: Option<&str>,
) -> El {
    let _ = app;
    let table_header = row()
        .w_full()
        .h(32.0)
        .px(12.0)
        .gap(8.0)
        .items_center()
        .border_sides([0.0, 0.0, 1.0, 0.0], p.border_soft)
        .child(text("Name").font(theme::SMALL).color(p.muted).grow(1.0))
        .child(text("Size").font(theme::SMALL).color(p.muted).w(64.0))
        .child(text("Modified").font(theme::SMALL).color(p.muted).w(84.0));

    let mut list = col().w_full().px(8.0).py(8.0).gap(2.0);
    if entries.is_empty() {
        list = list.child(
            col()
                .w_full()
                .py(24.0)
                .center()
                .gap(4.0)
                .child(
                    text(if empty_hint.is_some() {
                        "No visible files here"
                    } else {
                        "This folder is empty"
                    })
                    .font(theme::BODY)
                    .color(p.text_secondary),
                )
                .child(match empty_hint {
                    Some(hint) => text(hint.to_string()).font(theme::SMALL).color(p.muted),
                    None => el().size(0.0, 0.0),
                }),
        );
    }
    for entry in entries {
        let name = entry.name.clone();
        let is_selected = selected.as_deref() == Some(entry.name.as_str());
        let is_dir = entry.is_dir;
        list = list.child(
            el().key(format!("file-{name}"))
                .role("button")
                .focusable(true)
                .cursor(Cursor::Pointer)
                .w_full()
                .h(36.0)
                .px(8.0)
                .gap(8.0)
                .items_center()
                .radius(theme::RADIUS_SM)
                .fill(if is_selected {
                    p.card_hover
                } else {
                    Color::TRANSPARENT
                })
                .hover_fill(p.card_hover)
                .on_press(move |s: &mut App| {
                    if remote {
                        if is_dir {
                            s.sftp_open_remote_dir(&name);
                        } else {
                            s.sftp_remote.selected = Some(name.clone());
                        }
                    } else if is_dir {
                        s.sftp_local.open(&name);
                    } else {
                        s.sftp_local.selected = Some(name.clone());
                    }
                })
                .child(glyph(
                    if entry.is_link {
                        &icons::TUNNEL
                    } else if entry.is_dir {
                        &icons::FOLDER
                    } else {
                        &icons::FILE
                    },
                    16.0,
                    p.muted,
                ))
                .child(
                    text(entry.name.clone())
                        .font(theme::BODY)
                        .color(p.text)
                        .grow(1.0)
                        .truncate(),
                )
                .child(
                    text(entry.size_label())
                        .font(theme::MONO_TINY)
                        .color(p.muted)
                        .w(64.0)
                        .truncate(),
                )
                .child(
                    text(entry.modified.clone())
                        .font(theme::MONO_TINY)
                        .color(p.muted)
                        .w(84.0)
                        .truncate(),
                ),
        );
    }

    col()
        .w_full()
        .grow(1.0)
        .min_w(0.0)
        .min_h(0.0)
        .items_stretch()
        .child(table_header)
        .child(
            col()
                .w_full()
                .grow(1.0)
                .min_h(0.0)
                .scroll(ScrollSpec {
                    stick_bottom: false,
                })
                .child(list),
        )
}

fn local_panel<'a>(app: &'a App, p: &'a crate::ui::theme::Palette) -> El {
    let count = app.sftp_local.entries(false).len();
    let has_selection = app.sftp_local.selected.is_some();
    col()
        .key("browser-local")
        .grow(1.0)
        .min_w(0.0)
        .h_full()
        .min_h(0.0)
        .fill(p.bg)
        .child(
            row()
                .w_full()
                .px(16.0)
                .py(12.0)
                .items_center()
                .justify_between()
                .child(text("This computer").font(theme::BODY_MED).color(p.text))
                .child(
                    row()
                        .gap(8.0)
                        .center_y()
                        .child(
                            text(format!("{count} items"))
                                .font(theme::TINY)
                                .color(p.muted),
                        )
                        .child(text("Hidden").font(theme::TINY).color(p.muted))
                        .child(
                            switch(p, app.sftp_local.show_hidden)
                                .key("local-show-hidden")
                                .label("Show hidden files")
                                .help("Show files and folders whose names start with a dot")
                                .on_press(|s: &mut App| {
                                    s.sftp_local.show_hidden = !s.sftp_local.show_hidden
                                }),
                        )
                        .child(
                            el().role("button")
                                .label("Refresh listing")
                                .help("Refresh listing")
                                .focusable(true)
                                .cursor(Cursor::Pointer)
                                .size(24.0, 24.0)
                                .center()
                                .radius(5.0)
                                .hover_fill(p.card_hover)
                                .on_press(|s: &mut App| {
                                    // The table re-reads the folder on every draw.
                                    s.toast("Listing refreshed", ToastTone::Info)
                                })
                                .child(glyph(&icons::REFRESH, 14.0, p.muted)),
                        ),
                ),
        )
        .child(local_breadcrumb(p, &app.sftp_local))
        .child(local_table(app, p))
        .child(
            row()
                .w_full()
                .px(12.0)
                .py(8.0)
                .gap(8.0)
                .items_center()
                .justify_end()
                .border_sides([1.0, 0.0, 0.0, 0.0], p.border_soft)
                .child(if has_selection {
                    secondary_button(p, "Edit").on_press(|s: &mut App| s.edit_selected_local())
                } else {
                    el().size(0.0, 0.0)
                })
                .child(if has_selection {
                    secondary_button(p, "Upload").on_press(|s: &mut App| s.sftp_upload_selected())
                } else {
                    el().size(0.0, 0.0)
                }),
        )
}

fn remote_panel<'a>(app: &'a App, p: &'a crate::ui::theme::Palette) -> El {
    let profile_ready = app
        .tabs
        .get(app.active_tab)
        .map(|tab| tab.profile.is_some())
        .unwrap_or(false);
    let header = row()
        .w_full()
        .px(16.0)
        .py(12.0)
        .items_center()
        .justify_between()
        .child(text("Remote").font(theme::BODY_MED).color(p.text))
        .child(
            row()
                .gap(8.0)
                .center_y()
                .child(text("Follow cd").font(theme::TINY).color(p.muted))
                .child(
                    switch(p, app.follow_cd)
                        .label("Follow terminal cd")
                        .help("Update the remote folder after terminal cd commands")
                        .on_press(|s: &mut App| {
                            s.follow_cd = !s.follow_cd;
                            s.persist();
                        }),
                )
                .child(if profile_ready {
                    el().role("button")
                        .label("Refresh remote listing")
                        .help("Refresh remote listing")
                        .focusable(true)
                        .cursor(Cursor::Pointer)
                        .size(24.0, 24.0)
                        .center()
                        .radius(5.0)
                        .hover_fill(p.card_hover)
                        .on_press(|s: &mut App| s.sftp_refresh())
                        .child(glyph(&icons::REFRESH, 14.0, p.muted))
                } else {
                    el().size(0.0, 0.0)
                }),
        );

    let body: El = if !profile_ready {
        col()
            .w_full()
            .grow(1.0)
            .center()
            .gap(4.0)
            .padding(24.0)
            .child(
                text("No remote session")
                    .font(theme::BODY)
                    .color(p.text_secondary),
            )
            .child(
                text("Open a host session, then choose SFTP to browse remote files.")
                    .font(theme::SMALL)
                    .color(p.muted)
                    .wrap(),
            )
    } else if let Some(error) = &app.sftp_remote_error {
        col()
            .w_full()
            .grow(1.0)
            .center()
            .gap(8.0)
            .padding(24.0)
            .child(
                text("Could not list remote files")
                    .font(theme::BODY)
                    .color(p.text_secondary),
            )
            .child(text(error.clone()).font(theme::SMALL).color(p.muted).wrap())
            .child(secondary_button(p, "Retry").on_press(|s: &mut App| s.sftp_refresh()))
    } else if app.sftp_remote_loading {
        col().w_full().grow(1.0).center().child(
            text("Loading remote folder...")
                .font(theme::SMALL)
                .color(p.muted),
        )
    } else {
        let has_selection = app.sftp_remote.selected.is_some();
        col()
            .w_full()
            .grow(1.0)
            .min_h(0.0)
            .child(remote_breadcrumb(app, p))
            .child(table(
                app,
                p,
                &app.sftp_remote_entries,
                app.sftp_remote.selected.clone(),
                true,
                None,
            ))
            .child(
                col()
                    .w_full()
                    .px(12.0)
                    .py(8.0)
                    .gap(8.0)
                    .border_sides([1.0, 0.0, 0.0, 0.0], p.border_soft)
                    .child(
                        row()
                            .w_full()
                            .gap(8.0)
                            .items_center()
                            .child(
                                row()
                                    .grow(1.0)
                                    .min_w(0.0)
                                    .h(32.0)
                                    .px(8.0)
                                    .center_y()
                                    .radius(theme::RADIUS_SM)
                                    .fill(p.input)
                                    .border(1.0, p.border)
                                    .child(
                                        text_input(&app.sftp_new_folder, theme::BODY)
                                            .key("sftp-new-folder")
                                            .single_line()
                                            .align_y(Align::Center)
                                            .placeholder("New folder", p.muted)
                                            .color(p.text)
                                            .grow(1.0)
                                            .min_w(0.0)
                                            .h(28.0)
                                            .px(0.0)
                                            .border(0.0, Color::TRANSPARENT)
                                            .fill(Color::TRANSPARENT)
                                            .on_edit(|s: &mut App| &mut s.sftp_new_folder)
                                            .on_submit(|s: &mut App, _| s.sftp_mkdir())
                                            .label("New folder name"),
                                    ),
                            )
                            .child(
                                secondary_button(p, "Create")
                                    .on_press(|s: &mut App| s.sftp_mkdir()),
                            ),
                    )
                    .child(
                        row()
                            .w_full()
                            .gap(8.0)
                            .justify_end()
                            .child(if has_selection {
                                secondary_button(p, "Edit")
                                    .on_press(|s: &mut App| s.edit_selected_remote())
                            } else {
                                el().size(0.0, 0.0)
                            })
                            .child(if has_selection {
                                secondary_button(p, "Download")
                                    .on_press(|s: &mut App| s.sftp_download_selected())
                            } else {
                                el().size(0.0, 0.0)
                            })
                            .child(if has_selection {
                                secondary_button(p, "Delete")
                                    .on_press(|s: &mut App| s.sftp_delete_selected())
                            } else {
                                el().size(0.0, 0.0)
                            }),
                    ),
            )
    };

    col()
        .key("browser-remote")
        .grow(1.0)
        .min_w(0.0)
        .h_full()
        .min_h(0.0)
        .fill(p.bg)
        .child(header)
        .child(body)
}
