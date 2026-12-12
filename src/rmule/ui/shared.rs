use crate::rmule::model::{format_bytes, format_unix_timestamp};
use crate::rmule::ui::RMuleApp;
use gpui_kit::component::{
    ActiveTheme, Icon, IconName, Sizable, StyledExt as _,
    button::{Button, ButtonVariants as _},
    h_flex,
    scroll::ScrollableElement,
    tag::Tag,
    v_flex,
};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;

impl RMuleApp {
    pub fn render_shared_view(&self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let theme = cx.theme().colors;
        let files = self.shared_files.clone();
        let dirs = self.shared_dirs.clone();

        v_flex()
            .size_full()
            .p_5()
            .gap_4()
            .child(
                h_flex()
                    .w_full()
                    .items_center()
                    .justify_between()
                    .child(
                        h_flex()
                            .gap_2()
                            .items_center()
                            .child(
                                div()
                                    .text_lg()
                                    .font_bold()
                                    .child(format!("Shared Files ({})", files.len())),
                            )
                            .when(!self.aich_hashsets.is_empty(), |row| {
                                row.child(Tag::info().small().child(format!(
                                    "AICH Sets (known2_64.met): {}",
                                    self.aich_hashsets.len()
                                )))
                            }),
                    )
                    .child(
                        h_flex()
                            .gap_2()
                            .child(
                                Button::new("btn-hash-local-file")
                                    .small()
                                    .primary()
                                    .icon(Icon::new(IconName::Plus))
                                    .label("Add & Hash Local File (MD4/eD2K)")
                                    .on_click(cx.listener(|this, _, window, cx| {
                                        this.add_local_shared_file(window, cx);
                                    })),
                            )
                            .child(
                                Button::new("btn-import-known-met")
                                    .small()
                                    .secondary()
                                    .icon(Icon::new(IconName::FolderOpen))
                                    .label("Import known.met")
                                    .on_click(cx.listener(|this, _, window, cx| {
                                        this.browse_import_files(window, cx);
                                    })),
                            ),
                    ),
            )
            .when(!dirs.is_empty(), |this| {
                this.child(
                    h_flex()
                        .gap_2()
                        .flex_wrap()
                        .items_center()
                        .child(
                            div()
                                .text_xs()
                                .font_semibold()
                                .text_color(theme.muted_foreground)
                                .child("SHARED DIRECTORIES:"),
                        )
                        .children(dirs.into_iter().map(|d| Tag::secondary().small().child(d))),
                )
            })
            .child(
                v_flex()
                    .flex_1()
                    .min_h_0()
                    .border_1()
                    .border_color(theme.border)
                    .rounded_lg()
                    .overflow_hidden()
                    .child(
                        h_flex()
                            .w_full()
                            .px_3()
                            .py_2()
                            .bg(theme.secondary)
                            .border_b_1()
                            .border_color(theme.border)
                            .text_xs()
                            .font_semibold()
                            .text_color(theme.muted_foreground)
                            .child(div().flex_1().child("FILE NAME & MD4 HASH"))
                            .child(div().w(px(95.0)).child("SIZE"))
                            .child(div().w(px(75.0)).child("TYPE"))
                            .child(div().w(px(95.0)).child("REQ / ACC"))
                            .child(div().w(px(100.0)).child("UPLOADED"))
                            .child(div().w(px(120.0)).child("MODIFIED"))
                            .child(div().w(px(110.0)).child("ACTIONS")),
                    )
                    .child(
                        v_flex()
                            .id("shared-files-scroll")
                            .flex_1()
                            .overflow_y_scrollbar()
                            .when(files.is_empty(), |this| {
                                this.child(
                                    div()
                                        .p_8()
                                        .text_sm()
                                        .text_color(theme.muted_foreground)
                                        .child("No shared files in rMule yet. Click 'Add & Hash Local File' to compute an eD2K MD4 hash, or import known.met via Import (aMule/eMule)."),
                                )
                            })
                            .children(files.into_iter().map(|sf| {
                                let sf_id = sf.id;
                                let link = sf.ed2k_link();
                                h_flex()
                                    .id(("shared-row", sf_id as usize))
                                    .w_full()
                                    .px_3()
                                    .py_2()
                                    .items_center()
                                    .border_b_1()
                                    .border_color(theme.border)
                                    .child(
                                        v_flex()
                                            .flex_1()
                                            .min_w_0()
                                            .pr_2()
                                            .child(
                                                div()
                                                    .text_sm()
                                                    .font_semibold()
                                                    .truncate()
                                                    .child(sf.file_name.clone()),
                                            )
                                            .child(
                                                div()
                                                    .text_xs()
                                                    .text_color(theme.muted_foreground)
                                                    .truncate()
                                                    .child(format!(
                                                        "{} • {} part hashes",
                                                        sf.hash_hex(),
                                                        sf.part_hashes.len()
                                                    )),
                                            ),
                                    )
                                    .child(div().w(px(95.0)).text_xs().child(format_bytes(sf.file_size)))
                                    .child(
                                        div()
                                            .w(px(75.0))
                                            .child(Tag::secondary().small().child(sf.file_type.clone())),
                                    )
                                    .child(
                                        div()
                                            .w(px(95.0))
                                            .text_xs()
                                            .child(format!("{} / {}", sf.requests, sf.accepted_requests)),
                                    )
                                    .child(
                                        div()
                                            .w(px(100.0))
                                            .text_xs()
                                            .child(format_bytes(sf.transferred_total)),
                                    )
                                    .child(
                                        div()
                                            .w(px(120.0))
                                            .text_xs()
                                            .text_color(theme.muted_foreground)
                                            .child(format_unix_timestamp(sf.last_modified)),
                                    )
                                    .child(
                                        h_flex()
                                            .w(px(110.0))
                                            .gap_1()
                                            .child(
                                                Button::new(("shared-copy", sf_id as usize))
                                                    .xsmall()
                                                    .secondary()
                                                    .icon(Icon::new(IconName::Copy))
                                                    .label("eD2K")
                                                    .on_click(cx.listener(move |this, _, _, cx| {
                                                        this.copy_text(link.clone(), "ed2k:// link", cx);
                                                    })),
                                            )
                                            .child(
                                                Button::new(("shared-del", sf_id as usize))
                                                    .xsmall()
                                                    .ghost()
                                                    .icon(Icon::new(IconName::Delete))
                                                    .on_click(cx.listener(move |this, _, window, cx| {
                                                        if this.daemon_pid.is_some() {
                                                            this.dispatch_rpc(
                                                                crate::rmule::ipc::protocol::RpcRequest::RemoveSharedFile { id: sf_id },
                                                                window,
                                                                cx,
                                                            );
                                                        } else {
                                                            this.shared_files.retain(|f| f.id != sf_id);
                                                            cx.notify();
                                                        }
                                                    })),
                                            ),
                                    )
                            })),
                    ),
            )
    }
}
