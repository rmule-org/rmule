use crate::rmule::ipc::protocol::DownloadAction;
use crate::rmule::model::{
    DownloadItem, DownloadStatus, ED2K_CHUNK_SIZE, Priority, format_bytes, format_speed,
    format_unix_timestamp,
};
use crate::rmule::storage::bitmap::RmdfChunkState;
use crate::rmule::ui::{
    RMuleApp, TransferBottomTab, TransferContextMenu, TransferContextTarget, TransferSortColumn,
};
use gpui_kit::component::{
    ActiveTheme, Icon, IconName, Sizable, StyledExt as _,
    button::{Button, ButtonVariants as _},
    h_flex,
    progress::Progress,
    scroll::ScrollableElement,
    tag::Tag,
    v_flex,
};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;

fn format_remaining(dl: &DownloadItem) -> String {
    if dl.status == DownloadStatus::Complete {
        return "Done".to_string();
    }
    let rem = dl.file_size.saturating_sub(dl.completed_bytes);
    if rem == 0 {
        return "0 B".to_string();
    }
    if let Some(secs) = rem.checked_div(dl.speed_bps) {
        let eta = if secs >= 3600 {
            format!("{}h{:02}m", secs / 3600, (secs % 3600) / 60)
        } else if secs >= 60 {
            format!("{}m{:02}s", secs / 60, secs % 60)
        } else {
            format!("{secs}s")
        };
        format!("{} ({eta})", format_bytes(rem))
    } else {
        format_bytes(rem)
    }
}

fn priority_rank(p: Priority) -> u8 {
    match p {
        Priority::Low => 1,
        Priority::Normal => 2,
        Priority::High => 3,
        Priority::Release => 4,
        Priority::Auto => 5,
    }
}

fn status_rank(s: &DownloadStatus) -> u8 {
    match s {
        DownloadStatus::Downloading => 0,
        DownloadStatus::Waiting => 1,
        DownloadStatus::Completing => 2,
        DownloadStatus::Paused => 3,
        DownloadStatus::Stopped => 4,
        DownloadStatus::Complete => 5,
        DownloadStatus::Error(_) => 6,
    }
}

impl RMuleApp {
    fn toggle_transfer_sort(&mut self, col: TransferSortColumn, cx: &mut Context<Self>) {
        if self.transfer_sort_col == Some(col) {
            self.transfer_sort_desc = !self.transfer_sort_desc;
        } else {
            self.transfer_sort_col = Some(col);
            self.transfer_sort_desc = matches!(
                col,
                TransferSortColumn::Size
                    | TransferSortColumn::Completed
                    | TransferSortColumn::Speed
                    | TransferSortColumn::Progress
                    | TransferSortColumn::Sources
                    | TransferSortColumn::Priority
            );
        }
        cx.notify();
    }

    fn sort_indicator(&self, col: TransferSortColumn) -> &'static str {
        if self.transfer_sort_col == Some(col) {
            if self.transfer_sort_desc {
                " ▼"
            } else {
                " ▲"
            }
        } else {
            ""
        }
    }

    pub fn render_transfers_view(
        &self,
        _window: &mut Window,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let theme = cx.theme().colors;
        let active_cat = self.active_category_filter;
        let categories = self.categories.clone();
        let cancelled_count = self.cancelled_hashes.len();

        let mut downloads: Vec<DownloadItem> = self
            .downloads
            .iter()
            .filter(|d| match active_cat {
                None => true,
                Some(cid) => d.category == cid,
            })
            .cloned()
            .collect();

        if let Some(col) = self.transfer_sort_col {
            let desc = self.transfer_sort_desc;
            downloads.sort_by(|a, b| {
                let ord = match col {
                    TransferSortColumn::Name => a
                        .file_name
                        .to_ascii_lowercase()
                        .cmp(&b.file_name.to_ascii_lowercase()),
                    TransferSortColumn::Size => a.file_size.cmp(&b.file_size),
                    TransferSortColumn::Completed => a.completed_bytes.cmp(&b.completed_bytes),
                    TransferSortColumn::Speed => a.speed_bps.cmp(&b.speed_bps),
                    TransferSortColumn::Progress => a
                        .progress()
                        .partial_cmp(&b.progress())
                        .unwrap_or(std::cmp::Ordering::Equal),
                    TransferSortColumn::Sources => {
                        let a_tot = a.active_peers.len().max(a.sources_total as usize);
                        let b_tot = b.active_peers.len().max(b.sources_total as usize);
                        a.sources_active
                            .cmp(&b.sources_active)
                            .then_with(|| a_tot.cmp(&b_tot))
                    }
                    TransferSortColumn::Priority => {
                        priority_rank(a.priority).cmp(&priority_rank(b.priority))
                    }
                    TransferSortColumn::Status => status_rank(&a.status).cmp(&status_rank(&b.status)),
                    TransferSortColumn::Remaining => {
                        let ar = a.file_size.saturating_sub(a.completed_bytes);
                        let br = b.file_size.saturating_sub(b.completed_bytes);
                        ar.cmp(&br)
                    }
                };
                if desc { ord.reverse() } else { ord }
            });
        }

        let selected_id = self.selected_download_id;
        let selected_dl = downloads.iter().find(|d| Some(d.id) == selected_id).cloned();
        let bottom_tab = self.transfer_bottom_tab;
        let expanded = self.expanded_downloads.clone();

        v_flex()
            .size_full()
            .p_4()
            .gap_3()
            // Category filter pills + canceled.met indicator
            .child(
                h_flex()
                    .w_full()
                    .items_center()
                    .justify_between()
                    .child(
                        h_flex()
                            .gap_1p5()
                            .flex_wrap()
                            .items_center()
                            .child(
                                div()
                                    .text_xs()
                                    .font_semibold()
                                    .text_color(theme.muted_foreground)
                                    .child("CATEGORY:"),
                            )
                            .child(
                                Button::new("cat-all")
                                    .xsmall()
                                    .with_variant(if active_cat.is_none() {
                                        gpui_kit::component::button::ButtonVariant::Primary
                                    } else {
                                        gpui_kit::component::button::ButtonVariant::Secondary
                                    })
                                    .label(format!("All ({})", self.downloads.len()))
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.active_category_filter = None;
                                        cx.notify();
                                    })),
                            )
                            .child(
                                Button::new("cat-default")
                                    .xsmall()
                                    .with_variant(if active_cat == Some(0) {
                                        gpui_kit::component::button::ButtonVariant::Primary
                                    } else {
                                        gpui_kit::component::button::ButtonVariant::Secondary
                                    })
                                    .label("Uncategorized")
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.active_category_filter = Some(0);
                                        cx.notify();
                                    })),
                            )
                            .children(categories.into_iter().map(|cat| {
                                let cid = cat.id;
                                let is_sel = active_cat == Some(cid);
                                Button::new(("cat-btn", cid as usize))
                                    .xsmall()
                                    .with_variant(if is_sel {
                                        gpui_kit::component::button::ButtonVariant::Primary
                                    } else {
                                        gpui_kit::component::button::ButtonVariant::Secondary
                                    })
                                    .label(cat.title)
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        this.active_category_filter = Some(cid);
                                        cx.notify();
                                    }))
                            })),
                    )
                    .child(
                        h_flex()
                            .gap_2()
                            .items_center()
                            .when(
                                self.downloads
                                    .iter()
                                    .any(|d| d.status == DownloadStatus::Complete),
                                |row| {
                                    row.child(
                                        Button::new("btn-clear-completed")
                                            .xsmall()
                                            .secondary()
                                            .label("Clear Completed")
                                            .on_click(cx.listener(|this, _, window, cx| {
                                                this.clear_completed_downloads(window, cx);
                                            })),
                                    )
                                },
                            )
                            .when(cancelled_count > 0, |row| {
                                row.child(
                                    Tag::warning()
                                        .small()
                                        .child(format!("cancelled: {cancelled_count}")),
                                )
                            }),
                    ),
            )
            // aMule-style Downloads Table (with inline expandable Peers tree rows)
            .child(
                v_flex()
                    .flex_1()
                    .min_h(px(170.0))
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
                            .child(
                                div()
                                    .id("hdr-dl-name")
                                    .flex_1()
                                    .min_w(px(180.0))
                                    .cursor_pointer()
                                    .hover(|s| s.text_color(theme.foreground))
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.toggle_transfer_sort(TransferSortColumn::Name, cx);
                                    }))
                                    .child(format!(
                                        "FILE NAME{}",
                                        self.sort_indicator(TransferSortColumn::Name)
                                    )),
                            )
                            .child(
                                div()
                                    .id("hdr-dl-size")
                                    .w(px(78.0))
                                    .cursor_pointer()
                                    .hover(|s| s.text_color(theme.foreground))
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.toggle_transfer_sort(TransferSortColumn::Size, cx);
                                    }))
                                    .child(format!(
                                        "SIZE{}",
                                        self.sort_indicator(TransferSortColumn::Size)
                                    )),
                            )
                            .child(
                                div()
                                    .id("hdr-dl-comp")
                                    .w(px(84.0))
                                    .cursor_pointer()
                                    .hover(|s| s.text_color(theme.foreground))
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.toggle_transfer_sort(
                                            TransferSortColumn::Completed,
                                            cx,
                                        );
                                    }))
                                    .child(format!(
                                        "COMPLETED{}",
                                        self.sort_indicator(TransferSortColumn::Completed)
                                    )),
                            )
                            .child(
                                div()
                                    .id("hdr-dl-speed")
                                    .w(px(76.0))
                                    .cursor_pointer()
                                    .hover(|s| s.text_color(theme.foreground))
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.toggle_transfer_sort(TransferSortColumn::Speed, cx);
                                    }))
                                    .child(format!(
                                        "SPEED{}",
                                        self.sort_indicator(TransferSortColumn::Speed)
                                    )),
                            )
                            .child(
                                div()
                                    .id("hdr-dl-prog")
                                    .w(px(124.0))
                                    .cursor_pointer()
                                    .hover(|s| s.text_color(theme.foreground))
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.toggle_transfer_sort(
                                            TransferSortColumn::Progress,
                                            cx,
                                        );
                                    }))
                                    .child(format!(
                                        "PROGRESS{}",
                                        self.sort_indicator(TransferSortColumn::Progress)
                                    )),
                            )
                            .child(
                                div()
                                    .id("hdr-dl-src")
                                    .w(px(70.0))
                                    .cursor_pointer()
                                    .hover(|s| s.text_color(theme.foreground))
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.toggle_transfer_sort(
                                            TransferSortColumn::Sources,
                                            cx,
                                        );
                                    }))
                                    .child(format!(
                                        "SOURCES{}",
                                        self.sort_indicator(TransferSortColumn::Sources)
                                    )),
                            )
                            .child(
                                div()
                                    .id("hdr-dl-prio")
                                    .w(px(68.0))
                                    .cursor_pointer()
                                    .hover(|s| s.text_color(theme.foreground))
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.toggle_transfer_sort(
                                            TransferSortColumn::Priority,
                                            cx,
                                        );
                                    }))
                                    .child(format!(
                                        "PRIO{}",
                                        self.sort_indicator(TransferSortColumn::Priority)
                                    )),
                            )
                            .child(
                                div()
                                    .id("hdr-dl-status")
                                    .w(px(94.0))
                                    .cursor_pointer()
                                    .hover(|s| s.text_color(theme.foreground))
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.toggle_transfer_sort(TransferSortColumn::Status, cx);
                                    }))
                                    .child(format!(
                                        "STATUS{}",
                                        self.sort_indicator(TransferSortColumn::Status)
                                    )),
                            )
                            .child(
                                div()
                                    .id("hdr-dl-rem")
                                    .w(px(98.0))
                                    .cursor_pointer()
                                    .hover(|s| s.text_color(theme.foreground))
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.toggle_transfer_sort(
                                            TransferSortColumn::Remaining,
                                            cx,
                                        );
                                    }))
                                    .child(format!(
                                        "REMAINING{}",
                                        self.sort_indicator(TransferSortColumn::Remaining)
                                    )),
                            ),
                    )
                    .child(
                        v_flex()
                            .id("transfers-list-scroll")
                            .flex_1()
                            .overflow_y_scrollbar()
                            .when(downloads.is_empty(), |this| {
                                this.child(
                                    div()
                                        .p_8()
                                        .text_sm()
                                        .text_color(theme.muted_foreground)
                                        .child("No active transfers in rMule. Paste an ed2k:// link in the toolbar or double-click a Search result."),
                                )
                            })
                            .children(downloads.into_iter().map(|dl| {
                                let is_sel = selected_id == Some(dl.id);
                                let is_exp = expanded.contains(&dl.id);
                                let dl_id = dl.id;
                                let pct = dl.progress() * 100.0;
                                let total_src = dl.active_peers.len().max(dl.sources_total as usize);
                                let remaining_str = format_remaining(&dl);
                                let status_tag = match dl.status {
                                    DownloadStatus::Downloading => {
                                        Tag::primary().small().child("Downloading")
                                    }
                                    DownloadStatus::Complete => {
                                        Tag::success().small().child("Complete")
                                    }
                                    DownloadStatus::Paused => {
                                        Tag::warning().small().child("Paused")
                                    }
                                    DownloadStatus::Error(_) => {
                                        Tag::danger().small().child("Error")
                                    }
                                    _ => Tag::secondary().small().child(dl.status.label()),
                                };
                                let peers_inline = dl.active_peers.clone();

                                v_flex()
                                    .w_full()
                                    .child(
                                        h_flex()
                                            .id(("dl-row", dl_id as usize))
                                            .w_full()
                                            .px_3()
                                            .py_2()
                                            .items_center()
                                            .border_b_1()
                                            .border_color(theme.border)
                                            .cursor_pointer()
                                            .bg(if is_sel {
                                                theme.accent.opacity(0.6)
                                            } else {
                                                theme.background
                                            })
                                            .hover(|s| s.bg(theme.accent.opacity(0.35)))
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                this.selected_download_id = Some(dl_id);
                                                this.transfer_context_menu = None;
                                                cx.notify();
                                            }))
                                            .on_mouse_down(
                                                MouseButton::Right,
                                                cx.listener(
                                                    move |this, ev: &MouseDownEvent, _, cx| {
                                                        this.selected_download_id = Some(dl_id);
                                                        this.transfer_context_menu =
                                                            Some(TransferContextMenu {
                                                                position: ev.position,
                                                                target:
                                                                    TransferContextTarget::Download(
                                                                        dl_id,
                                                                    ),
                                                            });
                                                        cx.notify();
                                                    },
                                                ),
                                            )
                                            // FILE NAME + expand chevron
                                            .child(
                                                h_flex()
                                                    .flex_1()
                                                    .min_w(px(180.0))
                                                    .pr_2()
                                                    .gap_1p5()
                                                    .items_center()
                                                    .child(
                                                        div()
                                                            .id(("dl-exp", dl_id as usize))
                                                            .w(px(18.0))
                                                            .h(px(18.0))
                                                            .flex()
                                                            .items_center()
                                                            .justify_center()
                                                            .rounded_sm()
                                                            .text_xs()
                                                            .text_color(theme.muted_foreground)
                                                            .hover(|s| {
                                                                s.bg(theme.secondary)
                                                                    .text_color(theme.foreground)
                                                            })
                                                            .on_click(cx.listener(
                                                                move |this, _, _, cx| {
                                                                    if !this
                                                                        .expanded_downloads
                                                                        .remove(&dl_id)
                                                                    {
                                                                        this.expanded_downloads
                                                                            .insert(dl_id);
                                                                    }
                                                                    cx.notify();
                                                                },
                                                            ))
                                                            .child(if is_exp { "▾" } else { "▸" }),
                                                    )
                                                    .child(
                                                        v_flex()
                                                            .flex_1()
                                                            .min_w_0()
                                                            .child(
                                                                div()
                                                                    .text_sm()
                                                                    .font_semibold()
                                                                    .truncate()
                                                                    .child(dl.file_name.clone()),
                                                            )
                                                            .child(
                                                                div()
                                                                    .text_xs()
                                                                    .text_color(
                                                                        theme.muted_foreground,
                                                                    )
                                                                    .truncate()
                                                                    .child(format!(
                                                                        "{} chunks • {} gaps",
                                                                        dl.chunk_count(),
                                                                        dl.gaps.len()
                                                                    )),
                                                            ),
                                                    ),
                                            )
                                            .child(
                                                div()
                                                    .w(px(78.0))
                                                    .text_xs()
                                                    .child(format_bytes(dl.file_size)),
                                            )
                                            .child(
                                                div()
                                                    .w(px(84.0))
                                                    .text_xs()
                                                    .child(format_bytes(dl.completed_bytes)),
                                            )
                                            .child(
                                                div()
                                                    .w(px(76.0))
                                                    .text_xs()
                                                    .child(format_speed(dl.speed_bps)),
                                            )
                                            .child(
                                                v_flex()
                                                    .w(px(124.0))
                                                    .pr_2()
                                                    .gap_1()
                                                    .child(
                                                        Progress::new(("dl-prog", dl_id as usize))
                                                            .value(pct)
                                                            .small(),
                                                    )
                                                    .child(
                                                        div()
                                                            .text_xs()
                                                            .text_color(theme.muted_foreground)
                                                            .child(format!("{pct:.1}%")),
                                                    ),
                                            )
                                            .child(
                                                div()
                                                    .w(px(70.0))
                                                    .text_xs()
                                                    .child(format!(
                                                        "{} / {}",
                                                        dl.sources_active, total_src
                                                    )),
                                            )
                                            .child(
                                                div().w(px(68.0)).child(
                                                    Tag::secondary()
                                                        .small()
                                                        .child(dl.priority.label()),
                                                ),
                                            )
                                            .child(div().w(px(94.0)).child(status_tag))
                                            .child(
                                                div()
                                                    .w(px(98.0))
                                                    .text_xs()
                                                    .text_color(theme.muted_foreground)
                                                    .truncate()
                                                    .child(remaining_str),
                                            ),
                                    )
                                    // Inline expanded Peers / Sources sub-rows (aMule tree-style)
                                    .when(is_exp, |col| {
                                        col.child(
                                            v_flex()
                                                .w_full()
                                                .bg(theme.secondary.opacity(0.45))
                                                .border_b_1()
                                                .border_color(theme.border)
                                                .when(peers_inline.is_empty(), |box_v| {
                                                    box_v.child(
                                                        div()
                                                            .pl_10()
                                                            .py_1p5()
                                                            .text_xs()
                                                            .text_color(theme.muted_foreground)
                                                            .child("No active peer sources connected for this file yet."),
                                                    )
                                                })
                                                .children(peers_inline.into_iter().enumerate().map(
                                                    |(p_idx, peer)| {
                                                        let addr = peer.address.clone();
                                                        let addr_rc = addr.clone();
                                                        h_flex()
                                                            .id((
                                                                "inline-peer",
                                                                (dl_id as usize) * 1000 + p_idx,
                                                            ))
                                                            .w_full()
                                                            .pl_10()
                                                            .pr_3()
                                                            .py_1()
                                                            .items_center()
                                                            .text_xs()
                                                            .border_t_1()
                                                            .border_color(theme.border.opacity(0.5))
                                                            .hover(|s| {
                                                                s.bg(theme.accent.opacity(0.3))
                                                            })
                                                            .on_mouse_down(
                                                                MouseButton::Right,
                                                                cx.listener(
                                                                    move |this,
                                                                          ev: &MouseDownEvent,
                                                                          _,
                                                                          cx| {
                                                                        this.transfer_context_menu =
                                                                            Some(
                                                                                TransferContextMenu {
                                                                                    position: ev
                                                                                        .position,
                                                                                    target:
                                                                                        TransferContextTarget::Peer {
                                                                                            download_id: Some(dl_id),
                                                                                            address:
                                                                                                addr_rc
                                                                                                    .clone(
                                                                                                    ),
                                                                                        },
                                                                                },
                                                                            );
                                                                        cx.notify();
                                                                    },
                                                                ),
                                                            )
                                                            .child(
                                                                div()
                                                                    .flex_1()
                                                                    .font_medium()
                                                                    .truncate()
                                                                    .child(format!("↳ {addr}")),
                                                            )
                                                            .child(
                                                                div()
                                                                    .w(px(140.0))
                                                                    .text_color(
                                                                        theme.muted_foreground,
                                                                    )
                                                                    .child(peer.status),
                                                            )
                                                            .child(
                                                                div()
                                                                    .w(px(85.0))
                                                                    .child(format_speed(
                                                                        peer.speed_bps,
                                                                    )),
                                                            )
                                                            .child(
                                                                div()
                                                                    .w(px(95.0))
                                                                    .text_color(
                                                                        theme.muted_foreground,
                                                                    )
                                                                    .child(format_bytes(
                                                                        peer.downloaded_bytes,
                                                                    )),
                                                            )
                                                    },
                                                )),
                                        )
                                    })
                            })),
                    ),
            )
            // Bottom aMule-style tabbed pane: Peers / Uploads / Details & Chunks
            .child(self.render_transfer_bottom_pane(selected_dl, bottom_tab, cx))
    }

    fn render_transfer_bottom_pane(
        &self,
        selected_dl: Option<DownloadItem>,
        bottom_tab: TransferBottomTab,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let theme = cx.theme().colors;
        let peer_count = selected_dl
            .as_ref()
            .map(|d| d.active_peers.len())
            .unwrap_or(0);
        let upload_count = self.uploads.len();

        v_flex()
            .h(px(230.0))
            .rounded_lg()
            .bg(theme.secondary)
            .border_1()
            .border_color(theme.border)
            .overflow_hidden()
            // Tab header bar
            .child(
                h_flex()
                    .w_full()
                    .px_3()
                    .py_1p5()
                    .gap_2()
                    .items_center()
                    .justify_between()
                    .border_b_1()
                    .border_color(theme.border)
                    .child(
                        h_flex()
                            .gap_1p5()
                            .child(
                                Button::new("tab-tr-peers")
                                    .xsmall()
                                    .with_variant(if bottom_tab == TransferBottomTab::Peers {
                                        gpui_kit::component::button::ButtonVariant::Primary
                                    } else {
                                        gpui_kit::component::button::ButtonVariant::Secondary
                                    })
                                    .label(format!("File Sources ({peer_count})"))
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.transfer_bottom_tab = TransferBottomTab::Peers;
                                        cx.notify();
                                    })),
                            )
                            .child(
                                Button::new("tab-tr-uploads")
                                    .xsmall()
                                    .with_variant(if bottom_tab == TransferBottomTab::Uploads {
                                        gpui_kit::component::button::ButtonVariant::Primary
                                    } else {
                                        gpui_kit::component::button::ButtonVariant::Secondary
                                    })
                                    .label(format!("Uploads ({upload_count})"))
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.transfer_bottom_tab = TransferBottomTab::Uploads;
                                        cx.notify();
                                    })),
                            )
                            .child(
                                Button::new("tab-tr-details")
                                    .xsmall()
                                    .with_variant(if bottom_tab == TransferBottomTab::Details {
                                        gpui_kit::component::button::ButtonVariant::Primary
                                    } else {
                                        gpui_kit::component::button::ButtonVariant::Secondary
                                    })
                                    .label("Details & Chunks")
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.transfer_bottom_tab = TransferBottomTab::Details;
                                        cx.notify();
                                    })),
                            ),
                    )
                    .when_some(selected_dl.as_ref(), |bar, dl| {
                        bar.child(
                            div()
                                .max_w(px(380.0))
                                .text_xs()
                                .text_color(theme.muted_foreground)
                                .truncate()
                                .child(dl.file_name.clone()),
                        )
                    }),
            )
            // Tab body
            .child(match bottom_tab {
                TransferBottomTab::Peers => {
                    let sel_dl_id = selected_dl.as_ref().map(|d| d.id);
                    let local_name = selected_dl
                        .as_ref()
                        .map(|d| d.file_name.clone())
                        .unwrap_or_default();
                    let peers = selected_dl
                        .as_ref()
                        .map(|d| d.active_peers.clone())
                        .unwrap_or_default();
                    v_flex()
                        .flex_1()
                        .min_h_0()
                        .bg(theme.background)
                        .child(
                            h_flex()
                                .w_full()
                                .px_3()
                                .py_1p5()
                                .bg(theme.secondary.opacity(0.6))
                                .border_b_1()
                                .border_color(theme.border)
                                .text_xs()
                                .font_semibold()
                                .text_color(theme.muted_foreground)
                                .child(div().w(px(165.0)).child("USER NAME"))
                                .child(div().w(px(78.0)).child("DOWNLOAD"))
                                .child(div().w(px(74.0)).child("SPEED"))
                                .child(div().w(px(130.0)).child("AVAILABLE PARTS"))
                                .child(div().w(px(110.0)).child("VERSION"))
                                .child(div().w(px(115.0)).child("STATUS"))
                                .child(div().w(px(82.0)).child("ORIGIN"))
                                .child(div().flex_1().child("REMOTE FILE NAME")),
                        )
                        .child(
                            v_flex()
                                .id("bottom-peers-scroll")
                                .flex_1()
                                .overflow_y_scrollbar()
                                .when(peers.is_empty(), |v| {
                                    v.child(
                                        div()
                                            .p_4()
                                            .text_xs()
                                            .text_color(theme.muted_foreground)
                                            .child(if selected_dl.is_some() {
                                                "No active file sources for the selected download yet."
                                            } else {
                                                "Select a download above to inspect its file sources."
                                            }),
                                    )
                                })
                                .children(peers.into_iter().enumerate().map(|(idx, p)| {
                                    let addr = p.address.clone();
                                    let addr_rc = addr.clone();
                                    let display_name = if p.user_name.is_empty() {
                                        addr.clone()
                                    } else {
                                        p.user_name.clone()
                                    };
                                    let dot_color = if p.status == "Downloading" {
                                        theme.success
                                    } else if p.status.starts_with("On Queue")
                                        || p.status.starts_with("Queued")
                                        || p.status == "Connecting"
                                    {
                                        theme.warning
                                    } else {
                                        theme.muted_foreground
                                    };
                                    let ver_label = if p.client_version.is_empty() {
                                        "Unknown".to_string()
                                    } else {
                                        p.client_version.clone()
                                    };
                                    let origin_label = if p.origin.is_empty() {
                                        "eD2K".to_string()
                                    } else {
                                        p.origin.clone()
                                    };
                                    let remote_mismatch = !p.remote_file_name.is_empty()
                                        && !local_name.is_empty()
                                        && p.remote_file_name != local_name;
                                    let remote_label = if p.remote_file_name.is_empty() {
                                        "[Unknown]".to_string()
                                    } else {
                                        p.remote_file_name.clone()
                                    };
                                    let parts = p.available_parts.clone();

                                    h_flex()
                                        .id(("bp-row", idx))
                                        .w_full()
                                        .px_3()
                                        .py_1()
                                        .items_center()
                                        .text_xs()
                                        .border_b_1()
                                        .border_color(theme.border)
                                        .hover(|s| s.bg(theme.accent.opacity(0.3)))
                                        .on_mouse_down(
                                            MouseButton::Right,
                                            cx.listener(move |this, ev: &MouseDownEvent, _, cx| {
                                                this.transfer_context_menu =
                                                    Some(TransferContextMenu {
                                                        position: ev.position,
                                                        target: TransferContextTarget::Peer {
                                                            download_id: sel_dl_id,
                                                            address: addr_rc.clone(),
                                                        },
                                                    });
                                                cx.notify();
                                            }),
                                        )
                                        .child(
                                            h_flex()
                                                .w(px(165.0))
                                                .pr_2()
                                                .gap_1p5()
                                                .items_center()
                                                .child(
                                                    div()
                                                        .w(px(7.0))
                                                        .h(px(7.0))
                                                        .flex_shrink_0()
                                                        .rounded_full()
                                                        .bg(dot_color),
                                                )
                                                .child(
                                                    div()
                                                        .flex_1()
                                                        .font_medium()
                                                        .truncate()
                                                        .child(display_name),
                                                ),
                                        )
                                        .child(
                                            div()
                                                .w(px(78.0))
                                                .text_color(theme.muted_foreground)
                                                .child(if p.downloaded_bytes > 0 {
                                                    format_bytes(p.downloaded_bytes)
                                                } else {
                                                    String::new()
                                                }),
                                        )
                                        .child(div().w(px(74.0)).child(if p.speed_bps > 0 {
                                            format_speed(p.speed_bps)
                                        } else {
                                            String::new()
                                        }))
                                        // Mini Available Parts bar (like aMule screenshot)
                                        .child(
                                            h_flex()
                                                .w(px(130.0))
                                                .pr_2()
                                                .child(
                                                    h_flex()
                                                        .w_full()
                                                        .h(px(11.0))
                                                        .gap(px(1.0))
                                                        .p(px(1.0))
                                                        .rounded(px(2.0))
                                                        .bg(theme.secondary)
                                                        .border_1()
                                                        .border_color(theme.border)
                                                        .when(parts.is_empty(), |b| {
                                                            b.child(
                                                                div()
                                                                    .flex_1()
                                                                    .h_full()
                                                                    .bg(theme
                                                                        .muted_foreground
                                                                        .opacity(0.25)),
                                                            )
                                                        })
                                                        .children(
                                                            parts.into_iter().take(48).map(
                                                                |has_part| {
                                                                    div().flex_1().h_full().bg(
                                                                        if has_part {
                                                                            theme.success
                                                                        } else {
                                                                            theme
                                                                                .muted_foreground
                                                                                .opacity(0.20)
                                                                        },
                                                                    )
                                                                },
                                                            ),
                                                        ),
                                                ),
                                        )
                                        .child(
                                            div()
                                                .w(px(110.0))
                                                .pr_1()
                                                .text_color(theme.muted_foreground)
                                                .truncate()
                                                .child(ver_label),
                                        )
                                        .child(
                                            div()
                                                .w(px(115.0))
                                                .pr_1()
                                                .text_color(theme.muted_foreground)
                                                .truncate()
                                                .child(p.status),
                                        )
                                        .child(
                                            div()
                                                .w(px(82.0))
                                                .pr_1()
                                                .text_color(theme.muted_foreground)
                                                .truncate()
                                                .child(origin_label),
                                        )
                                        .child(
                                            div()
                                                .flex_1()
                                                .min_w_0()
                                                .truncate()
                                                .text_color(if remote_mismatch {
                                                    theme.danger
                                                } else {
                                                    theme.muted_foreground
                                                })
                                                .child(remote_label),
                                        )
                                })),
                        )
                        .into_any_element()
                }
                TransferBottomTab::Uploads => v_flex()
                    .flex_1()
                    .min_h_0()
                    .bg(theme.background)
                    .child(
                        h_flex()
                            .w_full()
                            .px_3()
                            .py_1p5()
                            .bg(theme.secondary.opacity(0.6))
                            .border_b_1()
                            .border_color(theme.border)
                            .text_xs()
                            .font_semibold()
                            .text_color(theme.muted_foreground)
                            .child(div().w(px(170.0)).child("PEER ADDRESS"))
                            .child(div().flex_1().child("FILE NAME"))
                            .child(div().w(px(95.0)).child("SPEED"))
                            .child(div().w(px(105.0)).child("TRANSFERRED"))
                            .child(div().w(px(95.0)).child("STATUS")),
                    )
                    .child(
                        v_flex()
                            .id("bottom-uploads-scroll")
                            .flex_1()
                            .overflow_y_scrollbar()
                            .when(self.uploads.is_empty(), |v| {
                                v.child(
                                    div()
                                        .p_4()
                                        .text_xs()
                                        .text_color(theme.muted_foreground)
                                        .child("No peers currently downloading from you."),
                                )
                            })
                            .children(self.uploads.iter().enumerate().map(|(idx, u)| {
                                let addr = u.peer_address.clone();
                                let addr_rc = addr.clone();
                                h_flex()
                                    .id(("ul-row", idx))
                                    .w_full()
                                    .px_3()
                                    .py_1p5()
                                    .items_center()
                                    .text_xs()
                                    .border_b_1()
                                    .border_color(theme.border)
                                    .hover(|s| s.bg(theme.accent.opacity(0.3)))
                                    .on_mouse_down(
                                        MouseButton::Right,
                                        cx.listener(move |this, ev: &MouseDownEvent, _, cx| {
                                            this.transfer_context_menu = Some(TransferContextMenu {
                                                position: ev.position,
                                                target: TransferContextTarget::Peer {
                                                    download_id: None,
                                                    address: addr_rc.clone(),
                                                },
                                            });
                                            cx.notify();
                                        }),
                                    )
                                    .child(div().w(px(170.0)).font_medium().truncate().child(addr))
                                    .child(div().flex_1().truncate().child(u.file_name.clone()))
                                    .child(div().w(px(95.0)).child(format_speed(u.speed_bps)))
                                    .child(
                                        div()
                                            .w(px(105.0))
                                            .text_color(theme.muted_foreground)
                                            .child(format_bytes(u.transferred_bytes)),
                                    )
                                    .child(
                                        div()
                                            .w(px(95.0))
                                            .child(Tag::primary().small().child(u.status.clone())),
                                    )
                            })),
                    )
                    .into_any_element(),
                TransferBottomTab::Details => {
                    if let Some(dl) = selected_dl {
                        let chunks = dl.rmdf_chunk_states();
                        let hash_hex = dl.hash_hex();
                        let verified = chunks
                            .iter()
                            .filter(|&&c| c == RmdfChunkState::Verified)
                            .count();
                        let unverified = chunks
                            .iter()
                            .filter(|&&c| c == RmdfChunkState::Unverified)
                            .count();
                        let partial = chunks
                            .iter()
                            .filter(|&&c| c == RmdfChunkState::Partial)
                            .count();
                        let block_stats = dl
                            .bitmap
                            .as_ref()
                            .map(|bm| {
                                format!(
                                    "180 KiB Blocks: {}/{} • Residual Spans: {}",
                                    bm.completed_block_count(),
                                    bm.block_count,
                                    bm.residual_spans.len()
                                )
                            })
                            .unwrap_or_else(|| format!("Part Hashes: {}", dl.part_hashes.len()));

                        v_flex()
                            .flex_1()
                            .min_h_0()
                            .p_3()
                            .gap_2()
                            .bg(theme.background)
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(theme.muted_foreground)
                                    .truncate()
                                    .child(format!(
                                        "MD4: {}  |  AICH: {}  |  Last Complete: {}",
                                        hash_hex,
                                        dl.aich_hash.as_deref().unwrap_or("None"),
                                        format_unix_timestamp(dl.last_seen_complete.unwrap_or(0))
                                    )),
                            )
                            .child(
                                v_flex()
                                    .gap_1()
                                    .child(
                                        h_flex()
                                            .justify_between()
                                            .text_xs()
                                            .text_color(theme.muted_foreground)
                                            .child(format!(
                                                "Chunks ({} × 9.28 MiB): {} Verified, {} Unverified, {} Partial, {} Missing",
                                                chunks.len(),
                                                verified,
                                                unverified,
                                                partial,
                                                chunks.len() - verified - unverified - partial
                                            ))
                                            .child(block_stats),
                                    )
                                    .child(
                                        h_flex()
                                            .w_full()
                                            .h(px(16.0))
                                            .gap(px(2.0))
                                            .p(px(2.0))
                                            .rounded_sm()
                                            .bg(theme.secondary)
                                            .border_1()
                                            .border_color(theme.border)
                                            .children(chunks.into_iter().take(64).map(|state| {
                                                let color = match state {
                                                    RmdfChunkState::Verified => theme.success,
                                                    RmdfChunkState::Unverified => theme.info,
                                                    RmdfChunkState::Partial => theme.warning,
                                                    RmdfChunkState::Missing => {
                                                        theme.muted_foreground.opacity(0.25)
                                                    }
                                                };
                                                div().flex_1().h_full().rounded(px(2.0)).bg(color)
                                            })),
                                    ),
                            )
                            .child(
                                v_flex()
                                    .id("gaps-scroll")
                                    .flex_1()
                                    .overflow_y_scrollbar()
                                    .text_xs()
                                    .text_color(theme.muted_foreground)
                                    .when(dl.gaps.is_empty(), |v| {
                                        v.child("No missing gaps (complete).")
                                    })
                                    .children(dl.gaps.iter().enumerate().map(|(idx, g)| {
                                        let len = g.end.saturating_sub(g.start).saturating_add(1);
                                        let start_chunk = g.start / ED2K_CHUNK_SIZE;
                                        div().child(format!(
                                            "Gap #{idx}: {} .. {} ({}) [chunk {start_chunk}]",
                                            format_bytes(g.start),
                                            format_bytes(g.end),
                                            format_bytes(len)
                                        ))
                                    })),
                            )
                            .into_any_element()
                    } else {
                        div()
                            .p_4()
                            .text_xs()
                            .text_color(theme.muted_foreground)
                            .child("Select a download to inspect its chunk map and hashes.")
                            .into_any_element()
                    }
                }
            })
    }

    /// Floating right-click context menu overlay for Downloads and Peers (aMule-style).
    pub fn render_transfer_context_menu(
        &self,
        menu: TransferContextMenu,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let theme = cx.theme().colors;
        let x = menu.position.x.max(px(8.0));
        let y = menu.position.y.max(px(8.0));

        let menu_box = match menu.target {
            TransferContextTarget::Download(dl_id) => {
                let dl = self.downloads.iter().find(|d| d.id == dl_id).cloned();
                let is_exp = self.expanded_downloads.contains(&dl_id);
                let is_paused = dl
                    .as_ref()
                    .is_some_and(|d| d.status == DownloadStatus::Paused);
                let is_complete = dl
                    .as_ref()
                    .is_some_and(|d| d.status == DownloadStatus::Complete);
                let has_completed = self
                    .downloads
                    .iter()
                    .any(|d| d.status == DownloadStatus::Complete);
                let link = dl.as_ref().map(|d| d.ed2k_link()).unwrap_or_default();
                let magnet = dl.as_ref().map(|d| d.magnet_uri()).unwrap_or_default();
                let hash_hex = dl.as_ref().map(|d| d.hash_hex()).unwrap_or_default();
                let completed_path = dl
                    .as_ref()
                    .and_then(|d| d.source_met_path.clone())
                    .or_else(|| {
                        dl.as_ref().map(|d| {
                            std::path::PathBuf::from(&self.config.incoming_dir).join(&d.file_name)
                        })
                    });
                let incoming_dir = std::path::PathBuf::from(&self.config.incoming_dir);
                let cats = self.categories.clone();

                v_flex()
                    .w(px(225.0))
                    .p_1p5()
                    .gap_0p5()
                    .rounded_lg()
                    .bg(theme.popover)
                    .border_1()
                    .border_color(theme.border)
                    .shadow_lg()
                    .when(!is_complete, |m| {
                        m.child(self.ctx_menu_item(
                            "ctx-dl-resume-pause",
                            if is_paused { "Resume" } else { "Pause" },
                            false,
                            cx.listener(move |this, _, window, cx| {
                                this.transfer_context_menu = None;
                                let act = if is_paused {
                                    DownloadAction::Resume
                                } else {
                                    DownloadAction::Pause
                                };
                                this.trigger_download_action(dl_id, act, window, cx);
                            }),
                            cx,
                        ))
                    })
                    .child(self.ctx_menu_item(
                        "ctx-dl-peers",
                        if is_exp {
                            "Collapse Sources"
                        } else {
                            "Expand Sources"
                        },
                        false,
                        cx.listener(move |this, _, _, cx| {
                            this.transfer_context_menu = None;
                            if !this.expanded_downloads.remove(&dl_id) {
                                this.expanded_downloads.insert(dl_id);
                            }
                            cx.notify();
                        }),
                        cx,
                    ))
                    .child(self.ctx_menu_item(
                        "ctx-dl-details",
                        "File Details...",
                        false,
                        cx.listener(move |this, _, _, cx| {
                            this.transfer_context_menu = None;
                            this.file_details_dialog_id = Some(dl_id);
                            cx.notify();
                        }),
                        cx,
                    ))
                    .when(is_complete, |m| {
                        let open_file_path = completed_path.clone();
                        let open_dir_path = incoming_dir.clone();
                        m.child(div().h(px(1.0)).my_1().bg(theme.border))
                            .when_some(open_file_path, |m2, fp| {
                                m2.child(self.ctx_menu_item(
                                    "ctx-dl-open-file",
                                    "Open File",
                                    false,
                                    cx.listener(move |this, _, _, cx| {
                                        this.transfer_context_menu = None;
                                        this.open_path_in_os(&fp, cx);
                                    }),
                                    cx,
                                ))
                            })
                            .child(self.ctx_menu_item(
                                "ctx-dl-open-folder",
                                "Open Incoming Folder",
                                false,
                                cx.listener(move |this, _, _, cx| {
                                    this.transfer_context_menu = None;
                                    this.open_path_in_os(&open_dir_path, cx);
                                }),
                                cx,
                            ))
                    })
                    .child(div().h(px(1.0)).my_1().bg(theme.border))
                    .child(
                        div()
                            .px_2()
                            .py_0p5()
                            .text_xs()
                            .font_semibold()
                            .text_color(theme.muted_foreground)
                            .child("Priority"),
                    )
                    .children([
                        ("ctx-prio-auto", "  Auto", Priority::Auto),
                        ("ctx-prio-high", "  High", Priority::High),
                        ("ctx-prio-norm", "  Normal", Priority::Normal),
                        ("ctx-prio-low", "  Low", Priority::Low),
                    ]
                    .into_iter()
                    .map(|(id_s, label, prio)| {
                        self.ctx_menu_item(
                            id_s,
                            label,
                            false,
                            cx.listener(move |this, _, window, cx| {
                                this.transfer_context_menu = None;
                                this.trigger_download_action(
                                    dl_id,
                                    DownloadAction::SetPriority(prio),
                                    window,
                                    cx,
                                );
                            }),
                            cx,
                        )
                    }))
                    .when(!cats.is_empty(), |m| {
                        m.child(div().h(px(1.0)).my_1().bg(theme.border))
                            .child(
                                div()
                                    .px_2()
                                    .py_0p5()
                                    .text_xs()
                                    .font_semibold()
                                    .text_color(theme.muted_foreground)
                                    .child("Category"),
                            )
                            .child(self.ctx_menu_item(
                                "ctx-cat-0",
                                "  Uncategorized",
                                false,
                                cx.listener(move |this, _, window, cx| {
                                    this.transfer_context_menu = None;
                                    this.set_download_category(dl_id, 0, window, cx);
                                }),
                                cx,
                            ))
                            .children(cats.into_iter().take(6).map(|cat| {
                                let cid = cat.id;
                                let label = format!("  {}", cat.title);
                                self.ctx_menu_item_owned(
                                    SharedString::from(format!("ctx-cat-{cid}")),
                                    label,
                                    false,
                                    cx.listener(move |this, _, window, cx| {
                                        this.transfer_context_menu = None;
                                        this.set_download_category(dl_id, cid, window, cx);
                                    }),
                                    cx,
                                )
                            }))
                    })
                    .child(div().h(px(1.0)).my_1().bg(theme.border))
                    .child(self.ctx_menu_item(
                        "ctx-dl-copy-ed2k",
                        "Copy eD2K Link",
                        false,
                        cx.listener(move |this, _, _, cx| {
                            this.transfer_context_menu = None;
                            this.copy_text(link.clone(), "ed2k:// link", cx);
                        }),
                        cx,
                    ))
                    .child(self.ctx_menu_item(
                        "ctx-dl-copy-magnet",
                        "Copy Magnet URI",
                        false,
                        cx.listener(move |this, _, _, cx| {
                            this.transfer_context_menu = None;
                            this.copy_text(magnet.clone(), "magnet:? URI", cx);
                        }),
                        cx,
                    ))
                    .child(self.ctx_menu_item(
                        "ctx-dl-copy-md4",
                        "Copy MD4 Hash",
                        false,
                        cx.listener(move |this, _, _, cx| {
                            this.transfer_context_menu = None;
                            this.copy_text(hash_hex.clone(), "MD4 hash", cx);
                        }),
                        cx,
                    ))
                    .child(div().h(px(1.0)).my_1().bg(theme.border))
                    .child(self.ctx_menu_item(
                        "ctx-dl-drop-dead",
                        "Drop Unreachable Sources",
                        false,
                        cx.listener(move |this, _, window, cx| {
                            this.transfer_context_menu = None;
                            this.drop_unreachable_sources(dl_id, window, cx);
                        }),
                        cx,
                    ))
                    .when(has_completed, |m| {
                        m.child(self.ctx_menu_item(
                            "ctx-dl-clear-done",
                            "Clear Completed",
                            false,
                            cx.listener(|this, _, window, cx| {
                                this.transfer_context_menu = None;
                                this.clear_completed_downloads(window, cx);
                            }),
                            cx,
                        ))
                    })
                    .child(self.ctx_menu_item(
                        "ctx-dl-cancel",
                        "Cancel & Delete",
                        true,
                        cx.listener(move |this, _, window, cx| {
                            this.transfer_context_menu = None;
                            this.trigger_download_action(dl_id, DownloadAction::Remove, window, cx);
                        }),
                        cx,
                    ))
                    .into_any_element()
            }
            TransferContextTarget::Peer {
                download_id,
                address,
            } => {
                let addr_det = address.clone();
                let addr_fr = address.clone();
                let addr_msg = address.clone();
                let addr_drop = address.clone();
                let addr_cp = address.clone();
                v_flex()
                    .w(px(210.0))
                    .p_1p5()
                    .gap_0p5()
                    .rounded_lg()
                    .bg(theme.popover)
                    .border_1()
                    .border_color(theme.border)
                    .shadow_lg()
                    .child(
                        div()
                            .px_2()
                            .py_1()
                            .text_xs()
                            .font_semibold()
                            .text_color(theme.muted_foreground)
                            .truncate()
                            .child(format!("Peer {address}")),
                    )
                    .child(div().h(px(1.0)).my_0p5().bg(theme.border))
                    .child(self.ctx_menu_item(
                        "ctx-peer-details",
                        "Client Details...",
                        false,
                        cx.listener(move |this, _, _, cx| {
                            this.transfer_context_menu = None;
                            this.client_details_dialog_addr = Some(addr_det.clone());
                            cx.notify();
                        }),
                        cx,
                    ))
                    .child(self.ctx_menu_item(
                        "ctx-peer-add-friend",
                        "Add to Friends",
                        false,
                        cx.listener(move |this, _, window, cx| {
                            this.transfer_context_menu = None;
                            this.add_peer_to_friends(&addr_fr, window, cx);
                        }),
                        cx,
                    ))
                    .child(self.ctx_menu_item(
                        "ctx-peer-send-msg",
                        "Send Message",
                        false,
                        cx.listener(move |this, _, window, cx| {
                            this.transfer_context_menu = None;
                            this.send_message_to_peer(&addr_msg, window, cx);
                        }),
                        cx,
                    ))
                    .child(div().h(px(1.0)).my_0p5().bg(theme.border))
                    .when_some(download_id, |m, dl_id| {
                        m.child(self.ctx_menu_item(
                            "ctx-peer-drop",
                            "Drop Source",
                            true,
                            cx.listener(move |this, _, window, cx| {
                                this.transfer_context_menu = None;
                                this.drop_download_source(dl_id, addr_drop.clone(), window, cx);
                            }),
                            cx,
                        ))
                    })
                    .child(self.ctx_menu_item(
                        "ctx-peer-copy-addr",
                        "Copy Peer Address",
                        false,
                        cx.listener(move |this, _, _, cx| {
                            this.transfer_context_menu = None;
                            this.copy_text(addr_cp.clone(), "peer address", cx);
                        }),
                        cx,
                    ))
                    .into_any_element()
            }
        };

        // Fullscreen transparent backdrop to dismiss on outside click
        div()
            .id("transfer-ctx-backdrop")
            .absolute()
            .inset_0()
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|this, _, _, cx| {
                    this.transfer_context_menu = None;
                    cx.notify();
                }),
            )
            .on_mouse_down(
                MouseButton::Right,
                cx.listener(|this, _, _, cx| {
                    this.transfer_context_menu = None;
                    cx.notify();
                }),
            )
            .child(
                div()
                    .absolute()
                    .left(x)
                    .top(y)
                    .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
                    .on_mouse_down(MouseButton::Right, |_, _, cx| cx.stop_propagation())
                    .child(menu_box),
            )
    }

    fn ctx_menu_item(
        &self,
        id: &'static str,
        label: &'static str,
        danger: bool,
        on_click: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
        cx: &Context<Self>,
    ) -> impl IntoElement {
        self.ctx_menu_item_owned(SharedString::from(id), label.to_string(), danger, on_click, cx)
    }

    fn ctx_menu_item_owned(
        &self,
        id: SharedString,
        label: String,
        danger: bool,
        on_click: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
        cx: &Context<Self>,
    ) -> impl IntoElement {
        let theme = cx.theme().colors;
        div()
            .id(id)
            .w_full()
            .px_2p5()
            .py_1p5()
            .rounded_md()
            .text_xs()
            .font_medium()
            .cursor_pointer()
            .text_color(if danger {
                theme.danger
            } else {
                theme.popover_foreground
            })
            .hover(move |s| {
                s.bg(if danger {
                    theme.danger.opacity(0.14)
                } else {
                    theme.accent
                })
            })
            .on_click(on_click)
            .child(label)
    }

    /// aMule `CFileDetailDialog`-style modal overlay for a download item.
    pub fn render_file_details_dialog(
        &self,
        dl_id: u64,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let theme = cx.theme().colors;
        let dl = self.downloads.iter().find(|d| d.id == dl_id).cloned();

        let body: AnyElement = if let Some(dl) = dl {
            let link = dl.ed2k_link();
            let magnet = dl.magnet_uri();
            let hash_hex = dl.hash_hex();
            let chunks = dl.rmdf_chunk_states();
            let verified = chunks
                .iter()
                .filter(|&&c| c == RmdfChunkState::Verified)
                .count();
            let pct = dl.progress() * 100.0;
            let path_label = dl
                .source_met_path
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| format!("{}/{}", self.config.temp_dir, dl.file_name));

            v_flex()
                .gap_2p5()
                .child(self.detail_kv("File Name", dl.file_name.clone(), cx))
                .child(self.detail_kv("Path", path_label, cx))
                .child(self.detail_kv(
                    "Size / Completed",
                    format!(
                        "{} / {} ({pct:.1}%)",
                        format_bytes(dl.file_size),
                        format_bytes(dl.completed_bytes)
                    ),
                    cx,
                ))
                .child(self.detail_kv(
                    "Transferred / Speed",
                    format!(
                        "{} • {}",
                        format_bytes(dl.transferred),
                        format_speed(dl.speed_bps)
                    ),
                    cx,
                ))
                .child(self.detail_kv(
                    "Status / Priority",
                    format!("{} • {}", dl.status.label(), dl.priority.label()),
                    cx,
                ))
                .child(self.detail_kv(
                    "Sources",
                    format!(
                        "{} active / {} total",
                        dl.sources_active,
                        dl.active_peers.len().max(dl.sources_total as usize)
                    ),
                    cx,
                ))
                .child(self.detail_kv(
                    "Added / Last Complete",
                    format!(
                        "{}  |  {}",
                        format_unix_timestamp(dl.added_timestamp),
                        format_unix_timestamp(dl.last_seen_complete.unwrap_or(0))
                    ),
                    cx,
                ))
                .child(self.detail_kv("eD2K MD4 Hash", hash_hex, cx))
                .child(self.detail_kv(
                    "AICH Root Hash",
                    dl.aich_hash.clone().unwrap_or_else(|| "None".to_string()),
                    cx,
                ))
                .child(self.detail_kv(
                    "Chunks",
                    format!(
                        "{} verified / {} total ({} part hashes, {} gaps)",
                        verified,
                        chunks.len(),
                        dl.part_hashes.len(),
                        dl.gaps.len()
                    ),
                    cx,
                ))
                .child(
                    h_flex()
                        .pt_2()
                        .gap_2()
                        .child(
                            Button::new("fd-copy-ed2k")
                                .small()
                                .secondary()
                                .icon(Icon::new(IconName::Copy))
                                .label("Copy eD2K Link")
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    this.copy_text(link.clone(), "ed2k:// link", cx);
                                })),
                        )
                        .child(
                            Button::new("fd-copy-magnet")
                                .small()
                                .secondary()
                                .icon(Icon::new(IconName::Copy))
                                .label("Copy Magnet URI")
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    this.copy_text(magnet.clone(), "magnet:? URI", cx);
                                })),
                        ),
                )
                .into_any_element()
        } else {
            div()
                .text_xs()
                .text_color(theme.muted_foreground)
                .child("Download entry no longer exists.")
                .into_any_element()
        };

        div()
            .id("file-details-backdrop")
            .absolute()
            .inset_0()
            .bg(black().opacity(0.45))
            .flex()
            .items_center()
            .justify_center()
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|this, _, _, cx| {
                    this.file_details_dialog_id = None;
                    cx.notify();
                }),
            )
            .child(
                v_flex()
                    .w(px(580.0))
                    .max_w(px(640.0))
                    .p_5()
                    .gap_4()
                    .rounded_xl()
                    .bg(theme.popover)
                    .border_1()
                    .border_color(theme.border)
                    .shadow_lg()
                    .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
                    .child(
                        h_flex()
                            .w_full()
                            .items_center()
                            .justify_between()
                            .child(div().text_base().font_bold().child("File Details"))
                            .child(
                                Button::new("btn-close-fd")
                                    .xsmall()
                                    .ghost()
                                    .icon(Icon::new(IconName::Close))
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.file_details_dialog_id = None;
                                        cx.notify();
                                    })),
                            ),
                    )
                    .child(body),
            )
    }

    /// aMule `CClientDetailDialog`-style modal overlay for a peer/source.
    pub fn render_client_details_dialog(
        &self,
        addr: String,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let theme = cx.theme().colors;
        let peer_dl = self
            .downloads
            .iter()
            .find_map(|d| {
                d.active_peers
                    .iter()
                    .find(|p| p.address == addr)
                    .map(|p| (d.file_name.clone(), p.clone()))
            });
        let peer_ul = self.uploads.iter().find(|u| u.peer_address == addr).cloned();
        let parsed_ip_port = addr.rsplit_once(':').and_then(|(i, p)| {
            Some((i.parse::<std::net::Ipv4Addr>().ok()?, p.parse::<u16>().ok()?))
        });
        let friend = parsed_ip_port.and_then(|(ip, port)| {
            self.friends
                .iter()
                .find(|f| f.last_ip == Some(ip) && f.last_port == port)
                .cloned()
        });

        let addr_fr = addr.clone();
        let addr_msg = addr.clone();

        div()
            .id("client-details-backdrop")
            .absolute()
            .inset_0()
            .bg(black().opacity(0.45))
            .flex()
            .items_center()
            .justify_center()
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|this, _, _, cx| {
                    this.client_details_dialog_addr = None;
                    cx.notify();
                }),
            )
            .child(
                v_flex()
                    .w(px(480.0))
                    .p_5()
                    .gap_3()
                    .rounded_xl()
                    .bg(theme.popover)
                    .border_1()
                    .border_color(theme.border)
                    .shadow_lg()
                    .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
                    .child(
                        h_flex()
                            .w_full()
                            .items_center()
                            .justify_between()
                            .child(div().text_base().font_bold().child("Client Details"))
                            .child(
                                Button::new("btn-close-cd")
                                    .xsmall()
                                    .ghost()
                                    .icon(Icon::new(IconName::Close))
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.client_details_dialog_addr = None;
                                        cx.notify();
                                    })),
                            ),
                    )
                    .child(self.detail_kv("Peer Address", addr.clone(), cx))
                    .child(self.detail_kv(
                        "Friend Status",
                        match &friend {
                            Some(f) => format!(
                                "Friend ({}{})",
                                f.name,
                                if f.has_friend_slot {
                                    " • Friend Slot"
                                } else {
                                    ""
                                }
                            ),
                            None => "Not in Friends".to_string(),
                        },
                        cx,
                    ))
                    .when_some(peer_dl, |box_v, (fname, p)| {
                        box_v
                            .child(self.detail_kv("Downloading File", fname, cx))
                            .child(self.detail_kv("Download Status", p.status, cx))
                            .child(self.detail_kv(
                                "Download Speed / Bytes",
                                format!(
                                    "{} • {}",
                                    format_speed(p.speed_bps),
                                    format_bytes(p.downloaded_bytes)
                                ),
                                cx,
                            ))
                    })
                    .when_some(peer_ul, |box_v, u| {
                        box_v
                            .child(self.detail_kv("Uploading File", u.file_name, cx))
                            .child(self.detail_kv(
                                "Upload Speed / Bytes",
                                format!(
                                    "{} • {}",
                                    format_speed(u.speed_bps),
                                    format_bytes(u.transferred_bytes)
                                ),
                                cx,
                            ))
                    })
                    .child(
                        h_flex()
                            .pt_2()
                            .gap_2()
                            .child(
                                Button::new("cd-add-friend")
                                    .small()
                                    .secondary()
                                    .label("Add to Friends")
                                    .on_click(cx.listener(move |this, _, window, cx| {
                                        this.add_peer_to_friends(&addr_fr, window, cx);
                                    })),
                            )
                            .child(
                                Button::new("cd-send-msg")
                                    .small()
                                    .primary()
                                    .label("Send Message")
                                    .on_click(cx.listener(move |this, _, window, cx| {
                                        this.client_details_dialog_addr = None;
                                        this.send_message_to_peer(&addr_msg, window, cx);
                                    })),
                            ),
                    ),
            )
    }

    fn detail_kv(&self, key: &'static str, val: String, cx: &Context<Self>) -> impl IntoElement {
        let theme = cx.theme().colors;
        h_flex()
            .w_full()
            .gap_3()
            .items_start()
            .text_xs()
            .child(
                div()
                    .w(px(145.0))
                    .flex_shrink_0()
                    .font_semibold()
                    .text_color(theme.muted_foreground)
                    .child(key),
            )
            .child(div().flex_1().min_w_0().truncate().child(val))
    }
}

#[cfg(test)]
mod eta_tests {
    use super::format_remaining;
    use crate::rmule::{emule::import_single_file, model::DownloadStatus};

    #[test]
    fn remaining_time_handles_zero_speed_active_and_completed_transfers() {
        let dir = tempfile::tempdir().unwrap();
        let links = dir.path().join("links.txt");
        std::fs::write(
            &links,
            "ed2k://|file|example.bin|180|A448017AAF21D8525FC10AE87AA6729D|/",
        )
        .unwrap();
        let mut download = import_single_file(&links, 1).downloads.pop().unwrap();

        assert_eq!(format_remaining(&download), "180 B");
        download.speed_bps = 2;
        assert_eq!(format_remaining(&download), "180 B (1m30s)");
        download.completed_bytes = 180;
        assert_eq!(format_remaining(&download), "0 B");
        download.status = DownloadStatus::Complete;
        assert_eq!(format_remaining(&download), "Done");
    }
}
