use crate::rmule::ipc::protocol::RpcRequest;
use crate::rmule::model::{
    DownloadItem, DownloadStatus, GapRange, Priority, SearchScope, format_bytes,
};
use crate::rmule::ui::RMuleApp;
use gpui_kit::component::{
    ActiveTheme, Icon, IconName, Sizable, StyledExt as _,
    button::{Button, ButtonVariants as _},
    h_flex,
    input::Input,
    progress::Progress,
    scroll::ScrollableElement,
    tag::Tag,
    v_flex,
};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;

impl RMuleApp {
    pub fn render_search_view(
        &self,
        _window: &mut Window,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let theme = cx.theme().colors;
        let active_scope = self.search_scope;
        let active_filter = self.search_type_filter.clone();
        let sort_col = self.search_sort_col;
        let sort_desc = self.search_sort_desc;
        let ed2k_online = self.ed2k_state == crate::rmule::model::ConnectionState::Connected;
        let kad_online = self.kad_state == crate::rmule::model::ConnectionState::Connected;
        let sessions = self.search_sessions.clone();
        let mut active_session = self
            .active_search_id
            .and_then(|id| sessions.iter().find(|s| s.id == id))
            .or_else(|| sessions.last())
            .cloned();

        // Parse optional client-side filters (Min MB, Max MB, Min Sources)
        let min_bytes: Option<u64> = self
            .search_min_mb_input
            .read(cx)
            .value()
            .trim()
            .parse::<f64>()
            .ok()
            .filter(|&v| v > 0.0)
            .map(|v| (v * 1024.0 * 1024.0) as u64);
        let max_bytes: Option<u64> = self
            .search_max_mb_input
            .read(cx)
            .value()
            .trim()
            .parse::<f64>()
            .ok()
            .filter(|&v| v > 0.0)
            .map(|v| (v * 1024.0 * 1024.0) as u64);
        let min_sources: Option<u32> = self
            .search_min_src_input
            .read(cx)
            .value()
            .trim()
            .parse::<u32>()
            .ok()
            .filter(|&v| v > 0);

        if let Some(ref mut sess) = active_session {
            if min_bytes.is_some() || max_bytes.is_some() || min_sources.is_some() {
                sess.results.retain(|r| {
                    min_bytes.is_none_or(|m| r.file_size >= m)
                        && max_bytes.is_none_or(|m| r.file_size <= m)
                        && min_sources.is_none_or(|m| r.sources >= m)
                });
            }
            if let Some(col) = sort_col {
                sess.results.sort_by(|a, b| {
                    let ord = match col {
                        crate::rmule::ui::SearchSortColumn::Name => {
                            a.file_name.to_ascii_lowercase().cmp(&b.file_name.to_ascii_lowercase())
                        }
                        crate::rmule::ui::SearchSortColumn::Size => a.file_size.cmp(&b.file_size),
                        crate::rmule::ui::SearchSortColumn::Sources => a
                            .sources
                            .cmp(&b.sources)
                            .then_with(|| a.complete_sources.cmp(&b.complete_sources)),
                    };
                    let primary = if sort_desc { ord.reverse() } else { ord };
                    primary.then_with(|| a.file_name.cmp(&b.file_name))
                });
            }
        }

        let sort_label = |base: &str, col: crate::rmule::ui::SearchSortColumn| -> String {
            if sort_col == Some(col) {
                format!("{base} {}", if sort_desc { "▼" } else { "▲" })
            } else {
                base.to_string()
            }
        };

        let scopes = [
            SearchScope::GlobalServers,
            SearchScope::LocalServer,
            SearchScope::Kad,
            SearchScope::LocalLibrary,
        ];
        // Exact aMule Search file type list: (display label, eD2K protocol FT_FILETYPE value)
        let types: &[(&str, &str)] = &[
            ("Any", "All"),
            ("Archive", "Arc"),
            ("Audio", "Audio"),
            ("CD-Images", "Iso"),
            ("Pictures", "Image"),
            ("Programs", "Pro"),
            ("Texts", "Doc"),
            ("Videos", "Video"),
            ("eMule Collection", "emulecollection"),
        ];

        // Track all 4 aMule file history states: Downloading/Queued, Known/Shared/Complete, Cancelled
        let existing_hashes: std::collections::HashMap<[u8; 16], DownloadStatus> = self
            .downloads
            .iter()
            .map(|d| (d.file_hash, d.status.clone()))
            .collect();
        let shared_hashes: std::collections::HashSet<[u8; 16]> =
            self.shared_files.iter().map(|s| s.file_hash).collect();
        let cancelled_hashes: std::collections::HashSet<[u8; 16]> =
            self.cancelled_hashes.iter().copied().collect();

        v_flex()
            .size_full()
            .p_4()
            .gap_3()
            // Search input + action bar
            .child(
                v_flex()
                    .w_full()
                    .p_3()
                    .gap_2p5()
                    .rounded_lg()
                    .border_1()
                    .border_color(theme.border)
                    .bg(theme.secondary.opacity(0.45))
                    .child(
                        h_flex()
                            .w_full()
                            .gap_2()
                            .items_center()
                            .child(Input::new(&self.search_query_input).flex_1())
                            .child(Input::new(&self.search_min_mb_input).small().w(px(74.0)))
                            .child(Input::new(&self.search_max_mb_input).small().w(px(74.0)))
                            .child(Input::new(&self.search_min_src_input).small().w(px(74.0)))
                            .child(
                                Button::new("btn-run-search")
                                    .primary()
                                    .icon(Icon::new(IconName::Search))
                                    .label("Search")
                                    .on_click(cx.listener(|this, _, window, cx| {
                                        this.start_search(window, cx);
                                    })),
                            ),
                    )
                    // Search scope selector (Global Servers / Local Server / Kad / Local Files)
                    .child(
                        h_flex()
                            .w_full()
                            .gap_3()
                            .flex_wrap()
                            .items_center()
                            .child(
                                h_flex()
                                    .gap_1()
                                    .items_center()
                                    .child(
                                        div()
                                            .text_xs()
                                            .font_semibold()
                                            .text_color(theme.muted_foreground)
                                            .mr_1()
                                            .child("METHOD:"),
                                    )
                                    .children(scopes.into_iter().map(|sc| {
                                        let selected = active_scope == sc;
                                        let lbl = match sc {
                                            SearchScope::Kad if !kad_online => {
                                                "Kad (Offline)".to_string()
                                            }
                                            SearchScope::GlobalServers if !ed2k_online => {
                                                "Global Servers (Offline)".to_string()
                                            }
                                            SearchScope::LocalServer if !ed2k_online => {
                                                "Local Server (Offline)".to_string()
                                            }
                                            _ => sc.label().to_string(),
                                        };
                                        Button::new(SharedString::from(format!(
                                            "scope-{}",
                                            sc.short_label()
                                        )))
                                        .xsmall()
                                        .with_variant(if selected {
                                            gpui_kit::component::button::ButtonVariant::Primary
                                        } else {
                                            gpui_kit::component::button::ButtonVariant::Secondary
                                        })
                                        .label(lbl)
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            this.search_scope = sc;
                                            cx.notify();
                                        }))
                                    })),
                            )
                            .child(
                                h_flex()
                                    .gap_1()
                                    .items_center()
                                    .child(
                                        div()
                                            .text_xs()
                                            .font_semibold()
                                            .text_color(theme.muted_foreground)
                                            .mr_1()
                                            .child("TYPE:"),
                                    )
                                    .children(types.iter().map(|&(label, proto_val)| {
                                        let selected = active_filter == proto_val;
                                        Button::new(SharedString::from(format!("ftype-{proto_val}")))
                                            .xsmall()
                                            .with_variant(if selected {
                                                gpui_kit::component::button::ButtonVariant::Primary
                                            } else {
                                                gpui_kit::component::button::ButtonVariant::Secondary
                                            })
                                            .label(label)
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                this.search_type_filter = proto_val.to_string();
                                                cx.notify();
                                            }))
                                    })),
                            ),
                    ),
            )
            // Closable Search Result Tabs Strip
            .when(!sessions.is_empty(), |parent| {
                let active_id = active_session.as_ref().map(|s| s.id);
                let multi = sessions.len() > 1;
                parent.child(
                    h_flex()
                        .w_full()
                        .gap_1p5()
                        .items_center()
                        .flex_wrap()
                        .children(sessions.iter().map(|sess| {
                            let sid = sess.id;
                            let is_active = Some(sid) == active_id;
                            let badge = if sess.in_progress {
                                format!("{}%", sess.progress)
                            } else {
                                format!("{}", sess.results.len())
                            };
                            h_flex()
                                .id(("search-tab", sid as usize))
                                .px_2p5()
                                .py_1()
                                .gap_1p5()
                                .items_center()
                                .rounded_md()
                                .border_1()
                                .cursor_pointer()
                                .border_color(if is_active {
                                    theme.primary
                                } else {
                                    theme.border
                                })
                                .bg(if is_active {
                                    theme.primary.opacity(0.14)
                                } else {
                                    theme.secondary.opacity(0.6)
                                })
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    this.active_search_id = Some(sid);
                                    cx.notify();
                                }))
                                .child(Tag::info().small().child(sess.scope.short_label()))
                                .child(
                                    div()
                                        .text_xs()
                                        .font_semibold()
                                        .text_color(theme.foreground)
                                        .max_w(px(150.0))
                                        .truncate()
                                        .child(sess.query.clone()),
                                )
                                .child(
                                    div()
                                        .text_xs()
                                        .text_color(theme.muted_foreground)
                                        .child(format!("({badge})")),
                                )
                                .child(
                                    Button::new(("close-search-tab", sid as usize))
                                        .xsmall()
                                        .ghost()
                                        .icon(Icon::new(IconName::Close))
                                        .on_click(cx.listener(move |this, _, window, cx| {
                                            if this.daemon_pid.is_some() {
                                                this.dispatch_rpc(
                                                    RpcRequest::CloseSearch { search_id: sid },
                                                    window,
                                                    cx,
                                                );
                                            } else {
                                                this.search_sessions.retain(|s| s.id != sid);
                                                if this.active_search_id == Some(sid) {
                                                    this.active_search_id =
                                                        this.search_sessions.last().map(|s| s.id);
                                                }
                                                cx.notify();
                                            }
                                        })),
                                )
                        }))
                        .when(multi, |bar| {
                            bar.child(
                                Button::new("btn-close-all-searches")
                                    .xsmall()
                                    .ghost()
                                    .label("Close All")
                                    .on_click(cx.listener(|this, _, window, cx| {
                                        if this.daemon_pid.is_some() {
                                            this.dispatch_rpc(
                                                RpcRequest::CloseAllSearches,
                                                window,
                                                cx,
                                            );
                                        } else {
                                            this.search_sessions.clear();
                                            this.active_search_id = None;
                                            cx.notify();
                                        }
                                    })),
                            )
                        }),
                )
            })
            // Active Search Progress Bar & Status
            .when_some(active_session.clone(), |parent, sess| {
                let sid = sess.id;
                parent.child(
                    v_flex()
                        .w_full()
                        .px_3()
                        .py_2()
                        .gap_1p5()
                        .rounded_md()
                        .border_1()
                        .border_color(theme.border)
                        .bg(theme.secondary.opacity(0.35))
                        .child(
                            h_flex()
                                .w_full()
                                .justify_between()
                                .items_center()
                                .gap_2()
                                .child(
                                    h_flex()
                                        .gap_2()
                                        .items_center()
                                        .child(
                                            div()
                                                .text_xs()
                                                .font_semibold()
                                                .text_color(theme.foreground)
                                                .child(format!(
                                                    "[{}] \"{}\"",
                                                    sess.scope.label(),
                                                    sess.query
                                                )),
                                        )
                                        .child(
                                            div()
                                                .text_xs()
                                                .text_color(theme.muted_foreground)
                                                .child(sess.status_text.clone()),
                                        ),
                                )
                                .child(
                                    h_flex()
                                        .gap_2()
                                        .items_center()
                                        .child(
                                            div()
                                                .text_xs()
                                                .font_semibold()
                                                .text_color(if sess.in_progress {
                                                    theme.primary
                                                } else {
                                                    theme.muted_foreground
                                                })
                                                .child(format!("{}%", sess.progress)),
                                        )
                                        .when(sess.in_progress, |bar| {
                                            bar.child(
                                                Button::new(("stop-search", sid as usize))
                                                    .xsmall()
                                                    .danger()
                                                    .icon(Icon::new(IconName::Square))
                                                    .label("Stop")
                                                    .on_click(cx.listener(
                                                        move |this, _, window, cx| {
                                                            if this.daemon_pid.is_some() {
                                                                this.dispatch_rpc(
                                                                    RpcRequest::StopSearch {
                                                                        search_id: sid,
                                                                    },
                                                                    window,
                                                                    cx,
                                                                );
                                                            }
                                                        },
                                                    )),
                                            )
                                        }),
                                ),
                        )
                        .child(
                            Progress::new(("search-progress", sid as usize))
                                .value(f32::from(sess.progress)),
                        ),
                )
            })
            // Search Results Table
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
                            .gap_2()
                            .bg(theme.secondary)
                            .border_b_1()
                            .border_color(theme.border)
                            .text_xs()
                            .font_semibold()
                            .text_color(theme.muted_foreground)
                            .child(
                                div()
                                    .id("hdr-search-sort-name")
                                    .flex_1()
                                    .min_w(px(180.0))
                                    .cursor_pointer()
                                    .text_color(if sort_col == Some(crate::rmule::ui::SearchSortColumn::Name) {
                                        theme.foreground
                                    } else {
                                        theme.muted_foreground
                                    })
                                    .hover(|s| s.text_color(theme.foreground))
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        let col = crate::rmule::ui::SearchSortColumn::Name;
                                        if this.search_sort_col == Some(col) {
                                            this.search_sort_desc = !this.search_sort_desc;
                                        } else {
                                            this.search_sort_col = Some(col);
                                            this.search_sort_desc = false; // A -> Z
                                        }
                                        cx.notify();
                                    }))
                                    .child(sort_label("FILE NAME", crate::rmule::ui::SearchSortColumn::Name)),
                            )
                            .child(
                                div()
                                    .id("hdr-search-sort-size")
                                    .w(px(92.0))
                                    .flex_shrink_0()
                                    .cursor_pointer()
                                    .text_color(if sort_col == Some(crate::rmule::ui::SearchSortColumn::Size) {
                                        theme.foreground
                                    } else {
                                        theme.muted_foreground
                                    })
                                    .hover(|s| s.text_color(theme.foreground))
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        let col = crate::rmule::ui::SearchSortColumn::Size;
                                        if this.search_sort_col == Some(col) {
                                            this.search_sort_desc = !this.search_sort_desc;
                                        } else {
                                            this.search_sort_col = Some(col);
                                            this.search_sort_desc = true; // largest first
                                        }
                                        cx.notify();
                                    }))
                                    .child(sort_label("SIZE", crate::rmule::ui::SearchSortColumn::Size)),
                            )
                            .child(div().w(px(86.0)).flex_shrink_0().child("TYPE"))
                            .child(
                                div()
                                    .id("hdr-search-sort-sources")
                                    .w(px(96.0))
                                    .flex_shrink_0()
                                    .cursor_pointer()
                                    .text_color(if sort_col == Some(crate::rmule::ui::SearchSortColumn::Sources) {
                                        theme.foreground
                                    } else {
                                        theme.muted_foreground
                                    })
                                    .hover(|s| s.text_color(theme.foreground))
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        let col = crate::rmule::ui::SearchSortColumn::Sources;
                                        if this.search_sort_col == Some(col) {
                                            this.search_sort_desc = !this.search_sort_desc;
                                        } else {
                                            this.search_sort_col = Some(col);
                                            this.search_sort_desc = true; // most sources first
                                        }
                                        cx.notify();
                                    }))
                                    .child(sort_label("SOURCES", crate::rmule::ui::SearchSortColumn::Sources)),
                            )
                            .child(div().w(px(140.0)).flex_shrink_0().child("SERVER / ORIGIN"))
                            .child(div().w(px(110.0)).flex_shrink_0().child("ACTION")),
                    )
                    .child(
                        v_flex()
                            .id("search-results-scroll")
                            .flex_1()
                            .overflow_y_scrollbar()
                            .when(active_session.is_none(), |this| {
                                this.child(
                                    v_flex()
                                        .p_8()
                                        .gap_2()
                                        .child(
                                            div()
                                                .text_sm()
                                                .font_semibold()
                                                .text_color(theme.foreground)
                                                .child("Ready to search eD2K / Kad / Local Library"),
                                        )
                                        .child(
                                            div()
                                                .text_xs()
                                                .text_color(theme.muted_foreground)
                                                .child("Choose Global Servers (UDP across all servers), Local Server (TCP on connected server), Kad, or Local Files, then enter a keyword and click Search. Each search opens in its own closable tab with a live progress bar."),
                                        ),
                                )
                            })
                            .when_some(active_session, |list, sess| {
                                if sess.results.is_empty() {
                                    list.child(
                                        div()
                                            .p_8()
                                            .text_sm()
                                            .text_color(theme.muted_foreground)
                                            .child(if sess.in_progress {
                                                "Searching eD2K network... results will stream in as servers respond."
                                            } else {
                                                "No matching files returned for this search. Try Global Servers or a broader keyword."
                                            }),
                                    )
                                } else {
                                    list.children(sess.results.into_iter().enumerate().map(|(idx, r)| {
                                        let res_clone = r.clone();
                                        let dl_state = existing_hashes.get(&r.file_hash).cloned();
                                        let is_shared = shared_hashes.contains(&r.file_hash);
                                        let is_cancelled = cancelled_hashes.contains(&r.file_hash);
                                        let (row_bg, name_color, status_badge): (Hsla, Hsla, Option<(&'static str, bool, bool)>) =
                                            match (&dl_state, is_shared, is_cancelled) {
                                                (Some(DownloadStatus::Downloading), _, _) => (
                                                    theme.primary.opacity(0.11),
                                                    theme.primary,
                                                    Some(("DOWNLOADING", false, false)),
                                                ),
                                                (Some(DownloadStatus::Waiting | DownloadStatus::Paused), _, _) => (
                                                    theme.info.opacity(0.10),
                                                    theme.info,
                                                    Some(("QUEUED", false, false)),
                                                ),
                                                (Some(DownloadStatus::Complete), _, _) | (_, true, _) => (
                                                    theme.success.opacity(0.10),
                                                    theme.success,
                                                    Some(("KNOWN / DOWNLOADED", true, false)),
                                                ),
                                                (_, false, true) => (
                                                    theme.warning.opacity(0.12),
                                                    theme.warning,
                                                    Some(("CANCELLED", false, true)),
                                                ),
                                                _ => (theme.background, theme.foreground, None),
                                            };
                                        h_flex()
                                            .id(("search-row", idx))
                                            .w_full()
                                            .px_3()
                                            .py_2()
                                            .gap_2()
                                            .items_center()
                                            .bg(row_bg)
                                            .border_b_1()
                                            .border_color(theme.border)
                                            .child(
                                                v_flex()
                                                    .flex_1()
                                                    .min_w(px(180.0))
                                                    .overflow_hidden()
                                                    .child(
                                                        h_flex()
                                                            .gap_1p5()
                                                            .items_center()
                                                            .overflow_hidden()
                                                            .child(
                                                                div()
                                                                    .text_sm()
                                                                    .font_medium()
                                                                    .text_color(name_color)
                                                                    .truncate()
                                                                    .child(r.file_name.clone()),
                                                            )
                                                            .when_some(status_badge, |row, (label, is_ok, is_warn)| {
                                                                let tag = if is_ok {
                                                                    Tag::success().small().child(label)
                                                                } else if is_warn {
                                                                    Tag::warning().small().child(label)
                                                                } else {
                                                                    Tag::info().small().child(label)
                                                                };
                                                                row.child(tag)
                                                            }),
                                                    )
                                                    .child(
                                                        div()
                                                            .text_xs()
                                                            .text_color(theme.muted_foreground)
                                                            .truncate()
                                                            .child(r.hash_hex()),
                                                    ),
                                            )
                                            .child(
                                                div()
                                                    .w(px(92.0))
                                                    .flex_shrink_0()
                                                    .text_xs()
                                                    .child(format_bytes(r.file_size)),
                                            )
                                            .child(
                                                div()
                                                    .w(px(86.0))
                                                    .flex_shrink_0()
                                                    .child(
                                                        Tag::secondary()
                                                            .small()
                                                            .child(crate::rmule::model::file_type_display_label(&r.file_type)),
                                                    ),
                                            )
                                            .child(
                                                div()
                                                    .w(px(96.0))
                                                    .flex_shrink_0()
                                                    .text_xs()
                                                    .font_medium()
                                                    .child(format!("{} ({})", r.sources, r.complete_sources)),
                                            )
                                            .child(
                                                div()
                                                    .w(px(140.0))
                                                    .flex_shrink_0()
                                                    .overflow_hidden()
                                                    .text_xs()
                                                    .text_color(theme.muted_foreground)
                                                    .truncate()
                                                    .child(r.origin.clone()),
                                            )
                                            .child(
                                                div().w(px(110.0)).flex_shrink_0().child(
                                                    Button::new(("search-dl", idx))
                                                        .xsmall()
                                                        .with_variant(match dl_state {
                                                            Some(DownloadStatus::Complete) => {
                                                                gpui_kit::component::button::ButtonVariant::Success
                                                            }
                                                            Some(_) => {
                                                                gpui_kit::component::button::ButtonVariant::Secondary
                                                            }
                                                            None => {
                                                                gpui_kit::component::button::ButtonVariant::Primary
                                                            }
                                                        })
                                                        .icon(Icon::new(IconName::ArrowDown))
                                                        .label(match dl_state {
                                                            Some(DownloadStatus::Complete) => "Complete",
                                                            Some(DownloadStatus::Downloading) => "Downloading",
                                                            Some(_) => "Resume",
                                                            None => "Download",
                                                        })
                                                        .on_click(cx.listener(move |this, _, window, cx| {
                                                            if this.daemon_pid.is_some() {
                                                                this.dispatch_rpc(
                                                                    RpcRequest::StartDownloadFromSearch {
                                                                        file_name: res_clone.file_name.clone(),
                                                                        file_size: res_clone.file_size,
                                                                        file_hash: res_clone.file_hash,
                                                                        file_type: res_clone.file_type.clone(),
                                                                        sources: res_clone.sources,
                                                                    },
                                                                    window,
                                                                    cx,
                                                                );
                                                            } else if !this
                                                                .downloads
                                                                .iter()
                                                                .any(|d| d.file_hash == res_clone.file_hash)
                                                            {
                                                                let id = this.alloc_id();
                                                                let gaps = if res_clone.file_size > 0 {
                                                                    vec![GapRange {
                                                                        start: 0,
                                                                        end: res_clone.file_size - 1,
                                                                    }]
                                                                } else {
                                                                    Vec::new()
                                                                };
                                                                this.downloads.push(DownloadItem {
                                                                    id,
                                                                    file_name: res_clone.file_name.clone(),
                                                                    part_file_name: Some(format!(
                                                                        "{}.rmpart",
                                                                        res_clone.hash_hex()
                                                                    )),
                                                                    source_met_path: None,
                                                                    file_hash: res_clone.file_hash,
                                                                    part_hashes: Vec::new(),
                                                                    aich_hash: None,
                                                                    file_size: res_clone.file_size,
                                                                    transferred: 0,
                                                                    completed_bytes: 0,
                                                                    gaps,
                                                                    status: DownloadStatus::Waiting,
                                                                    priority: Priority::Normal,
                                                                    category: 0,
                                                                    file_type: res_clone.file_type.clone(),
                                                                    speed_bps: 0,
                                                                    sources_total: res_clone.sources,
                                                                    sources_active: 0,
                                                                    active_peers: Vec::new(),
                                                                    last_seen_complete: None,
                                                                    added_timestamp: chrono::Utc::now()
                                                                        .timestamp()
                                                                        as u32,
                                                                    raw_tags: Vec::new(),
                                                                    bitmap: Some(
                                                                        crate::rmule::storage::bitmap::TransferBitmap::new(
                                                                            res_clone.file_size,
                                                                        ),
                                                                    ),
                                                                    is_native_rmdl: true,
                                                                });
                                                                this.selected_download_id = Some(id);
                                                                this.set_banner(
                                                                    format!("Queued {} for download.", res_clone.file_name),
                                                                    false,
                                                                );
                                                                cx.notify();
                                                            }
                                                        })),
                                                ),
                                            )
                                    }))
                                }
                            }),
                    ),
            )
    }
}
