use crate::rmule::model::{format_bytes, format_speed};
use crate::rmule::ui::RMuleApp;
use gpui_kit::component::{
    ActiveTheme, Sizable, StyledExt as _, h_flex, progress::Progress, scroll::ScrollableElement,
    v_flex,
};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;
use std::collections::BTreeMap;

impl RMuleApp {
    pub fn render_statistics_view(&self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let theme = cx.theme().colors;
        let total_dl_size: u64 = self.downloads.iter().map(|d| d.file_size).sum();
        let total_dl_completed: u64 = self.downloads.iter().map(|d| d.completed_bytes).sum();
        let total_uploaded: u64 = self.shared_files.iter().map(|f| f.transferred_total).sum();
        let total_shared_size: u64 = self.shared_files.iter().map(|f| f.file_size).sum();
        let total_srv_users: u64 = self.servers.iter().map(|s| u64::from(s.users)).sum();
        let total_srv_files: u64 = self.servers.iter().map(|s| u64::from(s.files)).sum();
        let verified_kad = self.kad_nodes.iter().filter(|n| n.verified).count();

        let mut type_counts: BTreeMap<String, usize> = BTreeMap::new();
        for d in &self.downloads {
            *type_counts.entry(d.file_type.clone()).or_default() += 1;
        }
        for s in &self.shared_files {
            *type_counts.entry(s.file_type.clone()).or_default() += 1;
        }
        let total_files = (self.downloads.len() + self.shared_files.len()).max(1);

        let stat_card = |title: &'static str, value: String, subtitle: String| {
            v_flex()
                .flex_1()
                .min_w(px(200.0))
                .p_4()
                .rounded_lg()
                .bg(theme.secondary)
                .border_1()
                .border_color(theme.border)
                .gap_1()
                .child(
                    div()
                        .text_xs()
                        .font_semibold()
                        .text_color(theme.muted_foreground)
                        .child(title),
                )
                .child(
                    div()
                        .text_xl()
                        .font_bold()
                        .text_color(theme.foreground)
                        .child(value),
                )
                .child(
                    div()
                        .text_xs()
                        .text_color(theme.muted_foreground)
                        .child(subtitle),
                )
        };

        let overall_dl_pct = if total_dl_size > 0 {
            (total_dl_completed as f64 / total_dl_size as f64 * 100.0) as f32
        } else {
            0.0
        };

        let samples = &self.stat_history;
        let max_dl = samples.iter().map(|s| s.dl_bps).max().unwrap_or(0).max(1024);
        let max_ul = samples.iter().map(|s| s.ul_bps).max().unwrap_or(0).max(1024);
        let max_peers = samples.iter().map(|s| s.active_peers).max().unwrap_or(0).max(4);
        let cur_dl = samples.last().map(|s| s.dl_bps).unwrap_or(0);
        let cur_ul = samples.last().map(|s| s.ul_bps).unwrap_or(0);
        let cur_peers = samples.last().map(|s| s.active_peers).unwrap_or(0);

        let render_chart_card =
            |title: &'static str, current_label: String, peak_label: String, bars: Vec<f32>, color: Hsla| {
                v_flex()
                    .flex_1()
                    .min_w(px(240.0))
                    .p_4()
                    .rounded_lg()
                    .bg(theme.secondary)
                    .border_1()
                    .border_color(theme.border)
                    .gap_2()
                    .child(
                        h_flex()
                            .justify_between()
                            .items_center()
                            .child(
                                div()
                                    .text_xs()
                                    .font_semibold()
                                    .text_color(theme.muted_foreground)
                                    .child(title),
                            )
                            .child(
                                div()
                                    .text_xs()
                                    .font_bold()
                                    .text_color(theme.foreground)
                                    .child(current_label),
                            ),
                    )
                    .child(
                        h_flex()
                            .w_full()
                            .h(px(72.0))
                            .items_end()
                            .gap(px(2.0))
                            .p(px(4.0))
                            .rounded_md()
                            .bg(theme.background)
                            .border_1()
                            .border_color(theme.border)
                            .children(bars.into_iter().map(|ratio| {
                                let h_px = (ratio.clamp(0.0, 1.0) * 60.0).max(2.0);
                                div()
                                    .flex_1()
                                    .h(px(h_px))
                                    .rounded_t(px(2.0))
                                    .bg(color)
                            })),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(theme.muted_foreground)
                            .child(peak_label),
                    )
            };

        let pad_len = 60usize.saturating_sub(samples.len());
        let mut dl_bars = vec![0.0f32; pad_len];
        let mut ul_bars = vec![0.0f32; pad_len];
        let mut peer_bars = vec![0.0f32; pad_len];
        for s in samples {
            dl_bars.push(s.dl_bps as f32 / max_dl as f32);
            ul_bars.push(s.ul_bps as f32 / max_ul as f32);
            peer_bars.push(s.active_peers as f32 / max_peers as f32);
        }

        v_flex()
            .id("stats-scroll")
            .size_full()
            .overflow_y_scrollbar()
            .p_6()
            .gap_5()
            .child(div().text_xl().font_bold().child("rMule Statistics & Live Graphs"))
            .child(
                h_flex()
                    .gap_4()
                    .flex_wrap()
                    .child(render_chart_card(
                        "DOWNLOAD SPEED (60s)",
                        format_speed(cur_dl),
                        format!("Scale peak: {}", format_speed(max_dl)),
                        dl_bars,
                        theme.success,
                    ))
                    .child(render_chart_card(
                        "UPLOAD SPEED (60s)",
                        format_speed(cur_ul),
                        format!("Scale peak: {}", format_speed(max_ul)),
                        ul_bars,
                        theme.primary,
                    ))
                    .child(render_chart_card(
                        "ACTIVE PEERS (60s)",
                        format!("{cur_peers} peer(s)"),
                        format!("Scale peak: {max_peers} peer(s)"),
                        peer_bars,
                        theme.info,
                    )),
            )
            .child(
                h_flex()
                    .gap_4()
                    .flex_wrap()
                    .child(stat_card(
                        "DOWNLOAD QUEUE",
                        format_bytes(total_dl_completed),
                        format!(
                            "of {} across {} transfer(s)",
                            format_bytes(total_dl_size),
                            self.downloads.len()
                        ),
                    ))
                    .child(stat_card(
                        "TOTAL UPLOADED",
                        format_bytes(total_uploaded),
                        format!(
                            "{} shared file(s) ({})",
                            self.shared_files.len(),
                            format_bytes(total_shared_size)
                        ),
                    ))
                    .child(stat_card(
                        "ED2K NETWORK POOL",
                        format!("{} servers", self.servers.len()),
                        format!("{total_srv_users} users • {total_srv_files} files"),
                    ))
                    .child(stat_card(
                        "KADEMLIA ROUTING",
                        format!("{} contacts", self.kad_nodes.len()),
                        format!(
                            "{verified_kad} verified • {} IPFilter rules",
                            self.ip_filter_rules.len()
                        ),
                    )),
            )
            .child(
                v_flex()
                    .p_4()
                    .rounded_lg()
                    .bg(theme.background)
                    .border_1()
                    .border_color(theme.border)
                    .gap_2()
                    .child(
                        h_flex()
                            .justify_between()
                            .child(div().text_sm().font_semibold().child("Aggregate Queue Completion"))
                            .child(
                                div()
                                    .text_sm()
                                    .font_bold()
                                    .text_color(theme.primary)
                                    .child(format!("{overall_dl_pct:.1}%")),
                            ),
                    )
                    .child(Progress::new("stats-total-dl-prog").value(overall_dl_pct)),
            )
            .child(
                v_flex()
                    .p_4()
                    .rounded_lg()
                    .bg(theme.background)
                    .border_1()
                    .border_color(theme.border)
                    .gap_3()
                    .child(
                        div()
                            .text_sm()
                            .font_semibold()
                            .child("File Type Distribution (Downloads + Shared)"),
                    )
                    .when(type_counts.is_empty(), |this| {
                        this.child(
                            div()
                                .text_xs()
                                .text_color(theme.muted_foreground)
                                .child("Add transfers/shared files or import data via Import (aMule/eMule) to view breakdown charts."),
                        )
                    })
                    .children(type_counts.into_iter().enumerate().map(|(i, (ftype, count))| {
                        let pct = (count as f32 / total_files as f32) * 100.0;
                        v_flex()
                            .gap_1()
                            .child(
                                h_flex()
                                    .justify_between()
                                    .text_xs()
                                    .child(div().font_medium().child(ftype))
                                    .child(
                                        div()
                                            .text_color(theme.muted_foreground)
                                            .child(format!("{count} file(s) ({pct:.0}%)")),
                                    ),
                            )
                            .child(Progress::new(("ftype-prog", i)).value(pct).small())
                    })),
            )
    }
}
