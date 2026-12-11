use crate::rmule::ui::{NavTab, RMuleApp};
use gpui_kit::component::{
    ActiveTheme, Icon, IconName, Sizable, StyledExt as _,
    button::{Button, ButtonVariants as _},
    h_flex,
    input::Input,
    scroll::ScrollableElement,
    tag::Tag,
    v_flex,
};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;
use std::path::PathBuf;

impl RMuleApp {
    pub fn render_import_view(&self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let theme = cx.theme().colors;
        let detected_dirs = self.detected_amule_dirs.clone();
        let report = self.last_import_report.clone();

        let steps = [
            (
                "1",
                "定位原有 aMule 配置目录（只读安全）",
                "macOS 默认位于 ~/Library/Application Support/aMule，Linux 默认位于 ~/.aMule，Windows 默认位于 %APPDATA%\\aMule。rMule 仅以只读方式解析其中的配置和任务元数据，不会修改或删除任何原始文件。",
            ),
            (
                "2",
                "选择整目录导入或按需单文件导入",
                "推荐点击「Import aMule Directory...」一次性导入整个目录；若只需迁移部分数据，点击「Import Individual File(s)...」单独选择 server.met、*.part.met、known.met、nodes.dat 或 emfriends.met（rMule 原生使用 rmule.toml，无需导入 amule.conf）。",
            ),
            (
                "3",
                "核对导入结果与临时目录路径",
                "导入时自动按 MD4 哈希 / IP:Port / KadID 去重合并，并在下方显示解析明细与警告。若导入了未完成下载（Temp/*.part.met），请前往 Preferences 核对 Temp Directory 并保存为 rmule.toml。",
            ),
        ];

        let formats = [
            ("server.met (+ .old)", "导入 eD2K 服务器列表（IP、端口、在线人数、文件数）", "Networks -> Servers", "Binary 0x0E/0xE0"),
            ("staticservers.dat", "导入静态常驻服务器及优先级列表", "Networks -> Servers", "Text"),
            ("Temp/*.part.met", "导入未完成下载、MD4 哈希、Gap 区间与 9.28 MiB 分块图（自动 .bak 回退）", "Transfers (→ RMDF)", "Binary 0xE0/0xE2"),
            ("known.met", "导入已知与共享文件索引及历史上传量统计", "Shared Files", "Binary 0x0E/0x0F"),
            ("known2_64.met", "导入 AICH SHA-1 分块校验哈希树集合", "Shared Files", "Binary 0x02"),
            ("nodes.dat", "导入 Kademlia (Kad) 路由表节点（兼容 v0/v1/v2/v3）", "Networks -> Kad", "Binary Kad"),
            ("clients.met", "导入历史 Peer 积分数据库（上传/下载累计、积分倍率、公钥）", "Networks -> Credits", "Binary 0x11/0x12"),
            ("preferences.dat / cryptkey.dat", "导入永久 UserHash 与 RSA-384 安全身份密钥", "Networks -> Credits", "Binary / DER"),
            ("cancelled.met", "导入历史取消文件 MD4 记录（防误重下）", "Transfers", "Binary 0x21/0x22"),
            ("emfriends.met", "导入好友列表、UserHash 与最后在线地址", "Friends", "Binary 0x0E"),
            ("shareddir.dat / addresses.dat", "导入共享目录与 server.met 更新源 URL", "Shared / Networks", "Text"),
            ("ipfilter.dat", "导入 IP 过滤/屏蔽区间规则（支持实时 IP 校验）", "Networks -> IPFilter", "Text"),
            ("ed2k:// links", "从文本文件或顶部工具栏导入文件/服务器链接", "Transfers / Networks", "URI"),
        ];

        v_flex()
            .id("import-scroll")
            .size_full()
            .overflow_y_scrollbar()
            .p_6()
            .gap_5()
            .child(
                h_flex()
                    .gap_3()
                    .items_center()
                    .child(
                        img("icons/rmule-icon-96.png")
                            .w(px(44.0))
                            .h(px(44.0))
                            .rounded_lg()
                            .overflow_hidden(),
                    )
                    .child(
                        v_flex()
                            .gap_1()
                            .child(
                                div()
                                    .text_xl()
                                    .font_bold()
                                    .text_color(theme.foreground)
                                    .child("Import from aMule (aMule 数据导入)"),
                            )
                            .child(
                                div()
                                    .text_sm()
                                    .text_color(theme.muted_foreground)
                                    .child("rMule 的独立 aMule 兼容导入模块（src/rmule/amule）：支持只读导入整套 aMule 目录或单个 .met / .dat / .conf 文件。"),
                            ),
                    ),
            )
            // How-to step-by-step guide card
            .child(
                v_flex()
                    .p_4()
                    .rounded_lg()
                    .bg(theme.background)
                    .border_1()
                    .border_color(theme.border)
                    .gap_3()
                    .child(
                        h_flex()
                            .gap_2()
                            .items_center()
                            .child(Icon::new(IconName::Info).text_color(theme.info))
                            .child(
                                div()
                                    .text_sm()
                                    .font_bold()
                                    .text_color(theme.foreground)
                                    .child("如何进行 aMule 导入（操作步骤）"),
                            ),
                    )
                    .child(
                        h_flex()
                            .gap_3()
                            .flex_wrap()
                            .children(steps.into_iter().map(|(num, title, desc)| {
                                v_flex()
                                    .flex_1()
                                    .min_w(px(240.0))
                                    .p_3()
                                    .rounded_md()
                                    .bg(theme.secondary)
                                    .border_1()
                                    .border_color(theme.border)
                                    .gap_1p5()
                                    .child(
                                        h_flex()
                                            .gap_2()
                                            .items_center()
                                            .child(
                                                div()
                                                    .w(px(20.0))
                                                    .h(px(20.0))
                                                    .rounded_full()
                                                    .bg(theme.primary)
                                                    .text_color(theme.primary_foreground)
                                                    .flex()
                                                    .items_center()
                                                    .justify_center()
                                                    .text_xs()
                                                    .font_bold()
                                                    .child(num),
                                            )
                                            .child(
                                                div()
                                                    .text_xs()
                                                    .font_semibold()
                                                    .text_color(theme.foreground)
                                                    .child(title),
                                            ),
                                    )
                                    .child(
                                        div()
                                            .text_xs()
                                            .text_color(theme.muted_foreground)
                                            .child(desc),
                                    )
                            })),
                    ),
            )
            // Action bar card
            .child(
                v_flex()
                    .p_4()
                    .rounded_lg()
                    .bg(theme.secondary)
                    .border_1()
                    .border_color(theme.border)
                    .gap_4()
                    .child(
                        h_flex()
                            .gap_2()
                            .flex_wrap()
                            .child(
                                Button::new("btn-import-dir-dialog")
                                    .primary()
                                    .icon(Icon::new(IconName::FolderOpen))
                                    .label("Import aMule Directory...")
                                    .on_click(cx.listener(|this, _, window, cx| {
                                        this.browse_import_directory(window, cx);
                                    })),
                            )
                            .child(
                                Button::new("btn-import-files-dialog")
                                    .secondary()
                                    .icon(Icon::new(IconName::File))
                                    .label("Import Individual File(s)...")
                                    .on_click(cx.listener(|this, _, window, cx| {
                                        this.browse_import_files(window, cx);
                                    })),
                            )
                            .child(
                                Button::new("btn-generate-sample")
                                    .info()
                                    .icon(Icon::new(IconName::Star))
                                    .label("Generate & Import Demo aMule Profile")
                                    .on_click(cx.listener(|this, _, window, cx| {
                                        this.generate_and_import_sample(window, cx);
                                    })),
                            ),
                    )
                    .child(
                        h_flex()
                            .w_full()
                            .gap_2()
                            .items_center()
                            .child(Input::new(&self.import_path_input).flex_1())
                            .child(
                                Button::new("btn-import-from-path")
                                    .secondary()
                                    .icon(Icon::new(IconName::ArrowRight))
                                    .label("Load Path")
                                    .on_click(cx.listener(|this, _, window, cx| {
                                        let p = this
                                            .import_path_input
                                            .read(cx)
                                            .value()
                                            .trim()
                                            .to_string();
                                        if !p.is_empty() {
                                            this.import_path(PathBuf::from(p), window, cx);
                                        }
                                    })),
                            ),
                    )
                    .when(!detected_dirs.is_empty(), |this| {
                        this.child(
                            v_flex()
                                .gap_2()
                                .child(
                                    div()
                                        .text_xs()
                                        .font_semibold()
                                        .text_color(theme.muted_foreground)
                                        .child("AUTO-DETECTED LOCAL AMULE DIRECTORIES"),
                                )
                                .children(detected_dirs.into_iter().enumerate().map(|(idx, dir)| {
                                    let display = dir.display().to_string();
                                    h_flex()
                                        .p_2()
                                        .rounded_md()
                                        .bg(theme.background)
                                        .border_1()
                                        .border_color(theme.border)
                                        .items_center()
                                        .justify_between()
                                        .child(
                                            h_flex()
                                                .gap_2()
                                                .items_center()
                                                .child(Icon::new(IconName::Folder))
                                                .child(div().text_sm().child(display)),
                                        )
                                        .child(
                                            Button::new(("btn-auto-import", idx))
                                                .small()
                                                .primary()
                                                .label("Import Now")
                                                .on_click(cx.listener(move |this, _, window, cx| {
                                                    this.import_path(dir.clone(), window, cx);
                                                })),
                                        )
                                })),
                        )
                    }),
            )
            // Import report card
            .when_some(report, |this, rep| {
                this.child(
                    v_flex()
                        .p_4()
                        .rounded_lg()
                        .bg(theme.background)
                        .border_1()
                        .border_color(theme.primary.opacity(0.5))
                        .gap_3()
                        .child(
                            h_flex()
                                .items_center()
                                .justify_between()
                                .child(
                                    h_flex()
                                        .gap_2()
                                        .items_center()
                                        .child(
                                            Icon::new(IconName::CircleCheck)
                                                .text_color(theme.success),
                                        )
                                        .child(
                                            div()
                                                .text_base()
                                                .font_semibold()
                                                .child("Last Import Summary"),
                                        ),
                                )
                                .child(
                                    div()
                                        .text_xs()
                                        .text_color(theme.muted_foreground)
                                        .child(rep.source_path.clone()),
                                ),
                        )
                        .child(
                            h_flex()
                                .gap_2()
                                .flex_wrap()
                                .child(Tag::info().child(format!("Servers: {} (Static: {})", rep.servers_imported, rep.static_servers_imported)))
                                .child(Tag::primary().child(format!("Downloads (.part.met): {}", rep.downloads_imported)))
                                .child(Tag::success().child(format!("Shared (known.met): {}", rep.known_files_imported)))
                                .child(Tag::info().child(format!("AICH (known2_64): {}", rep.aich_sets_imported)))
                                .child(Tag::secondary().child(format!("Kad Nodes: {}", rep.kad_nodes_imported)))
                                .child(Tag::primary().child(format!("Credits (clients.met): {}", rep.credits_imported)))
                                .child(Tag::warning().child(format!("Cancelled: {}", rep.cancelled_imported)))
                                .child(Tag::secondary().child(format!("Categories: {}", rep.categories_imported)))
                                .child(Tag::secondary().child(format!("Friends: {}", rep.friends_imported)))
                                .child(Tag::secondary().child(format!("IPFilter: {}", rep.ip_filter_rules_imported)))
                                .child(Tag::secondary().child(format!(
                                    "Identity: {}",
                                    if rep.identity_loaded { "Loaded" } else { "None" }
                                ))),
                        )
                        .when(!rep.files_processed.is_empty(), |card| {
                            card.child(
                                div()
                                    .text_xs()
                                    .text_color(theme.muted_foreground)
                                    .child(format!(
                                        "Files parsed: {}",
                                        rep.files_processed.join(", ")
                                    )),
                            )
                        })
                        .when(!rep.warnings.is_empty(), |card| {
                            card.child(
                                v_flex()
                                    .gap_1()
                                    .children(rep.warnings.iter().map(|w| {
                                        div()
                                            .text_xs()
                                            .text_color(theme.warning)
                                            .child(format!("Warning: {w}"))
                                    })),
                            )
                        })
                        .child(
                            h_flex()
                                .gap_2()
                                .child(
                                    Button::new("btn-jump-transfers")
                                        .small()
                                        .primary()
                                        .label("View in Transfers")
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            this.active_tab = NavTab::Transfers;
                                            cx.notify();
                                        })),
                                )
                                .child(
                                    Button::new("btn-jump-networks")
                                        .small()
                                        .secondary()
                                        .label("View in Networks")
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            this.active_tab = NavTab::Networks;
                                            cx.notify();
                                        })),
                                )
                                .child(
                                    Button::new("btn-jump-shared")
                                        .small()
                                        .secondary()
                                        .label("View in Shared Files")
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            this.active_tab = NavTab::SharedFiles;
                                            cx.notify();
                                        })),
                                ),
                        ),
                )
            })
            // Supported format mapping table
            .child(
                v_flex()
                    .rounded_lg()
                    .border_1()
                    .border_color(theme.border)
                    .overflow_hidden()
                    .child(
                        h_flex()
                            .px_4()
                            .py_2()
                            .bg(theme.secondary)
                            .border_b_1()
                            .border_color(theme.border)
                            .text_xs()
                            .font_semibold()
                            .text_color(theme.muted_foreground)
                            .child(div().w(px(150.0)).child("AMULE SOURCE FILE"))
                            .child(div().flex_1().child("IMPORTED CONTENT"))
                            .child(div().w(px(155.0)).child("RMULE TARGET"))
                            .child(div().w(px(120.0)).child("FORMAT")),
                    )
                    .children(formats.into_iter().map(|(file, desc, target, fmt)| {
                        h_flex()
                            .px_4()
                            .py_2()
                            .border_b_1()
                            .border_color(theme.border)
                            .items_center()
                            .text_sm()
                            .child(
                                div()
                                    .w(px(150.0))
                                    .font_semibold()
                                    .text_color(theme.foreground)
                                    .child(file),
                            )
                            .child(
                                div()
                                    .flex_1()
                                    .pr_2()
                                    .text_xs()
                                    .text_color(theme.muted_foreground)
                                    .child(desc),
                            )
                            .child(
                                div()
                                    .w(px(155.0))
                                    .text_xs()
                                    .text_color(theme.foreground)
                                    .child(target),
                            )
                            .child(
                                div()
                                    .w(px(120.0))
                                    .child(Tag::secondary().small().child(fmt)),
                            )
                    })),
            )
    }
}
