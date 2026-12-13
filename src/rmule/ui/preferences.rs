use crate::rmule::config as rmule_config;
use crate::rmule::model::{LogLevel, RMuleConfig};
use crate::rmule::ui::{PrefCategory, RMuleApp};
use gpui_kit::component::{
    ActiveTheme, Icon, IconName, Sizable, StyledExt as _,
    button::{Button, ButtonVariants as _},
    h_flex,
    input::Input,
    scroll::ScrollableElement,
    switch::Switch,
    v_flex,
};
use gpui_kit::*;

impl RMuleApp {
    pub fn render_preferences_view(
        &self,
        _window: &mut Window,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let theme = cx.theme().colors;
        let default_dir = rmule_config::default_rmule_dir().display().to_string();
        let active_cat = self.pref_category;

        let categories: &[(PrefCategory, &'static str, IconName)] = &[
            (
                PrefCategory::GeneralNetwork,
                "General & Network",
                IconName::Network,
            ),
            (
                PrefCategory::Directories,
                "Directories & Disk",
                IconName::Folder,
            ),
            (PrefCategory::Downloads, "Downloads", IconName::ArrowDown),
            (
                PrefCategory::RemoteControl,
                "Remote Control",
                IconName::ExternalLink,
            ),
            (PrefCategory::Proxy, "SOCKS5 Proxy", IconName::Globe),
            (
                PrefCategory::EngineTweaks,
                "Engine Tweaks",
                IconName::HardDrive,
            ),
        ];

        let panel: AnyElement = match active_cat {
            PrefCategory::GeneralNetwork => self.render_pref_general_network(cx).into_any_element(),
            PrefCategory::Directories => self.render_pref_directories(cx).into_any_element(),
            PrefCategory::Downloads => self.render_pref_downloads(cx).into_any_element(),
            PrefCategory::RemoteControl => self.render_pref_remote(cx).into_any_element(),
            PrefCategory::Proxy => self.render_pref_proxy(cx).into_any_element(),
            PrefCategory::EngineTweaks => self.render_pref_tweaks(cx).into_any_element(),
        };

        v_flex()
            .size_full()
            .child(
                h_flex()
                    .w_full()
                    .px_5()
                    .py_3()
                    .items_center()
                    .justify_between()
                    .bg(theme.secondary.opacity(0.5))
                    .border_b_1()
                    .border_color(theme.border)
                    .child(
                        v_flex()
                            .child(
                                div()
                                    .text_base()
                                    .font_bold()
                                    .child("rMule Preferences (rmule.toml)"),
                            )
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(theme.muted_foreground)
                                    .child(format!(
                                        "Profile: {default_dir}/rmule.toml • All options below are wired directly to rmuled"
                                    )),
                            ),
                    )
                    .child(
                        h_flex()
                            .gap_2()
                            .child(
                                Button::new("btn-prefs-apply")
                                    .small()
                                    .primary()
                                    .icon(Icon::new(IconName::Check))
                                    .label("Apply & Save")
                                    .on_click(cx.listener(|this, _, window, cx| {
                                        this.apply_preferences_from_inputs(cx);
                                        if this.daemon_pid.is_some() {
                                            let cfg = this.config.clone();
                                            this.dispatch_rpc(
                                                crate::rmule::ipc::protocol::RpcRequest::UpdateConfig {
                                                    config: Box::new(cfg),
                                                },
                                                window,
                                                cx,
                                            );
                                        } else {
                                            this.push_log(
                                                LogLevel::Success,
                                                "Config",
                                                "Updated rMule preferences.",
                                            );
                                            this.set_banner("rMule preferences applied.", false);
                                            cx.notify();
                                        }
                                    })),
                            )
                            .child(
                                Button::new("btn-prefs-reset")
                                    .small()
                                    .secondary()
                                    .label("Reset Defaults")
                                    .on_click(cx.listener(|this, _, window, cx| {
                                        this.config = RMuleConfig::default();
                                        this.sync_pref_inputs(window, cx);
                                        this.set_banner(
                                            "Reset preferences to defaults (click Apply & Save to persist).",
                                            false,
                                        );
                                        cx.notify();
                                    })),
                            )
                            .child(
                                Button::new("btn-prefs-export")
                                    .small()
                                    .secondary()
                                    .icon(Icon::new(IconName::FolderOpen))
                                    .label("Export rmule.toml")
                                    .on_click(cx.listener(|this, _, window, cx| {
                                        this.export_rmule_conf(window, cx);
                                    })),
                            ),
                    ),
            )
            .child(
                h_flex()
                    .flex_1()
                    .min_h_0()
                    .w_full()
                    .child(
                        v_flex()
                            .w(px(210.0))
                            .h_full()
                            .p_2p5()
                            .gap_1()
                            .bg(theme.sidebar)
                            .border_r_1()
                            .border_color(theme.border)
                            .children(categories.iter().enumerate().map(
                                |(idx, (cat, label, icon))| {
                                    let cat = *cat;
                                    let is_active = active_cat == cat;
                                    h_flex()
                                        .id(("pref-cat", idx))
                                        .w_full()
                                        .px_3()
                                        .py_2()
                                        .gap_2()
                                        .items_center()
                                        .rounded_md()
                                        .cursor_pointer()
                                        .bg(if is_active {
                                            theme.primary.opacity(0.14)
                                        } else {
                                            transparent_black()
                                        })
                                        .text_color(if is_active {
                                            theme.primary
                                        } else {
                                            theme.foreground
                                        })
                                        .hover(|s| s.bg(theme.accent))
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            this.pref_category = cat;
                                            cx.notify();
                                        }))
                                        .child(Icon::new(icon.clone()).size_4())
                                        .child(div().text_sm().font_medium().child(*label))
                                },
                            )),
                    )
                    .child(
                        v_flex()
                            .id("prefs-detail-scroll")
                            .flex_1()
                            .h_full()
                            .overflow_y_scrollbar()
                            .p_6()
                            .gap_4()
                            .child(panel),
                    ),
            )
    }

    fn pref_row(
        &self,
        label: &'static str,
        control: impl IntoElement,
        cx: &Context<Self>,
    ) -> impl IntoElement {
        let theme = cx.theme().colors;
        h_flex()
            .w_full()
            .items_center()
            .gap_4()
            .child(
                div()
                    .w(px(250.0))
                    .flex_shrink_0()
                    .text_sm()
                    .font_medium()
                    .text_color(theme.foreground)
                    .child(label),
            )
            .child(div().flex_1().child(control))
    }

    fn render_pref_general_network(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let theme = cx.theme().colors;
        v_flex()
            .gap_4()
            .child(
                v_flex()
                    .p_4()
                    .rounded_lg()
                    .bg(theme.secondary)
                    .border_1()
                    .border_color(theme.border)
                    .gap_3()
                    .child(div().text_sm().font_bold().child("Identity & Bandwidth"))
                    .child(self.pref_row("Nickname", Input::new(&self.pref_nick_input).small(), cx))
                    .child(self.pref_row(
                        "Inbound TCP Port (eD2K P2P)",
                        Input::new(&self.pref_tcp_input).small(),
                        cx,
                    ))
                    .child(self.pref_row(
                        "Max Download (KB/s, 0 = unlimited)",
                        Input::new(&self.pref_dl_input).small(),
                        cx,
                    ))
                    .child(self.pref_row(
                        "Max Upload (KB/s, 0 = unlimited)",
                        Input::new(&self.pref_ul_input).small(),
                        cx,
                    )),
            )
            .child(
                v_flex()
                    .p_4()
                    .rounded_lg()
                    .bg(theme.secondary)
                    .border_1()
                    .border_color(theme.border)
                    .gap_3()
                    .child(div().text_sm().font_bold().child("Networks"))
                    .child(
                        Switch::new("sw-ed2k")
                            .checked(self.config.connect_ed2k)
                            .label("Enable eD2K Server Network")
                            .on_click(cx.listener(|this, v: &bool, _, cx| {
                                this.config.connect_ed2k = *v;
                                cx.notify();
                            })),
                    )
                    .child(
                        Switch::new("sw-kad")
                            .checked(self.config.connect_kad)
                            .label("Enable Kademlia2 (Kad) Serverless DHT")
                            .on_click(cx.listener(|this, v: &bool, _, cx| {
                                this.config.connect_kad = *v;
                                cx.notify();
                            })),
                    )
                    .child(
                        Switch::new("sw-static-only")
                            .checked(self.config.auto_connect_static_only)
                            .label("Connect only to static servers on Connect All")
                            .on_click(cx.listener(|this, v: &bool, _, cx| {
                                this.config.auto_connect_static_only = *v;
                                cx.notify();
                            })),
                    ),
            )
    }

    fn render_pref_directories(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let theme = cx.theme().colors;
        v_flex()
            .gap_4()
            .child(
                v_flex()
                    .p_4()
                    .rounded_lg()
                    .bg(theme.secondary)
                    .border_1()
                    .border_color(theme.border)
                    .gap_3()
                    .child(div().text_sm().font_bold().child("Storage Directories"))
                    .child(self.pref_row(
                        "Incoming Files Directory",
                        h_flex()
                            .gap_2()
                            .child(Input::new(&self.pref_incoming_input).small().flex_1())
                            .child(
                                Button::new("btn-browse-incoming")
                                    .small()
                                    .secondary()
                                    .label("Browse...")
                                    .on_click(cx.listener(|this, _, window, cx| {
                                        this.browse_pref_dir(true, window, cx);
                                    })),
                            ),
                        cx,
                    ))
                    .child(self.pref_row(
                        "Temporary Files Directory (RMDF)",
                        h_flex()
                            .gap_2()
                            .child(Input::new(&self.pref_temp_input).small().flex_1())
                            .child(
                                Button::new("btn-browse-temp")
                                    .small()
                                    .secondary()
                                    .label("Browse...")
                                    .on_click(cx.listener(|this, _, window, cx| {
                                        this.browse_pref_dir(false, window, cx);
                                    })),
                            ),
                        cx,
                    )),
            )
            .child(
                v_flex()
                    .p_4()
                    .rounded_lg()
                    .bg(theme.secondary)
                    .border_1()
                    .border_color(theme.border)
                    .gap_3()
                    .child(div().text_sm().font_bold().child("Disk Space Protection"))
                    .child(
                        Switch::new("sw-disk-guard")
                            .checked(self.config.check_disk_space)
                            .label("Pause active downloads automatically when free disk space drops below threshold")
                            .on_click(cx.listener(|this, v: &bool, _, cx| {
                                this.config.check_disk_space = *v;
                                cx.notify();
                            })),
                    )
                    .child(self.pref_row(
                        "Minimum Free Disk Space (MiB)",
                        Input::new(&self.pref_min_disk_input).small(),
                        cx,
                    )),
            )
    }

    fn render_pref_downloads(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let theme = cx.theme().colors;
        v_flex()
            .p_4()
            .rounded_lg()
            .bg(theme.secondary)
            .border_1()
            .border_color(theme.border)
            .gap_3()
            .child(div().text_sm().font_bold().child("New Download Behavior"))
            .child(
                Switch::new("sw-add-paused")
                    .checked(self.config.add_downloads_paused)
                    .label("Add new downloads in paused mode")
                    .on_click(cx.listener(|this, v: &bool, _, cx| {
                        this.config.add_downloads_paused = *v;
                        cx.notify();
                    })),
            )
            .child(
                Switch::new("sw-auto-dl-prio")
                    .checked(self.config.new_downloads_auto_priority)
                    .label("Start new downloads with Auto priority")
                    .on_click(cx.listener(|this, v: &bool, _, cx| {
                        this.config.new_downloads_auto_priority = *v;
                        cx.notify();
                    })),
            )
    }

    fn render_pref_remote(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let theme = cx.theme().colors;
        v_flex()
            .p_4()
            .rounded_lg()
            .bg(theme.secondary)
            .border_1()
            .border_color(theme.border)
            .gap_3()
            .child(
                div()
                    .text_sm()
                    .font_bold()
                    .child("External Connections (Remote rMule GUI / CLI)"),
            )
            .child(
                Switch::new("sw-ec")
                    .checked(self.config.external_connections)
                    .label("Accept remote TCP RPC connections on startup (requires password)")
                    .on_click(cx.listener(|this, v: &bool, _, cx| {
                        this.config.external_connections = *v;
                        cx.notify();
                    })),
            )
            .child(self.pref_row("RPC Port (ECPort)", Input::new(&self.pref_ec_port_input).small(), cx))
            .child(self.pref_row(
                "RPC Password (ECPassword)",
                Input::new(&self.pref_ec_pass_input).small(),
                cx,
            ))
            .child(
                div()
                    .text_xs()
                    .text_color(theme.muted_foreground)
                    .child("Tip: Restart rmuled after changing ECPort/ECPassword, or run `rmuled --listen 0.0.0.0:4712 --password <pass>`."),
            )
    }

    fn render_pref_proxy(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let theme = cx.theme().colors;
        v_flex()
            .p_4()
            .rounded_lg()
            .bg(theme.secondary)
            .border_1()
            .border_color(theme.border)
            .gap_3()
            .child(div().text_sm().font_bold().child("SOCKS5 Proxy (RFC 1928 / 1929)"))
            .child(
                Switch::new("sw-proxy-en")
                    .checked(self.config.proxy_enabled)
                    .label("Route outbound eD2K server & peer TCP connections through SOCKS5 proxy")
                    .on_click(cx.listener(|this, v: &bool, _, cx| {
                        this.config.proxy_enabled = *v;
                        cx.notify();
                    })),
            )
            .child(self.pref_row(
                "SOCKS5 Host",
                Input::new(&self.pref_proxy_host_input).small(),
                cx,
            ))
            .child(self.pref_row(
                "SOCKS5 Port",
                Input::new(&self.pref_proxy_port_input).small(),
                cx,
            ))
            .child(
                Switch::new("sw-proxy-auth")
                    .checked(self.config.proxy_auth)
                    .label("Enable username / password authentication (RFC 1929)")
                    .on_click(cx.listener(|this, v: &bool, _, cx| {
                        this.config.proxy_auth = *v;
                        cx.notify();
                    })),
            )
            .child(self.pref_row(
                "Username",
                Input::new(&self.pref_proxy_user_input).small(),
                cx,
            ))
            .child(self.pref_row(
                "Password",
                Input::new(&self.pref_proxy_pass_input).small(),
                cx,
            ))
    }

    fn render_pref_tweaks(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let theme = cx.theme().colors;
        v_flex()
            .p_4()
            .rounded_lg()
            .bg(theme.secondary)
            .border_1()
            .border_color(theme.border)
            .gap_3()
            .child(
                div()
                    .text_sm()
                    .font_bold()
                    .child("Download Engine & RMDF Storage"),
            )
            .child(self.pref_row(
                "Max Concurrent Peers / File (1-16)",
                Input::new(&self.pref_max_peers_input).small(),
                cx,
            ))
            .child(self.pref_row(
                "RMDF Timed Durable Flush (seconds)",
                Input::new(&self.pref_rmdf_flush_input).small(),
                cx,
            ))
            .child(self.pref_row(
                "RMDF Write Coalesce Buffer (KiB)",
                Input::new(&self.pref_rmdf_coalesce_input).small(),
                cx,
            ))
    }

    fn browse_pref_dir(&mut self, is_incoming: bool, window: &mut Window, cx: &mut Context<Self>) {
        let prompt = if is_incoming {
            "Select rMule Incoming Directory"
        } else {
            "Select rMule Temp Directory"
        };
        let rx = cx.prompt_for_paths(PathPromptOptions {
            files: false,
            directories: true,
            multiple: false,
            prompt: Some(prompt.into()),
        });
        cx.spawn_in(window, async move |this, cx| {
            if let Ok(Ok(Some(paths))) = rx.await
                && let Some(dir) = paths.into_iter().next()
            {
                let path_str = dir.display().to_string();
                let _ = this.update_in(cx, |app, window, cx| {
                    if is_incoming {
                        app.config.incoming_dir = path_str.clone();
                        app.pref_incoming_input
                            .update(cx, |s, cx| s.set_value(path_str, window, cx));
                    } else {
                        app.config.temp_dir = path_str.clone();
                        app.pref_temp_input
                            .update(cx, |s, cx| s.set_value(path_str, window, cx));
                    }
                    cx.notify();
                });
            }
        })
        .detach();
    }
}
