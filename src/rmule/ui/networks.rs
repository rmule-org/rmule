use crate::rmule::defaults;
use crate::rmule::ipc::protocol::RpcRequest;
use crate::rmule::model::{LogLevel, Priority, ServerEntry, format_bytes, format_unix_timestamp};
use crate::rmule::ui::{NetworkSubTab, RMuleApp};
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
use std::net::Ipv4Addr;

impl RMuleApp {
    pub fn render_networks_view(&self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let theme = cx.theme().colors;
        let subtab = self.network_subtab;

        let tab_btn = |id: &'static str, label: String, target: NetworkSubTab, cx: &mut Context<Self>| {
            let active = subtab == target;
            Button::new(id)
                .small()
                .with_variant(if active {
                    gpui_kit::component::button::ButtonVariant::Primary
                } else {
                    gpui_kit::component::button::ButtonVariant::Secondary
                })
                .label(label)
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.network_subtab = target;
                    cx.notify();
                }))
        };

        let body: AnyElement = match subtab {
            NetworkSubTab::Servers => self.render_servers_tab(cx).into_any_element(),
            NetworkSubTab::KadNodes => self.render_kad_tab(cx).into_any_element(),
            NetworkSubTab::Credits => self.render_credits_tab(cx).into_any_element(),
            NetworkSubTab::IpFilter => self.render_ipfilter_tab(cx).into_any_element(),
            NetworkSubTab::Logs => self.render_logs_tab(cx).into_any_element(),
        };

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
                            .child(tab_btn(
                                "net-tab-servers",
                                format!("eD2K Servers ({})", self.servers.len()),
                                NetworkSubTab::Servers,
                                cx,
                            ))
                            .child(tab_btn(
                                "net-tab-kad",
                                format!("Kademlia Nodes ({})", self.kad_nodes.len()),
                                NetworkSubTab::KadNodes,
                                cx,
                            ))
                            .child(tab_btn(
                                "net-tab-credits",
                                format!("Credits & Identity ({})", self.credits.len()),
                                NetworkSubTab::Credits,
                                cx,
                            ))
                            .child(tab_btn(
                                "net-tab-ipfilter",
                                format!("IPFilter ({})", self.ip_filter_rules.len()),
                                NetworkSubTab::IpFilter,
                                cx,
                            ))
                            .child(tab_btn(
                                "net-tab-logs",
                                format!("Network Log ({})", self.logs.len()),
                                NetworkSubTab::Logs,
                                cx,
                            )),
                    )
                    .child(
                        h_flex()
                            .gap_2()
                            .child(
                                Button::new("btn-import-server-met")
                                    .small()
                                    .secondary()
                                    .icon(Icon::new(IconName::FolderOpen))
                                    .label("Import server.met / nodes.dat")
                                    .on_click(cx.listener(|this, _, window, cx| {
                                        this.browse_import_files(window, cx);
                                    })),
                            )
                            .child(
                                Button::new("btn-export-server-met")
                                    .small()
                                    .secondary()
                                    .icon(Icon::new(IconName::ExternalLink))
                                    .label("Export server.met")
                                    .on_click(cx.listener(|this, _, window, cx| {
                                        this.export_server_met(window, cx);
                                    })),
                            ),
                    ),
            )
            .child(
                div()
                    .flex_1()
                    .min_h_0()
                    .w_full()
                    .border_1()
                    .border_color(theme.border)
                    .rounded_lg()
                    .overflow_hidden()
                    .child(body),
            )
    }

    fn render_servers_tab(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let theme = cx.theme().colors;
        let mut servers = self.servers.clone();
        let selected_id = self.selected_server_id;
        let sort_col = self.server_sort_col;
        let sort_desc = self.server_sort_desc;

        if let Some(col) = sort_col {
            servers.sort_by(|a, b| {
                let ord = match col {
                    crate::rmule::ui::ServerSortColumn::Users => a.users.cmp(&b.users),
                    crate::rmule::ui::ServerSortColumn::Files => a.files.cmp(&b.files),
                    crate::rmule::ui::ServerSortColumn::Ping => {
                        // Always keep servers with unknown ping (`None`) at the bottom
                        return match (a.ping_ms, b.ping_ms) {
                            (Some(pa), Some(pb)) => {
                                if sort_desc { pb.cmp(&pa) } else { pa.cmp(&pb) }
                            }
                            (Some(_), None) => std::cmp::Ordering::Less,
                            (None, Some(_)) => std::cmp::Ordering::Greater,
                            (None, None) => a.name.cmp(&b.name),
                        };
                    }
                    crate::rmule::ui::ServerSortColumn::Priority => {
                        let rank = |p: Priority| -> u8 {
                            match p {
                                Priority::Release => 4,
                                Priority::High => 3,
                                Priority::Normal => 2,
                                Priority::Auto => 1,
                                Priority::Low => 0,
                            }
                        };
                        rank(a.priority).cmp(&rank(b.priority))
                    }
                };
                let primary = if sort_desc { ord.reverse() } else { ord };
                primary.then_with(|| a.name.cmp(&b.name))
            });
        }

        let sort_label = |base: &str, col: crate::rmule::ui::ServerSortColumn| -> String {
            if sort_col == Some(col) {
                format!("{base} {}", if sort_desc { "▼" } else { "▲" })
            } else {
                base.to_string()
            }
        };

        v_flex()
            .size_full()
            // Live URL updater (server.met / nodes.dat) + Restore Defaults
            .child(
                h_flex()
                    .w_full()
                    .px_3()
                    .py_2()
                    .gap_2()
                    .items_center()
                    .bg(theme.secondary)
                    .border_b_1()
                    .border_color(theme.border)
                    .child(
                        div()
                            .text_xs()
                            .font_semibold()
                            .text_color(theme.muted_foreground)
                            .child("URL UPDATE:"),
                    )
                    .child(Input::new(&self.server_url_input).small().flex_1())
                    .child(
                        Button::new("btn-update-from-url")
                            .small()
                            .info()
                            .icon(Icon::new(IconName::ArrowDown))
                            .label("Update server.met / nodes.dat")
                            .on_click(cx.listener(|this, _, window, cx| {
                                let url = this.server_url_input.read(cx).value().trim().to_string();
                                if url.is_empty() {
                                    this.set_banner("Enter an http:// server.met or nodes.dat URL.", true);
                                    cx.notify();
                                    return;
                                }
                                if this.daemon_pid.is_some() {
                                    this.dispatch_rpc(RpcRequest::UpdateFromUrl { url }, window, cx);
                                } else {
                                    this.set_banner("Start rmuled daemon to fetch URL updates asynchronously.", true);
                                    cx.notify();
                                }
                            })),
                    )
                    .child(
                        Button::new("btn-refresh-udp-stats")
                            .small()
                            .primary()
                            .icon(Icon::new(IconName::Info))
                            .label("Refresh Stats (UDP)")
                            .on_click(cx.listener(|this, _, window, cx| {
                                if this.daemon_pid.is_some() {
                                    this.dispatch_rpc(RpcRequest::RefreshServerStats, window, cx);
                                } else {
                                    this.set_banner("Start rmuled daemon to query live UDP server stats.", true);
                                    cx.notify();
                                }
                            })),
                    )
                    .child(
                        Button::new("btn-restore-defaults")
                            .small()
                            .secondary()
                            .label("Restore Defaults")
                            .on_click(cx.listener(|this, _, window, cx| {
                                if this.daemon_pid.is_some() {
                                    this.dispatch_rpc(RpcRequest::RestoreDefaultServers, window, cx);
                                } else {
                                    let mut added = 0usize;
                                    for mut s in defaults::default_servers(1) {
                                        if !this.servers.iter().any(|x| x.ip == s.ip && x.port == s.port) {
                                            s.id = this.alloc_id();
                                            this.servers.push(s);
                                            added += 1;
                                        }
                                    }
                                    this.set_banner(format!("Restored {added} default server(s)."), false);
                                    cx.notify();
                                }
                            })),
                    ),
            )
            // Add single server manually
            .child(
                h_flex()
                    .w_full()
                    .px_3()
                    .py_2()
                    .gap_2()
                    .items_center()
                    .bg(theme.secondary.opacity(0.65))
                    .border_b_1()
                    .border_color(theme.border)
                    .child(Input::new(&self.server_name_input).small().w(px(180.0)))
                    .child(Input::new(&self.server_ip_input).small().w(px(160.0)))
                    .child(Input::new(&self.server_port_input).small().w(px(80.0)))
                    .child(
                        Button::new("btn-add-server")
                            .small()
                            .primary()
                            .icon(Icon::new(IconName::Plus))
                            .label("Add Server")
                            .on_click(cx.listener(|this, _, window, cx| {
                                let name = this.server_name_input.read(cx).value().trim().to_string();
                                let ip_s = this.server_ip_input.read(cx).value().trim().to_string();
                                let port_s = this.server_port_input.read(cx).value().trim().to_string();
                                match (ip_s.parse::<Ipv4Addr>(), port_s.parse::<u16>()) {
                                    (Ok(ip), Ok(port)) => {
                                        if this.daemon_pid.is_some() {
                                            this.server_name_input.update(cx, |s, cx| s.set_value("", window, cx));
                                            this.server_ip_input.update(cx, |s, cx| s.set_value("", window, cx));
                                            this.dispatch_rpc(
                                                crate::rmule::ipc::protocol::RpcRequest::AddServer {
                                                    name,
                                                    ip,
                                                    port,
                                                },
                                                window,
                                                cx,
                                            );
                                            return;
                                        }
                                        let id = this.alloc_id();
                                        let label = if name.is_empty() {
                                            format!("{ip}:{port}")
                                        } else {
                                            name
                                        };
                                        this.servers.push(ServerEntry {
                                            id,
                                            name: label.clone(),
                                            description: "Added in rMule".to_string(),
                                            ip,
                                            port,
                                            dyn_ip: None,
                                            users: 0,
                                            max_users: 0,
                                            low_id_users: 0,
                                            files: 0,
                                            soft_files: 0,
                                            hard_files: 0,
                                            ping_ms: None,
                                            fail_count: 0,
                                            priority: Priority::Normal,
                                            version: String::new(),
                                            is_static: true,
                                            connected: false,
                                            udp_flags: 0,
                                            aux_ports: None,
                                        });
                                        this.server_name_input.update(cx, |s, cx| s.set_value("", window, cx));
                                        this.server_ip_input.update(cx, |s, cx| s.set_value("", window, cx));
                                        this.push_log(LogLevel::Success, "Servers", format!("Added eD2K server {label} ({ip}:{port})"));
                                        this.set_banner(format!("Added server {label}"), false);
                                    }
                                    _ => {
                                        this.set_banner("Please enter a valid IPv4 address and TCP port.", true);
                                    }
                                }
                                cx.notify();
                            })),
                    ),
            )
            .child(
                h_flex()
                    .w_full()
                    .px_3()
                    .py_2()
                    .gap_2()
                    .bg(theme.secondary.opacity(0.6))
                    .border_b_1()
                    .border_color(theme.border)
                    .text_xs()
                    .font_semibold()
                    .text_color(theme.muted_foreground)
                    .child(div().flex_1().min_w(px(170.0)).child("SERVER NAME"))
                    .child(div().w(px(155.0)).flex_shrink_0().child("ADDRESS"))
                    .child(
                        div()
                            .id("hdr-sort-users")
                            .w(px(95.0))
                            .flex_shrink_0()
                            .cursor_pointer()
                            .text_color(if sort_col == Some(crate::rmule::ui::ServerSortColumn::Users) {
                                theme.foreground
                            } else {
                                theme.muted_foreground
                            })
                            .hover(|s| s.text_color(theme.foreground))
                            .on_click(cx.listener(|this, _, _, cx| {
                                let col = crate::rmule::ui::ServerSortColumn::Users;
                                if this.server_sort_col == Some(col) {
                                    this.server_sort_desc = !this.server_sort_desc;
                                } else {
                                    this.server_sort_col = Some(col);
                                    this.server_sort_desc = true;
                                }
                                cx.notify();
                            }))
                            .child(sort_label("USERS", crate::rmule::ui::ServerSortColumn::Users)),
                    )
                    .child(
                        div()
                            .id("hdr-sort-files")
                            .w(px(110.0))
                            .flex_shrink_0()
                            .cursor_pointer()
                            .text_color(if sort_col == Some(crate::rmule::ui::ServerSortColumn::Files) {
                                theme.foreground
                            } else {
                                theme.muted_foreground
                            })
                            .hover(|s| s.text_color(theme.foreground))
                            .on_click(cx.listener(|this, _, _, cx| {
                                let col = crate::rmule::ui::ServerSortColumn::Files;
                                if this.server_sort_col == Some(col) {
                                    this.server_sort_desc = !this.server_sort_desc;
                                } else {
                                    this.server_sort_col = Some(col);
                                    this.server_sort_desc = true;
                                }
                                cx.notify();
                            }))
                            .child(sort_label("FILES", crate::rmule::ui::ServerSortColumn::Files)),
                    )
                    .child(
                        div()
                            .id("hdr-sort-ping")
                            .w(px(70.0))
                            .flex_shrink_0()
                            .cursor_pointer()
                            .text_color(if sort_col == Some(crate::rmule::ui::ServerSortColumn::Ping) {
                                theme.foreground
                            } else {
                                theme.muted_foreground
                            })
                            .hover(|s| s.text_color(theme.foreground))
                            .on_click(cx.listener(|this, _, _, cx| {
                                let col = crate::rmule::ui::ServerSortColumn::Ping;
                                if this.server_sort_col == Some(col) {
                                    this.server_sort_desc = !this.server_sort_desc;
                                } else {
                                    this.server_sort_col = Some(col);
                                    this.server_sort_desc = false; // lowest ping first
                                }
                                cx.notify();
                            }))
                            .child(sort_label("PING", crate::rmule::ui::ServerSortColumn::Ping)),
                    )
                    .child(
                        div()
                            .id("hdr-sort-prio")
                            .w(px(72.0))
                            .flex_shrink_0()
                            .cursor_pointer()
                            .text_color(if sort_col == Some(crate::rmule::ui::ServerSortColumn::Priority) {
                                theme.foreground
                            } else {
                                theme.muted_foreground
                            })
                            .hover(|s| s.text_color(theme.foreground))
                            .on_click(cx.listener(|this, _, _, cx| {
                                let col = crate::rmule::ui::ServerSortColumn::Priority;
                                if this.server_sort_col == Some(col) {
                                    this.server_sort_desc = !this.server_sort_desc;
                                } else {
                                    this.server_sort_col = Some(col);
                                    this.server_sort_desc = true;
                                }
                                cx.notify();
                            }))
                            .child(sort_label("PRIO", crate::rmule::ui::ServerSortColumn::Priority)),
                    )
                    .child(div().w(px(155.0)).flex_shrink_0().child("ACTIONS")),
            )
            .child(
                v_flex()
                    .id("servers-list-scroll")
                    .flex_1()
                    .overflow_y_scrollbar()
                    .when(servers.is_empty(), |this| {
                        this.child(
                            div()
                                .p_8()
                                .text_sm()
                                .text_color(theme.muted_foreground)
                                .child("No eD2K servers loaded in rMule. Add a server above or import server.met from Import (aMule/eMule)."),
                        )
                    })
                    .children(servers.into_iter().map(|srv| {
                        let is_sel = selected_id == Some(srv.id);
                        let srv_id = srv.id;
                        let is_connected = srv.connected;
                        h_flex()
                            .id(("srv-row", srv_id as usize))
                            .w_full()
                            .px_3()
                            .py_2()
                            .gap_2()
                            .items_center()
                            .border_b_1()
                            .border_color(theme.border)
                            .bg(if is_sel {
                                theme.accent.opacity(0.55)
                            } else {
                                theme.background
                            })
                            .hover(|s| s.bg(theme.accent.opacity(0.35)))
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.selected_server_id = Some(srv_id);
                                cx.notify();
                            }))
                            .child(
                                v_flex()
                                    .flex_1()
                                    .min_w(px(170.0))
                                    .overflow_hidden()
                                    .child(
                                        h_flex()
                                            .gap_1()
                                            .items_center()
                                            .overflow_hidden()
                                            .child(
                                                div()
                                                    .text_sm()
                                                    .font_semibold()
                                                    .truncate()
                                                    .child(srv.name.clone()),
                                            )
                                            .when(srv.is_static, |r| {
                                                r.child(Tag::info().small().child("STATIC"))
                                            })
                                            .when(srv.connected, |r| {
                                                r.child(Tag::success().small().child("LIVE"))
                                            }),
                                    )
                                    .child(
                                        div()
                                            .text_xs()
                                            .text_color(theme.muted_foreground)
                                            .truncate()
                                            .child(srv.description.clone()),
                                    ),
                            )
                            .child(
                                div()
                                    .w(px(155.0))
                                    .flex_shrink_0()
                                    .overflow_hidden()
                                    .text_xs()
                                    .text_color(theme.foreground)
                                    .truncate()
                                    .child(srv.address()),
                            )
                            .child(
                                div()
                                    .w(px(95.0))
                                    .flex_shrink_0()
                                    .text_xs()
                                    .font_medium()
                                    .text_color(if srv.users > 0 {
                                        theme.foreground
                                    } else {
                                        theme.muted_foreground
                                    })
                                    .child(if srv.users > 0 {
                                        format_count(srv.users)
                                    } else {
                                        "—".to_string()
                                    }),
                            )
                            .child(
                                div()
                                    .w(px(110.0))
                                    .flex_shrink_0()
                                    .text_xs()
                                    .font_medium()
                                    .text_color(if srv.files > 0 {
                                        theme.foreground
                                    } else {
                                        theme.muted_foreground
                                    })
                                    .child(if srv.files > 0 {
                                        format_count(srv.files)
                                    } else {
                                        "—".to_string()
                                    }),
                            )
                            .child(
                                div()
                                    .w(px(70.0))
                                    .flex_shrink_0()
                                    .text_xs()
                                    .child(
                                        srv.ping_ms
                                            .map(|p| format!("{p} ms"))
                                            .unwrap_or_else(|| "—".to_string()),
                                    ),
                            )
                            .child(
                                div()
                                    .w(px(72.0))
                                    .flex_shrink_0()
                                    .child(Tag::secondary().small().child(srv.priority.label())),
                            )
                            .child(
                                h_flex()
                                    .w(px(155.0))
                                    .flex_shrink_0()
                                    .gap_2()
                                    .child(
                                        Button::new(("srv-probe", srv_id as usize))
                                            .xsmall()
                                            .secondary()
                                            .label("Probe")
                                            .on_click(cx.listener(move |this, _, window, cx| {
                                                if this.daemon_pid.is_some() {
                                                    this.set_banner("Probing server UDP stats...", false);
                                                    cx.notify();
                                                    this.dispatch_rpc(
                                                        crate::rmule::ipc::protocol::RpcRequest::ProbeServerStats { id: srv_id },
                                                        window,
                                                        cx,
                                                    );
                                                } else {
                                                    this.probe_and_connect_server(srv_id, cx);
                                                }
                                            })),
                                    )
                                    .child(
                                        Button::new(("srv-connect", srv_id as usize))
                                            .xsmall()
                                            .with_variant(if is_connected {
                                                gpui_kit::component::button::ButtonVariant::Success
                                            } else {
                                                gpui_kit::component::button::ButtonVariant::Primary
                                            })
                                            .label(if is_connected { "Connected" } else { "Connect" })
                                            .on_click(cx.listener(move |this, _, window, cx| {
                                                if this.daemon_pid.is_some() {
                                                    this.ed2k_state = crate::rmule::model::ConnectionState::Connecting;
                                                    this.set_banner("Connecting to eD2K server...", false);
                                                    cx.notify();
                                                    this.dispatch_rpc(
                                                        crate::rmule::ipc::protocol::RpcRequest::ProbeServer { id: srv_id },
                                                        window,
                                                        cx,
                                                    );
                                                } else {
                                                    this.probe_and_connect_server(srv_id, cx);
                                                }
                                            })),
                                    ),
                            )
                    })),
            )
    }

    fn render_kad_tab(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let theme = cx.theme().colors;
        let nodes = self.kad_nodes.clone();
        let verified_count = nodes.iter().filter(|n| n.verified).count();
        let kad_status = self.kad_state.label();

        v_flex()
            .size_full()
            .child(
                h_flex()
                    .w_full()
                    .px_3()
                    .py_2()
                    .gap_2()
                    .items_center()
                    .justify_between()
                    .bg(theme.secondary.opacity(0.65))
                    .border_b_1()
                    .border_color(theme.border)
                    .child(
                        div()
                            .text_xs()
                            .text_color(theme.muted_foreground)
                            .child(format!(
                                "Kad2 Status: {kad_status} • {} total contact(s), {verified_count} live verified",
                                nodes.len()
                            )),
                    )
                    .child(
                        Button::new("btn-bootstrap-kad2")
                            .xsmall()
                            .primary()
                            .icon(Icon::new(IconName::Globe))
                            .label("Bootstrap Kad2 (UDP)")
                            .on_click(cx.listener(|this, _, window, cx| {
                                if this.daemon_pid.is_some() {
                                    this.kad_state = crate::rmule::model::ConnectionState::Connecting;
                                    this.set_banner("Bootstrapping Kademlia2 over UDP...", false);
                                    cx.notify();
                                    this.dispatch_rpc(
                                        crate::rmule::ipc::protocol::RpcRequest::BootstrapKad,
                                        window,
                                        cx,
                                    );
                                }
                            })),
                    ),
            )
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
                    .child(div().w(px(280.0)).child("KAD NODE ID (128-BIT)"))
                    .child(div().w(px(140.0)).child("IP ADDRESS"))
                    .child(div().w(px(90.0)).child("UDP PORT"))
                    .child(div().w(px(90.0)).child("TCP PORT"))
                    .child(div().w(px(75.0)).child("KAD VER"))
                    .child(div().flex_1().child("VERIFICATION")),
            )
            .child(
                v_flex()
                    .id("kad-list-scroll")
                    .flex_1()
                    .overflow_y_scrollbar()
                    .when(nodes.is_empty(), |this| {
                        this.child(
                            div()
                                .p_8()
                                .text_sm()
                                .text_color(theme.muted_foreground)
                                .child("No Kademlia nodes loaded. Import nodes.dat via Import (aMule/eMule)."),
                        )
                    })
                    .children(nodes.into_iter().enumerate().map(|(i, n)| {
                        h_flex()
                            .id(("kad-row", i))
                            .w_full()
                            .px_3()
                            .py_2()
                            .items_center()
                            .border_b_1()
                            .border_color(theme.border)
                            .text_xs()
                            .child(div().w(px(280.0)).truncate().child(n.kad_id_hex()))
                            .child(div().w(px(140.0)).child(n.ip.to_string()))
                            .child(div().w(px(90.0)).child(n.udp_port.to_string()))
                            .child(div().w(px(90.0)).child(n.tcp_port.to_string()))
                            .child(div().w(px(75.0)).child(format!("v{}", n.kad_version)))
                            .child(div().flex_1().child(if n.verified {
                                Tag::success().small().child("Verified")
                            } else {
                                Tag::secondary().small().child("Unverified")
                            }))
                    })),
            )
    }

    fn render_credits_tab(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let theme = cx.theme().colors;
        let ident = self.identity.clone();
        let credits = self.credits.clone();

        v_flex()
            .size_full()
            .child(
                h_flex()
                    .w_full()
                    .p_3()
                    .bg(theme.secondary)
                    .border_b_1()
                    .border_color(theme.border)
                    .items_center()
                    .justify_between()
                    .child(match ident {
                        Some(id) => v_flex()
                            .gap_0p5()
                            .child(
                                h_flex()
                                    .gap_2()
                                    .items_center()
                                    .child(
                                        div()
                                            .text_sm()
                                            .font_bold()
                                            .child(format!("Client UserHash: {}", id.hash_hex())),
                                    )
                                    .child(if id.has_rsa_private_key {
                                        Tag::success().small().child(format!(
                                            "Secure Ident RSA ({} B)",
                                            id.rsa_key_bytes
                                        ))
                                    } else {
                                        Tag::warning().small().child("No cryptkey.dat")
                                    }),
                            )
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(theme.muted_foreground)
                                    .child(format!(
                                        "Key Fingerprint: {}",
                                        id.rsa_key_fingerprint.as_deref().unwrap_or("N/A")
                                    )),
                            ),
                        None => v_flex().child(
                            div()
                                .text_xs()
                                .text_color(theme.muted_foreground)
                                .child("No imported aMule/eMule identity yet. Import preferences.dat + cryptkey.dat to preserve your eD2K UserHash & Secure Ident credits."),
                        ),
                    }),
            )
            .child(
                h_flex()
                    .w_full()
                    .px_3()
                    .py_2()
                    .bg(theme.secondary.opacity(0.6))
                    .border_b_1()
                    .border_color(theme.border)
                    .text_xs()
                    .font_semibold()
                    .text_color(theme.muted_foreground)
                    .child(div().w(px(270.0)).child("PEER USERHASH (clients.met)"))
                    .child(div().w(px(110.0)).child("UPLOADED"))
                    .child(div().w(px(110.0)).child("DOWNLOADED"))
                    .child(div().w(px(90.0)).child("SCORE RATIO"))
                    .child(div().w(px(110.0)).child("RSA PUBKEY"))
                    .child(div().flex_1().child("LAST SEEN")),
            )
            .child(
                v_flex()
                    .id("credits-list-scroll")
                    .flex_1()
                    .overflow_y_scrollbar()
                    .when(credits.is_empty(), |this| {
                        this.child(
                            div()
                                .p_8()
                                .text_sm()
                                .text_color(theme.muted_foreground)
                                .child("No peer credits loaded. Import clients.met from your aMule/eMule directory."),
                        )
                    })
                    .children(credits.into_iter().take(500).enumerate().map(|(i, c)| {
                        h_flex()
                            .id(("cred-row", i))
                            .w_full()
                            .px_3()
                            .py_2()
                            .items_center()
                            .border_b_1()
                            .border_color(theme.border)
                            .text_xs()
                            .child(div().w(px(270.0)).truncate().child(c.hash_hex()))
                            .child(div().w(px(110.0)).child(format_bytes(c.uploaded_bytes)))
                            .child(div().w(px(110.0)).child(format_bytes(c.downloaded_bytes)))
                            .child(
                                div()
                                    .w(px(90.0))
                                    .child(Tag::primary().small().child(format!("{:.2}x", c.score_ratio()))),
                            )
                            .child(div().w(px(110.0)).child(if c.has_public_key {
                                Tag::success().small().child(format!("{} B", c.pub_key_len))
                            } else {
                                Tag::secondary().small().child("None")
                            }))
                            .child(
                                div()
                                    .flex_1()
                                    .text_color(theme.muted_foreground)
                                    .child(format_unix_timestamp(c.last_seen)),
                            )
                    })),
            )
    }

    fn render_ipfilter_tab(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let theme = cx.theme().colors;
        let rules = self.ip_filter_rules.clone();
        let check_res = self.ip_check_result.clone();

        v_flex()
            .size_full()
            .child(
                h_flex()
                    .w_full()
                    .p_2p5()
                    .gap_2()
                    .items_center()
                    .bg(theme.secondary)
                    .border_b_1()
                    .border_color(theme.border)
                    .child(Input::new(&self.ip_check_input).small().w(px(280.0)))
                    .child(
                        Button::new("btn-check-ip")
                            .small()
                            .primary()
                            .label("Check IP")
                            .on_click(cx.listener(|this, _, _, cx| {
                                let raw = this.ip_check_input.read(cx).value().trim().to_string();
                                match raw.parse::<Ipv4Addr>() {
                                    Ok(ip) => {
                                        if let Some(rule) =
                                            this.ip_filter_rules.iter().find(|r| r.contains(ip))
                                        {
                                            this.ip_check_result = Some((
                                                format!(
                                                    "BLOCKED by {} - {} (level {}: {})",
                                                    rule.start_ip,
                                                    rule.end_ip,
                                                    rule.level,
                                                    rule.description
                                                ),
                                                true,
                                            ));
                                        } else {
                                            this.ip_check_result = Some((
                                                format!("ALLOWED: {ip} is not in IPFilter blocklist."),
                                                false,
                                            ));
                                        }
                                    }
                                    Err(_) => {
                                        this.ip_check_result =
                                            Some(("Enter a valid IPv4 address.".to_string(), true));
                                    }
                                }
                                cx.notify();
                            })),
                    )
                    .when_some(check_res, |row, (msg, blocked)| {
                        row.child(if blocked {
                            Tag::danger().small().child(msg)
                        } else {
                            Tag::success().small().child(msg)
                        })
                    }),
            )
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
                    .child(div().w(px(260.0)).child("IP RANGE"))
                    .child(div().w(px(80.0)).child("LEVEL"))
                    .child(div().flex_1().child("DESCRIPTION")),
            )
            .child(
                v_flex()
                    .id("ipfilter-scroll")
                    .flex_1()
                    .overflow_y_scrollbar()
                    .when(rules.is_empty(), |this| {
                        this.child(
                            div()
                                .p_8()
                                .text_sm()
                                .text_color(theme.muted_foreground)
                                .child("No IPFilter rules loaded. Import ipfilter.dat via Import (aMule/eMule)."),
                        )
                    })
                    .children(rules.into_iter().take(500).enumerate().map(|(i, r)| {
                        h_flex()
                            .id(("ipf-row", i))
                            .w_full()
                            .px_3()
                            .py_2()
                            .border_b_1()
                            .border_color(theme.border)
                            .text_xs()
                            .child(
                                div()
                                    .w(px(260.0))
                                    .child(format!("{} - {}", r.start_ip, r.end_ip)),
                            )
                            .child(div().w(px(80.0)).child(r.level.to_string()))
                            .child(
                                div()
                                    .flex_1()
                                    .text_color(theme.muted_foreground)
                                    .child(r.description),
                            )
                    })),
            )
    }

    fn render_logs_tab(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let theme = cx.theme().colors;
        let logs = self.logs.clone();

        v_flex()
            .id("logs-scroll")
            .size_full()
            .overflow_y_scrollbar()
            .p_3()
            .gap_1p5()
            .children(logs.into_iter().rev().enumerate().map(|(i, log)| {
                let color = match log.level {
                    LogLevel::Info => theme.muted_foreground,
                    LogLevel::Success => theme.success,
                    LogLevel::Warning => theme.warning,
                    LogLevel::Error => theme.danger,
                };
                h_flex()
                    .id(("log-row", i))
                    .gap_2()
                    .text_xs()
                    .child(
                        div()
                            .w(px(64.0))
                            .text_color(theme.muted_foreground)
                            .child(log.timestamp),
                    )
                    .child(Tag::secondary().small().child(log.category))
                    .child(div().flex_1().text_color(color).child(log.message))
            }))
    }
}

fn format_count(n: u32) -> String {
    let s = n.to_string();
    let bytes = s.as_bytes();
    let mut out = String::with_capacity(s.len() + s.len() / 3);
    for (i, &b) in bytes.iter().enumerate() {
        if i > 0 && (bytes.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(b as char);
    }
    out
}
