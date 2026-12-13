mod friends;
mod import_view;
mod networks;
mod preferences;
mod search;
mod shared;
mod statistics;
mod transfers;

use crate::rmule::emule::{self, ImportedEmuleData};
use crate::rmule::config as rmule_config;
use crate::rmule::defaults;
use crate::rmule::ed2k;
use crate::rmule::ipc::client::IpcClient;
use crate::rmule::ipc::protocol::{DaemonSnapshot, DownloadAction, RpcRequest, RpcResponse};
use crate::rmule::model::{
    AichHashSetEntry, ChatMessage, ClientCredit, ClientIdentity, ConnectionState,
    DownloadCategory, DownloadItem, DownloadStatus, FriendEntry, GapRange, ImportReport,
    IpFilterRule, KadNode, LogEntry, LogLevel, Priority, RMuleConfig, SearchResult, SearchScope,
    SearchSession, ServerEntry, SharedFile, StatSample, UploadSession, format_bytes, format_speed,
    infer_file_type,
};
use crate::rmule::network;
use gpui_kit::component::{
    ActiveTheme, Icon, IconName, Sizable, StyledExt as _, Theme, ThemeMode,
    button::{Button, ButtonVariants as _},
    h_flex,
    input::{Input, InputEvent, InputState},
    tag::Tag,
    v_flex,
};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;
use std::collections::HashSet;
use std::net::Ipv4Addr;
use std::path::PathBuf;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NavTab {
    Transfers,
    Networks,
    Search,
    SharedFiles,
    Friends,
    Statistics,
    Preferences,
    ImportEmule,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetworkSubTab {
    Servers,
    KadNodes,
    Credits,
    IpFilter,
    Logs,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServerSortColumn {
    Users,
    Files,
    Ping,
    Priority,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SearchSortColumn {
    Name,
    Size,
    Sources,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransferSortColumn {
    Name,
    Size,
    Completed,
    Speed,
    Progress,
    Sources,
    Priority,
    Status,
    Remaining,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransferBottomTab {
    Peers,
    Uploads,
    Details,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransferContextTarget {
    Download(u64),
    Peer {
        download_id: Option<u64>,
        address: String,
    },
}

#[derive(Debug, Clone)]
pub struct TransferContextMenu {
    pub position: Point<Pixels>,
    pub target: TransferContextTarget,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrefCategory {
    GeneralNetwork,
    Directories,
    Downloads,
    RemoteControl,
    Proxy,
    EngineTweaks,
}

pub struct RMuleApp {
    pub active_tab: NavTab,
    pub network_subtab: NetworkSubTab,
    pub pref_category: PrefCategory,
    pub dark_mode: bool,

    // Split frontend/backend IPC state
    pub ipc: IpcClient,
    pub daemon_pid: Option<u32>,
    pub show_remote_bar: bool,

    // Core rMule state
    pub config: RMuleConfig,
    last_daemon_config: Option<RMuleConfig>,
    pub identity: Option<ClientIdentity>,
    pub categories: Vec<DownloadCategory>,
    pub servers: Vec<ServerEntry>,
    pub downloads: Vec<DownloadItem>,
    pub uploads: Vec<UploadSession>,
    pub shared_files: Vec<SharedFile>,
    pub aich_hashsets: Vec<AichHashSetEntry>,
    pub kad_nodes: Vec<KadNode>,
    pub credits: Vec<ClientCredit>,
    pub cancelled_hashes: Vec<[u8; 16]>,
    pub friends: Vec<FriendEntry>,
    pub shared_dirs: Vec<String>,
    pub server_urls: Vec<String>,
    pub ip_filter_rules: Vec<IpFilterRule>,
    pub logs: Vec<LogEntry>,

    // Connection state
    pub ed2k_state: ConnectionState,
    pub kad_state: ConnectionState,
    pub connected_server_id: Option<u64>,
    pub client_id_label: String,

    // UI selections & filters
    pub selected_download_id: Option<u64>,
    pub transfer_sort_col: Option<TransferSortColumn>,
    pub transfer_sort_desc: bool,
    pub expanded_downloads: HashSet<u64>,
    pub transfer_bottom_tab: TransferBottomTab,
    pub transfer_context_menu: Option<TransferContextMenu>,
    pub file_details_dialog_id: Option<u64>,
    pub client_details_dialog_addr: Option<String>,
    pub selected_server_id: Option<u64>,
    pub server_sort_col: Option<ServerSortColumn>,
    pub server_sort_desc: bool,
    pub selected_friend_id: Option<u64>,
    pub active_category_filter: Option<u32>,
    pub ip_check_result: Option<(String, bool)>,
    pub search_scope: SearchScope,
    pub search_type_filter: String,
    pub search_sort_col: Option<SearchSortColumn>,
    pub search_sort_desc: bool,
    pub search_sessions: Vec<SearchSession>,
    pub stat_history: Vec<StatSample>,
    pub disk_space_warning: Option<String>,
    pub temp_free_bytes: Option<u64>,
    pub active_search_id: Option<u64>,
    pub live_poll_active: bool,
    pub poll_gen: u64,
    pub last_state_rev: u64,
    pub search_results: Vec<SearchResult>,
    pub detected_emule_dirs: Vec<PathBuf>,
    pub last_import_report: Option<ImportReport>,
    pub status_banner: Option<(String, bool)>,
    pub next_id: u64,

    // Interactive GPUI Kit inputs
    pub ed2k_input: Entity<InputState>,
    pub import_path_input: Entity<InputState>,
    pub search_query_input: Entity<InputState>,
    pub search_min_mb_input: Entity<InputState>,
    pub search_max_mb_input: Entity<InputState>,
    pub search_min_src_input: Entity<InputState>,
    pub server_name_input: Entity<InputState>,
    pub server_ip_input: Entity<InputState>,
    pub server_port_input: Entity<InputState>,
    pub server_url_input: Entity<InputState>,
    pub ip_check_input: Entity<InputState>,
    pub friend_msg_input: Entity<InputState>,

    // Preferences inputs bound to rmule.toml (100% wired in rmuled)
    pub pref_nick_input: Entity<InputState>,
    pub pref_tcp_input: Entity<InputState>,
    pub pref_ul_input: Entity<InputState>,
    pub pref_dl_input: Entity<InputState>,
    pub pref_incoming_input: Entity<InputState>,
    pub pref_temp_input: Entity<InputState>,
    pub pref_min_disk_input: Entity<InputState>,
    pub pref_ec_port_input: Entity<InputState>,
    pub pref_ec_pass_input: Entity<InputState>,
    pub pref_proxy_host_input: Entity<InputState>,
    pub pref_proxy_port_input: Entity<InputState>,
    pub pref_proxy_user_input: Entity<InputState>,
    pub pref_proxy_pass_input: Entity<InputState>,
    pub pref_max_peers_input: Entity<InputState>,
    pub pref_rmdf_flush_input: Entity<InputState>,
    pub pref_rmdf_coalesce_input: Entity<InputState>,

    // Remote aMuleGUI-style connection bar inputs
    pub remote_host_input: Entity<InputState>,
    pub remote_port_input: Entity<InputState>,
    pub remote_pass_input: Entity<InputState>,
}

impl RMuleApp {
    pub fn new(window: &mut Window, cx: &mut Context<Self>) -> Self {
        Self::new_with_ipc(IpcClient::default(), window, cx)
    }

    pub fn new_with_ipc(ipc: IpcClient, window: &mut Window, cx: &mut Context<Self>) -> Self {
        let config = RMuleConfig::default();
        let detected = emule::detect_default_emule_dirs();
        let default_import_hint = detected
            .first()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| {
                crate::rmule::storage::platform::candidate_emule_dirs()
                    .into_iter()
                    .next()
                    .map(|p| p.display().to_string())
                    .unwrap_or_else(|| "~/.aMule".to_string())
            });

        let ed2k_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("Paste ed2k://|file|...| or ed2k://|server|...| link...")
        });
        let import_path_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("aMule/eMule directory or file path (server.met, *.part.met, known.met, nodes.dat, emfriends.met)")
                .default_value(default_import_hint)
        });
        let search_query_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("Search files across eD2K / Kad / rMule library (Press Enter)...")
        });
        cx.subscribe_in(&search_query_input, window, |this, _, event, window, cx| {
            if matches!(event, InputEvent::PressEnter { .. }) {
                this.start_search(window, cx);
            }
        })
        .detach();
        let search_min_mb_input =
            cx.new(|cx| InputState::new(window, cx).placeholder("Min MB"));
        let search_max_mb_input =
            cx.new(|cx| InputState::new(window, cx).placeholder("Max MB"));
        let search_min_src_input =
            cx.new(|cx| InputState::new(window, cx).placeholder("Min Src"));
        let server_name_input =
            cx.new(|cx| InputState::new(window, cx).placeholder("Server Name"));
        let server_ip_input =
            cx.new(|cx| InputState::new(window, cx).placeholder("IP (e.g. 176.125.242.230)"));
        let server_port_input =
            cx.new(|cx| InputState::new(window, cx).placeholder("Port").default_value("4661"));
        let server_url_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("http://upd.emule-security.org/server.met or .../nodes.dat")
                .default_value(defaults::DEFAULT_SERVER_MET_URL)
        });
        let ip_check_input = cx.new(|cx| {
            InputState::new(window, cx).placeholder("Test IPv4 against IPFilter (e.g. 192.0.2.5)")
        });
        let friend_msg_input =
            cx.new(|cx| InputState::new(window, cx).placeholder("Type a message to send..."));

        let pref_nick_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("Nickname")
                .default_value(config.nick.clone())
        });
        let pref_tcp_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("4662")
                .default_value(config.tcp_port.to_string())
        });
        let pref_ul_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("0 = unlimited")
                .default_value(config.max_upload_kbps.to_string())
        });
        let pref_dl_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("0 = unlimited")
                .default_value(config.max_download_kbps.to_string())
        });
        let pref_incoming_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("Incoming directory")
                .default_value(config.incoming_dir.clone())
        });
        let pref_temp_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("Temp directory")
                .default_value(config.temp_dir.clone())
        });
        let pref_min_disk_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("512 (0 = disabled)")
                .default_value(config.min_free_disk_mb.to_string())
        });
        let pref_ec_port_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("4712")
                .default_value(config.ec_port.to_string())
        });
        let pref_ec_pass_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("Required to enable remote GUI RPC")
                .default_value(config.ec_password.clone())
        });
        let pref_proxy_host_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("127.0.0.1")
                .default_value(config.proxy_host.clone())
        });
        let pref_proxy_port_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("1080")
                .default_value(config.proxy_port.to_string())
        });
        let pref_proxy_user_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("Proxy username")
                .default_value(config.proxy_user.clone())
        });
        let pref_proxy_pass_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("Proxy password")
                .default_value(config.proxy_password.clone())
        });
        let pref_max_peers_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("4")
                .default_value(config.max_concurrent_peers_per_file.to_string())
        });
        let pref_rmdf_flush_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("15")
                .default_value(config.rmdf_flush_interval_secs.to_string())
        });
        let pref_rmdf_coalesce_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("1024")
                .default_value(config.rmdf_coalesce_kb.to_string())
        });
        let remote_host_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("Remote Host / IP (e.g. 192.168.1.50)")
                .default_value("127.0.0.1")
        });
        let remote_port_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("4712")
                .default_value("4712")
        });
        let remote_pass_input = cx.new(|cx| {
            InputState::new(window, cx).placeholder("Remote RPC Password (ECPassword)")
        });

        let init_servers = defaults::default_servers(1);
        let init_next_id = init_servers.len() as u64 + 1;
        let mut app = Self {
            active_tab: NavTab::Transfers,
            network_subtab: NetworkSubTab::Servers,
            pref_category: PrefCategory::GeneralNetwork,
            dark_mode: false,
            ipc: ipc.clone(),
            daemon_pid: None,
            show_remote_bar: ipc.is_remote(),
            config,
            last_daemon_config: None,
            identity: None,
            categories: Vec::new(),
            servers: init_servers,
            downloads: Vec::new(),
            uploads: Vec::new(),
            shared_files: Vec::new(),
            aich_hashsets: Vec::new(),
            kad_nodes: defaults::default_kad_nodes(),
            credits: Vec::new(),
            cancelled_hashes: Vec::new(),
            friends: Vec::new(),
            shared_dirs: Vec::new(),
            server_urls: defaults::default_server_urls(),
            ip_filter_rules: Vec::new(),
            logs: Vec::new(),
            ed2k_state: ConnectionState::Disconnected,
            kad_state: ConnectionState::Disconnected,
            connected_server_id: None,
            client_id_label: "Not connected".to_string(),
            selected_download_id: None,
            transfer_sort_col: None,
            transfer_sort_desc: false,
            expanded_downloads: HashSet::new(),
            transfer_bottom_tab: TransferBottomTab::Peers,
            transfer_context_menu: None,
            file_details_dialog_id: None,
            client_details_dialog_addr: None,
            selected_server_id: Some(1),
            server_sort_col: Some(ServerSortColumn::Users),
            server_sort_desc: true,
            selected_friend_id: None,
            active_category_filter: None,
            ip_check_result: None,
            search_scope: SearchScope::GlobalServers,
            search_type_filter: "All".to_string(),
            search_sort_col: Some(SearchSortColumn::Sources),
            search_sort_desc: true,
            search_sessions: Vec::new(),
            stat_history: Vec::new(),
            disk_space_warning: None,
            temp_free_bytes: None,
            active_search_id: None,
            live_poll_active: false,
            poll_gen: 0,
            last_state_rev: 0,
            search_results: Vec::new(),
            detected_emule_dirs: detected.clone(),
            last_import_report: None,
            status_banner: None,
            next_id: init_next_id,
            ed2k_input,
            import_path_input,
            search_query_input,
            search_min_mb_input,
            search_max_mb_input,
            search_min_src_input,
            server_name_input,
            server_ip_input,
            server_port_input,
            server_url_input,
            ip_check_input,
            friend_msg_input,
            pref_nick_input,
            pref_tcp_input,
            pref_ul_input,
            pref_dl_input,
            pref_incoming_input,
            pref_temp_input,
            pref_min_disk_input,
            pref_ec_port_input,
            pref_ec_pass_input,
            pref_proxy_host_input,
            pref_proxy_port_input,
            pref_proxy_user_input,
            pref_proxy_pass_input,
            pref_max_peers_input,
            pref_rmdf_flush_input,
            pref_rmdf_coalesce_input,
            remote_host_input,
            remote_port_input,
            remote_pass_input,
        };

        app.push_log(
            LogLevel::Info,
            "rMule",
            "rMule started (Rust + GPUI Kit). Use 'Import (aMule/eMule)' to migrate existing aMule/eMule files.",
        );
        if !detected.is_empty() {
            app.push_log(
                LogLevel::Success,
                "Import",
                format!(
                    "Detected {} local aMule/eMule profile directories available for read-only import.",
                    detected.len()
                ),
            );
        }

        // Connect to running rmuled (or auto-spawn sibling rmuled detached in background)
        let ipc_boot = ipc;
        cx.spawn_in(window, async move |this, cx| {
            let boot = cx
                .background_executor()
                .spawn(async move {
                    let pid = ipc_boot.ensure_daemon_running()?;
                    let resp = ipc_boot.call(RpcRequest::GetState)?;
                    Ok::<(u32, RpcResponse), std::io::Error>((pid, resp))
                })
                .await;

            let _ = this.update_in(cx, |app, window, cx| match boot {
                Ok((pid, RpcResponse::State { snapshot, .. })) => {
                    app.daemon_pid = Some(pid);
                    let needs_stats = snapshot.servers.iter().all(|s| s.users == 0 && s.files == 0);
                    app.apply_daemon_snapshot(*snapshot, window, cx);
                    if needs_stats && !app.servers.is_empty() {
                        app.dispatch_rpc(RpcRequest::RefreshServerStats, window, cx);
                    }
                    cx.notify();
                }
                Ok((pid, _)) => {
                    app.daemon_pid = Some(pid);
                    cx.notify();
                }
                Err(e) => {
                    app.daemon_pid = None;
                    app.push_log(
                        LogLevel::Warning,
                        "IPC",
                        format!("Running in standalone mode (rmuled unavailable: {e})"),
                    );
                    cx.notify();
                }
            });
        })
        .detach();

        app
    }

    pub fn apply_daemon_snapshot(
        &mut self,
        snap: DaemonSnapshot,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let prev_max_search_id = self.search_sessions.iter().map(|s| s.id).max().unwrap_or(0);
        self.daemon_pid = Some(snap.pid);
        self.last_state_rev = snap.state_rev;
        if update_preferences_from_daemon(&mut self.last_daemon_config, &mut self.config, snap.config) {
            self.sync_pref_inputs(window, cx);
        }
        self.identity = snap.identity;
        self.categories = snap.categories;
        self.servers = snap.servers;
        self.downloads = snap.downloads;
        self.uploads = snap.uploads;
        self.shared_files = snap.shared_files;
        self.aich_hashsets = snap.aich_hashsets;
        self.kad_nodes = snap.kad_nodes;
        self.credits = snap.credits;
        self.cancelled_hashes = snap.cancelled_hashes;
        self.friends = snap.friends;
        self.shared_dirs = snap.shared_dirs;
        self.server_urls = snap.server_urls;
        self.ip_filter_rules = snap.ip_filter_rules;
        self.logs = snap.logs;
        self.ed2k_state = snap.ed2k_state;
        self.kad_state = snap.kad_state;
        self.connected_server_id = snap.connected_server_id;
        self.client_id_label = snap.client_id_label;
        self.search_sessions = snap.searches;
        self.stat_history = snap.stat_history;
        self.disk_space_warning = snap.disk_space_warning;
        self.temp_free_bytes = snap.temp_free_bytes;
        self.last_import_report = snap.last_import_report;

        // Auto-focus newly created search tab or fall back when active tab is closed
        let new_max_search_id = self.search_sessions.iter().map(|s| s.id).max().unwrap_or(0);
        if new_max_search_id > prev_max_search_id {
            self.active_search_id = Some(new_max_search_id);
        } else if !self
            .search_sessions
            .iter()
            .any(|s| Some(s.id) == self.active_search_id)
        {
            self.active_search_id = self.search_sessions.last().map(|s| s.id);
        }

        if self.selected_download_id.is_none()
            || !self
                .downloads
                .iter()
                .any(|d| Some(d.id) == self.selected_download_id)
        {
            self.selected_download_id = self.downloads.first().map(|d| d.id);
        }
        if self.selected_server_id.is_none()
            || !self
                .servers
                .iter()
                .any(|s| Some(s.id) == self.selected_server_id)
        {
            self.selected_server_id = self.servers.first().map(|s| s.id);
        }
        if self.selected_friend_id.is_none()
            || !self
                .friends
                .iter()
                .any(|f| Some(f.id) == self.selected_friend_id)
        {
            self.selected_friend_id = self.friends.first().map(|f| f.id);
        }

        let needs_poll = self.search_sessions.iter().any(|s| s.in_progress)
            || self
                .downloads
                .iter()
                .any(|d| d.status == DownloadStatus::Downloading)
            || !self.uploads.is_empty()
            || self.ed2k_state == ConnectionState::Connecting
            || self.kad_state == ConnectionState::Connecting
            || self.active_tab == NavTab::Statistics;
        if needs_poll {
            self.ensure_live_poll(window, cx);
        }
    }

    pub fn ensure_live_poll(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.live_poll_active || self.daemon_pid.is_none() {
            return;
        }
        self.live_poll_active = true;
        let my_gen = self.poll_gen;
        let ipc = self.ipc.clone();
        let initial_rev = self.last_state_rev;
        cx.spawn_in(window, async move |this, cx| {
            let mut delay_ms: u64 = 400;
            let mut known_rev = initial_rev;
            loop {
                cx.background_executor()
                    .timer(std::time::Duration::from_millis(delay_ms))
                    .await;
                let ipc_step = ipc.clone();
                let req = RpcRequest::GetStateIfChanged {
                    since_rev: known_rev,
                };
                let res = cx
                    .background_executor()
                    .spawn(async move { ipc_step.call(req) })
                    .await;

                let mut keep_going = false;
                let updated = this.update_in(cx, |app, window, cx| {
                    // Stop immediately if the user switched daemons
                    if app.poll_gen != my_gen || app.daemon_pid.is_none() {
                        return;
                    }
                    keep_going = true;
                    match res {
                        Ok(RpcResponse::Unchanged { state_rev }) => {
                            known_rev = state_rev;
                            let is_fast = app.search_sessions.iter().any(|s| s.in_progress)
                                || app.ed2k_state == ConnectionState::Connecting
                                || app.kad_state == ConnectionState::Connecting;
                            let is_active = app
                                .downloads
                                .iter()
                                .any(|d| d.status == DownloadStatus::Downloading)
                                || !app.uploads.is_empty()
                                || app.active_tab == NavTab::Statistics;
                            delay_ms = if is_fast {
                                400
                            } else if is_active {
                                1200
                            } else {
                                3000
                            };
                        }
                        Ok(RpcResponse::State { snapshot, .. }) => {
                            known_rev = snapshot.state_rev;
                            let is_fast = snapshot.searches.iter().any(|s| s.in_progress)
                                || snapshot.ed2k_state == ConnectionState::Connecting
                                || snapshot.kad_state == ConnectionState::Connecting;
                            let is_active = snapshot
                                .downloads
                                .iter()
                                .any(|d| d.status == DownloadStatus::Downloading)
                                || !snapshot.uploads.is_empty()
                                || app.active_tab == NavTab::Statistics;
                            delay_ms = if is_fast {
                                400
                            } else if is_active {
                                1200
                            } else {
                                3000
                            };

                            app.apply_daemon_snapshot(*snapshot, window, cx);
                            cx.notify();
                        }
                        _ => {
                            // Transient RPC error: back off instead of permanently stopping poll
                            delay_ms = 3000;
                        }
                    }
                });
                if updated.is_err() || !keep_going {
                    break;
                }
            }
            let _ = this.update(cx, |app, _| {
                if app.poll_gen == my_gen {
                    app.live_poll_active = false;
                }
            });
        })
        .detach();
    }

    pub fn start_search(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let query = self.search_query_input.read(cx).value().trim().to_string();
        let scope = self.search_scope;
        let file_type = self.search_type_filter.clone();
        if query.is_empty() && scope != SearchScope::LocalLibrary {
            self.set_banner("Enter a search keyword (e.g. readme, ubuntu, pdf).", true);
            cx.notify();
            return;
        }

        if self.daemon_pid.is_some() {
            self.dispatch_rpc(
                RpcRequest::StartSearch {
                    query,
                    scope,
                    file_type,
                },
                window,
                cx,
            );
            return;
        }

        // Standalone fallback (Local Files only)
        self.rebuild_search_index(cx);
        let id = self.alloc_id();
        let results = self.search_results.clone();
        let count = results.len();
        self.search_sessions.push(SearchSession {
            id,
            query: if query.is_empty() {
                "*".to_string()
            } else {
                query
            },
            scope: SearchScope::LocalLibrary,
            file_type,
            progress: 100,
            in_progress: false,
            status_text: format!("Local library: {count} match(es)."),
            results,
        });
        self.active_search_id = Some(id);
        cx.notify();
    }

    /// Dispatches an RPC request to `rmuled` on a background thread and syncs the UI snapshot.
    pub fn dispatch_rpc(
        &mut self,
        req: RpcRequest,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let ipc = self.ipc.clone();
        cx.spawn_in(window, async move |this, cx| {
            let res = cx
                .background_executor()
                .spawn(async move { ipc.call(req) })
                .await;

            let _ = this.update_in(cx, |app, window, cx| match res {
                Ok(RpcResponse::State {
                    message,
                    is_error,
                    snapshot,
                }) => {
                    app.apply_daemon_snapshot(*snapshot, window, cx);
                    if let Some(msg) = message {
                        app.set_banner(msg, is_error);
                    }
                    cx.notify();
                }
                Ok(RpcResponse::Ack { message }) => {
                    app.set_banner(message, false);
                    cx.notify();
                }
                Ok(RpcResponse::Error { message }) => {
                    app.set_banner(message, true);
                    cx.notify();
                }
                Ok(RpcResponse::Pong { pid, .. }) => {
                    app.daemon_pid = Some(pid);
                    cx.notify();
                }
                Ok(RpcResponse::Unchanged { state_rev }) => {
                    app.last_state_rev = state_rev;
                }
                Err(e) => {
                    app.daemon_pid = None;
                    app.set_banner(format!("IPC error: {e}"), true);
                    cx.notify();
                }
            });
        })
        .detach();
    }

    pub fn shutdown_daemon_and_quit(&mut self, cx: &mut Context<Self>) {
        if self.daemon_pid.is_some() {
            let _ = self.ipc.call(RpcRequest::Shutdown);
        }
        cx.quit();
    }

    pub fn trigger_download_action(
        &mut self,
        id: u64,
        action: DownloadAction,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.daemon_pid.is_some() {
            self.dispatch_rpc(RpcRequest::DownloadAction { id, action }, window, cx);
            return;
        }
        match action {
            DownloadAction::Resume => {
                if let Some(d) = self.downloads.iter_mut().find(|d| d.id == id) {
                    d.status = DownloadStatus::Downloading;
                }
            }
            DownloadAction::Pause => {
                if let Some(d) = self.downloads.iter_mut().find(|d| d.id == id) {
                    d.status = DownloadStatus::Paused;
                    d.speed_bps = 0;
                }
            }
            DownloadAction::CyclePriority => {
                if let Some(d) = self.downloads.iter_mut().find(|d| d.id == id) {
                    d.priority = d.priority.cycle();
                }
            }
            DownloadAction::SetPriority(prio) => {
                if let Some(d) = self.downloads.iter_mut().find(|d| d.id == id) {
                    d.priority = prio;
                }
            }
            DownloadAction::Remove => {
                self.downloads.retain(|d| d.id != id);
                self.selected_download_id = self.downloads.first().map(|d| d.id);
            }
        }
        cx.notify();
    }

    pub fn add_peer_to_friends(
        &mut self,
        addr_str: &str,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let parsed: Option<(Ipv4Addr, u16)> = addr_str.rsplit_once(':').and_then(|(ip_s, p_s)| {
            let ip = ip_s.parse::<Ipv4Addr>().ok()?;
            let port = p_s.parse::<u16>().ok()?;
            Some((ip, port))
        });
        let Some((ip, port)) = parsed else {
            self.set_banner(format!("Invalid peer address: {addr_str}"), true);
            cx.notify();
            return;
        };
        let name = format!("Peer {ip}:{port}");
        if self.daemon_pid.is_some() {
            self.dispatch_rpc(RpcRequest::AddFriend { name, ip, port }, window, cx);
            return;
        }
        if !self
            .friends
            .iter()
            .any(|f| f.last_ip == Some(ip) && f.last_port == port)
        {
            let fid = self.alloc_id();
            let mut hash = [0u8; 16];
            hash[0..4].copy_from_slice(&ip.octets());
            hash[4..6].copy_from_slice(&port.to_le_bytes());
            self.friends.push(FriendEntry {
                id: fid,
                name: name.clone(),
                user_hash: hash,
                last_ip: Some(ip),
                last_port: port,
                last_seen: chrono::Utc::now().timestamp() as u32,
                last_chatted: 0,
                has_friend_slot: false,
                messages: Vec::new(),
            });
            self.set_banner(format!("Added {name} to Friends."), false);
        } else {
            self.set_banner(format!("{name} is already in Friends."), false);
        }
        cx.notify();
    }

    pub fn send_message_to_peer(
        &mut self,
        addr_str: &str,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.add_peer_to_friends(addr_str, window, cx);
        if let Some((ip_s, p_s)) = addr_str.rsplit_once(':')
            && let (Ok(ip), Ok(port)) = (ip_s.parse::<Ipv4Addr>(), p_s.parse::<u16>())
            && let Some(f) = self
                .friends
                .iter()
                .find(|f| f.last_ip == Some(ip) && f.last_port == port)
        {
            self.selected_friend_id = Some(f.id);
        }
        self.active_tab = NavTab::Friends;
        cx.notify();
    }

    pub fn clear_completed_downloads(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.daemon_pid.is_some() {
            self.dispatch_rpc(RpcRequest::ClearCompletedDownloads, window, cx);
            return;
        }
        let before = self.downloads.len();
        self.downloads.retain(|d| d.status != DownloadStatus::Complete);
        let cleared = before.saturating_sub(self.downloads.len());
        self.set_banner(format!("Cleared {cleared} completed download(s)."), false);
        cx.notify();
    }

    pub fn drop_download_source(
        &mut self,
        download_id: u64,
        peer_address: String,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.daemon_pid.is_some() {
            self.dispatch_rpc(
                RpcRequest::DropDownloadSource {
                    download_id,
                    peer_address,
                },
                window,
                cx,
            );
            return;
        }
        if let Some(d) = self.downloads.iter_mut().find(|d| d.id == download_id) {
            d.active_peers.retain(|p| p.address != peer_address);
        }
        cx.notify();
    }

    pub fn drop_unreachable_sources(
        &mut self,
        download_id: u64,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.daemon_pid.is_some() {
            self.dispatch_rpc(RpcRequest::DropUnreachableSources { download_id }, window, cx);
            return;
        }
        if let Some(d) = self.downloads.iter_mut().find(|d| d.id == download_id) {
            d.active_peers
                .retain(|p| !matches!(p.status.as_str(), "Unreachable" | "Idle" | "Finished"));
        }
        cx.notify();
    }

    pub fn set_download_category(
        &mut self,
        download_id: u64,
        category: u32,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.daemon_pid.is_some() {
            self.dispatch_rpc(
                RpcRequest::SetDownloadCategory {
                    download_id,
                    category,
                },
                window,
                cx,
            );
            return;
        }
        if let Some(d) = self.downloads.iter_mut().find(|d| d.id == download_id) {
            d.category = category;
        }
        cx.notify();
    }

    pub fn open_path_in_os(&mut self, path: &std::path::Path, cx: &mut Context<Self>) {
        if !path.exists() {
            self.set_banner(format!("Path does not exist: {}", path.display()), true);
            cx.notify();
            return;
        }
        #[cfg(target_os = "macos")]
        let res = std::process::Command::new("open").arg(path).spawn();
        #[cfg(target_os = "linux")]
        let res = std::process::Command::new("xdg-open").arg(path).spawn();
        #[cfg(target_os = "windows")]
        let res = std::process::Command::new("cmd")
            .args(["/C", "start", ""])
            .arg(path)
            .spawn();

        match res {
            Ok(_) => self.set_banner(format!("Opened {}", path.display()), false),
            Err(e) => self.set_banner(format!("Failed to open {}: {e}", path.display()), true),
        }
        cx.notify();
    }

    pub fn alloc_id(&mut self) -> u64 {
        let id = self.next_id;
        self.next_id += 1;
        id
    }

    pub fn push_log(&mut self, level: LogLevel, category: &str, message: impl Into<String>) {
        let timestamp = chrono::Local::now().format("%H:%M:%S").to_string();
        self.logs.push(LogEntry {
            timestamp,
            level,
            category: category.to_string(),
            message: message.into(),
        });
        if self.logs.len() > 500 {
            self.logs.drain(0..100);
        }
    }

    pub fn set_banner(&mut self, msg: impl Into<String>, is_error: bool) {
        self.status_banner = Some((msg.into(), is_error));
    }

    /// Switches the active backend target (local `rmuled` or remote TCP `rmuled`),
    /// verifies connectivity, and reloads the full daemon state snapshot.
    pub fn connect_to_daemon(
        &mut self,
        new_ipc: IpcClient,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.poll_gen = self.poll_gen.wrapping_add(1);
        self.live_poll_active = false;
        self.last_state_rev = 0;
        self.last_daemon_config = None;
        self.ipc = new_ipc.clone();
        self.daemon_pid = None;
        let label = new_ipc.target_label();
        self.set_banner(format!("Connecting to rmuled ({label})..."), false);
        cx.notify();

        cx.spawn_in(window, async move |this, cx| {
            let boot = cx
                .background_executor()
                .spawn(async move {
                    let pid = new_ipc.ensure_daemon_running()?;
                    let resp = new_ipc.call(RpcRequest::GetState)?;
                    Ok::<(u32, RpcResponse), std::io::Error>((pid, resp))
                })
                .await;

            let _ = this.update_in(cx, |app, window, cx| match boot {
                Ok((pid, RpcResponse::State { snapshot, .. })) => {
                    app.daemon_pid = Some(pid);
                    app.apply_daemon_snapshot(*snapshot, window, cx);
                    app.set_banner(
                        format!("Connected to rmuled ({label}, PID {pid})."),
                        false,
                    );
                    cx.notify();
                }
                Ok((_, RpcResponse::Error { message })) => {
                    app.daemon_pid = None;
                    app.set_banner(format!("Remote RPC rejected ({label}): {message}"), true);
                    cx.notify();
                }
                Ok((pid, _)) => {
                    app.daemon_pid = Some(pid);
                    cx.notify();
                }
                Err(e) => {
                    app.daemon_pid = None;
                    app.set_banner(format!("Failed connecting to rmuled ({label}): {e}"), true);
                    cx.notify();
                }
            });
        })
        .detach();
    }

    pub fn sync_pref_inputs(&self, window: &mut Window, cx: &mut Context<Self>) {
        let cfg = self.config.clone();
        self.pref_nick_input
            .update(cx, |s, cx| s.set_value(cfg.nick.clone(), window, cx));
        self.pref_tcp_input
            .update(cx, |s, cx| s.set_value(cfg.tcp_port.to_string(), window, cx));
        self.pref_ul_input.update(cx, |s, cx| {
            s.set_value(cfg.max_upload_kbps.to_string(), window, cx)
        });
        self.pref_dl_input.update(cx, |s, cx| {
            s.set_value(cfg.max_download_kbps.to_string(), window, cx)
        });
        self.pref_incoming_input.update(cx, |s, cx| {
            s.set_value(cfg.incoming_dir.clone(), window, cx)
        });
        self.pref_temp_input
            .update(cx, |s, cx| s.set_value(cfg.temp_dir.clone(), window, cx));
        self.pref_min_disk_input.update(cx, |s, cx| {
            s.set_value(cfg.min_free_disk_mb.to_string(), window, cx)
        });
        self.pref_ec_port_input.update(cx, |s, cx| {
            s.set_value(cfg.ec_port.to_string(), window, cx)
        });
        self.pref_ec_pass_input.update(cx, |s, cx| {
            s.set_value(cfg.ec_password.clone(), window, cx)
        });
        self.pref_proxy_host_input.update(cx, |s, cx| {
            s.set_value(cfg.proxy_host.clone(), window, cx)
        });
        self.pref_proxy_port_input.update(cx, |s, cx| {
            s.set_value(cfg.proxy_port.to_string(), window, cx)
        });
        self.pref_proxy_user_input.update(cx, |s, cx| {
            s.set_value(cfg.proxy_user.clone(), window, cx)
        });
        self.pref_proxy_pass_input.update(cx, |s, cx| {
            s.set_value(cfg.proxy_password.clone(), window, cx)
        });
        self.pref_max_peers_input.update(cx, |s, cx| {
            s.set_value(cfg.max_concurrent_peers_per_file.to_string(), window, cx)
        });
        self.pref_rmdf_flush_input.update(cx, |s, cx| {
            s.set_value(cfg.rmdf_flush_interval_secs.to_string(), window, cx)
        });
        self.pref_rmdf_coalesce_input.update(cx, |s, cx| {
            s.set_value(cfg.rmdf_coalesce_kb.to_string(), window, cx)
        });
    }

    pub fn apply_imported_data(
        &mut self,
        data: ImportedEmuleData,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if let Some(cfg) = data.config {
            self.config = cfg;
            self.sync_pref_inputs(window, cx);
        }
        if let Some(ident) = data.identity {
            self.identity = Some(ident);
        }
        for cat in data.categories {
            if !self.categories.iter().any(|c| c.id == cat.id) {
                self.categories.push(cat);
            }
        }
        self.categories.sort_by_key(|c| c.id);

        let mut existing_srv: HashSet<_> =
            self.servers.iter().map(|s| s.address().to_ascii_lowercase()).collect();
        for mut srv in data.servers {
            if existing_srv.insert(srv.address().to_ascii_lowercase()) {
                srv.id = self.alloc_id();
                self.servers.push(srv);
            }
        }

        let mut existing_dl: HashSet<[u8; 16]> =
            self.downloads.iter().map(|d| d.file_hash).collect();
        for mut dl in data.downloads {
            if existing_dl.insert(dl.file_hash) {
                dl.id = self.alloc_id();
                self.downloads.push(dl);
            }
        }

        let mut existing_shared: HashSet<[u8; 16]> =
            self.shared_files.iter().map(|f| f.file_hash).collect();
        for mut sf in data.known_files {
            if existing_shared.insert(sf.file_hash) {
                sf.id = self.alloc_id();
                self.shared_files.push(sf);
            }
        }

        let mut existing_kad: HashSet<[u8; 16]> =
            self.kad_nodes.iter().map(|n| n.kad_id).collect();
        for node in data.kad_nodes {
            if existing_kad.insert(node.kad_id) {
                self.kad_nodes.push(node);
            }
        }

        let mut existing_credits: HashSet<[u8; 16]> =
            self.credits.iter().map(|c| c.user_hash).collect();
        for cred in data.credits {
            if existing_credits.insert(cred.user_hash) {
                self.credits.push(cred);
            }
        }

        let mut existing_aich: HashSet<[u8; 20]> = self
            .aich_hashsets
            .iter()
            .map(|a| a.master_hash_sha1)
            .collect();
        for aich in data.aich_hashsets {
            if existing_aich.insert(aich.master_hash_sha1) {
                self.aich_hashsets.push(aich);
            }
        }

        let mut existing_cancelled: HashSet<[u8; 16]> =
            self.cancelled_hashes.iter().copied().collect();
        for h in data.cancelled_hashes {
            if existing_cancelled.insert(h) {
                self.cancelled_hashes.push(h);
            }
        }

        let mut existing_friends: HashSet<_> = self.friends.iter().map(FriendEntry::identity).collect();
        for mut fr in data.friends {
            if existing_friends.insert(fr.identity()) {
                fr.id = self.alloc_id();
                self.friends.push(fr);
            }
        }

        for d in data.shared_dirs {
            if !self.shared_dirs.contains(&d) {
                self.shared_dirs.push(d);
            }
        }
        for u in data.server_urls {
            if !self.server_urls.contains(&u) {
                self.server_urls.push(u);
            }
        }
        if !data.ip_filter_rules.is_empty() {
            self.ip_filter_rules.extend(data.ip_filter_rules);
        }

        if self.selected_download_id.is_none() {
            self.selected_download_id = self.downloads.first().map(|d| d.id);
        }
        if self.selected_server_id.is_none() {
            self.selected_server_id = self.servers.first().map(|s| s.id);
        }
        if self.selected_friend_id.is_none() {
            self.selected_friend_id = self.friends.first().map(|f| f.id);
        }

        let summary = data.report.summary_line();
        if data.report.warnings.is_empty() {
            self.push_log(LogLevel::Success, "aMule/eMule Import", summary.clone());
            self.set_banner(summary, false);
        } else {
            for w in &data.report.warnings {
                self.push_log(LogLevel::Warning, "aMule/eMule Import", w.clone());
            }
            self.set_banner(
                format!("{} ({} warning(s))", summary, data.report.warnings.len()),
                data.report.total_items() == 0,
            );
        }

        self.last_import_report = Some(data.report);
        self.rebuild_search_index(cx);
        cx.notify();
    }

    pub fn import_path(&mut self, path: PathBuf, window: &mut Window, cx: &mut Context<Self>) {
        if self.daemon_pid.is_some() {
            self.dispatch_rpc(
                RpcRequest::ImportPath {
                    path: path.display().to_string(),
                },
                window,
                cx,
            );
            return;
        }
        let next_id = self.next_id;
        let data = if path.is_dir() {
            emule::import_emule_directory(&path, next_id)
        } else {
            emule::import_single_file(&path, next_id)
        };
        self.apply_imported_data(data, window, cx);
    }

    pub fn browse_import_directory(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let rx = cx.prompt_for_paths(PathPromptOptions {
            files: false,
            directories: true,
            multiple: false,
            prompt: Some("Select aMule/eMule Profile Directory to Import into rMule".into()),
        });
        cx.spawn_in(window, async move |this, cx| {
            if let Ok(Ok(Some(paths))) = rx.await
                && let Some(dir) = paths.into_iter().next()
            {
                let _ = this.update_in(cx, |app, window, cx| {
                    app.import_path_input.update(cx, |s, cx| {
                        s.set_value(dir.display().to_string(), window, cx)
                    });
                    app.import_path(dir, window, cx);
                });
            }
        })
        .detach();
    }

    pub fn browse_import_files(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let rx = cx.prompt_for_paths(PathPromptOptions {
            files: true,
            directories: false,
            multiple: true,
            prompt: Some(
                "Select aMule/eMule File(s) (server.met, *.part.met, known.met, nodes.dat, emfriends.met)"
                    .into(),
            ),
        });
        cx.spawn_in(window, async move |this, cx| {
            if let Ok(Ok(Some(paths))) = rx.await {
                let _ = this.update_in(cx, |app, window, cx| {
                    for p in paths {
                        app.import_path(p, window, cx);
                    }
                });
            }
        })
        .detach();
    }

    pub fn generate_and_import_sample(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.daemon_pid.is_some() {
            self.dispatch_rpc(RpcRequest::GenerateDemoEmule, window, cx);
            return;
        }
        let sample_dir = std::env::temp_dir().join("rmule_demo_emule_profile");
        match emule::generate_sample_emule_dir(&sample_dir) {
            Ok(()) => {
                self.import_path_input.update(cx, |s, cx| {
                    s.set_value(sample_dir.display().to_string(), window, cx)
                });
                self.push_log(
                    LogLevel::Info,
                    "aMule/eMule Import",
                    format!(
                        "Generated demo aMule/eMule profile at {} for import verification.",
                        sample_dir.display()
                    ),
                );
                self.import_path(sample_dir, window, cx);
            }
            Err(e) => {
                self.push_log(
                    LogLevel::Error,
                    "aMule/eMule Import",
                    format!("Failed to create demo profile: {e}"),
                );
                self.set_banner(format!("Failed to generate demo profile: {e}"), true);
                cx.notify();
            }
        }
    }

    pub fn add_ed2k_from_input(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let text = self.ed2k_input.read(cx).value().to_string();
        if self.daemon_pid.is_some() {
            self.ed2k_input
                .update(cx, |s, cx| s.set_value("", window, cx));
            self.dispatch_rpc(RpcRequest::AddEd2kLinks { text }, window, cx);
            return;
        }
        let links = ed2k::parse_ed2k_links_from_text(&text);
        if links.is_empty() {
            self.set_banner("No valid ed2k:// link found in input.", true);
            cx.notify();
            return;
        }
        let mut added_files = 0usize;
        let mut added_servers = 0usize;
        for link in links {
            match link {
                ed2k::Ed2kLink::File {
                    name,
                    size,
                    hash,
                    aich_hash,
                    part_hashes,
                    ..
                } => {
                    if !self.downloads.iter().any(|d| d.file_hash == hash) {
                        let id = self.alloc_id();
                        let file_type = infer_file_type(&name);
                        let gaps = if size > 0 {
                            vec![GapRange {
                                start: 0,
                                end: size.saturating_sub(1),
                            }]
                        } else {
                            Vec::new()
                        };
                        self.downloads.push(DownloadItem {
                            id,
                            file_name: name,
                            part_file_name: Some(format!("{id:03}.part")),
                            source_met_path: None,
                            file_hash: hash,
                            part_hashes,
                            aich_hash,
                            file_size: size,
                            transferred: 0,
                            completed_bytes: 0,
                            gaps,
                            status: DownloadStatus::Waiting,
                            priority: Priority::Normal,
                            category: 0,
                            file_type,
                            speed_bps: 0,
                            sources_total: 0,
                            sources_active: 0,
                            active_peers: Vec::new(),
                            last_seen_complete: None,
                            added_timestamp: chrono::Utc::now().timestamp() as u32,
                            raw_tags: Vec::new(),
                            bitmap: Some(crate::rmule::storage::bitmap::TransferBitmap::new(size)),
                            is_native_rmdl: true,
                        });
                        self.selected_download_id = Some(id);
                        added_files += 1;
                    }
                }
                ed2k::Ed2kLink::Server { ip, port } => {
                    if let Ok(ipv4) = ip.parse::<Ipv4Addr>()
                        && !self.servers.iter().any(|s| s.ip == ipv4 && s.port == port)
                    {
                        let id = self.alloc_id();
                        self.servers.push(ServerEntry {
                            id,
                            name: format!("Server {ipv4}:{port}"),
                            description: "Added via ed2k:// link".to_string(),
                            ip: ipv4,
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
                            is_static: false,
                            connected: false,
                            udp_flags: 0,
                            aux_ports: None,
                        });
                        added_servers += 1;
                    }
                }
                ed2k::Ed2kLink::ServerList { url } | ed2k::Ed2kLink::NodesList { url } => {
                    if !self.server_urls.contains(&url) {
                        self.server_urls.push(url);
                    }
                }
            }
        }
        self.ed2k_input
            .update(cx, |s, cx| s.set_value("", window, cx));
        let msg = format!(
            "Added {added_files} download(s) and {added_servers} server(s) from ed2k:// link."
        );
        self.push_log(LogLevel::Success, "eD2K", msg.clone());
        self.set_banner(msg, false);
        cx.notify();
    }

    pub fn probe_and_connect_server(&mut self, server_id: u64, cx: &mut Context<Self>) {
        let Some(srv) = self.servers.iter().find(|s| s.id == server_id).cloned() else {
            return;
        };
        self.ed2k_state = ConnectionState::Connecting;
        self.push_log(
            LogLevel::Info,
            "eD2K",
            format!("Probing eD2K server {} ({}:{})...", srv.name, srv.ip, srv.port),
        );
        cx.notify();

        let nick = self.config.nick.clone();
        let tcp_port = self.config.tcp_port;
        cx.spawn(async move |this, cx| {
            let result = cx
                .background_executor()
                .spawn(async move {
                    network::probe_ed2k_server(srv.id, srv.ip, srv.port, &nick, tcp_port)
                })
                .await;

            let _ = this.update(cx, |app, cx| {
                for s in &mut app.servers {
                    s.connected = false;
                }
                if let Some(target) = app.servers.iter_mut().find(|s| s.id == result.server_id) {
                    if result.reachable {
                        target.ping_ms = result.latency_ms;
                        if let Some(u) = result.users {
                            target.users = u;
                        }
                        if let Some(f) = result.files {
                            target.files = f;
                        }
                        if let Some(m) = result.max_users {
                            target.max_users = m;
                        }
                        target.connected = true;
                        target.fail_count = 0;
                        let cid = result.client_id.unwrap_or(0);
                        let kind = if result.is_high_id { "HighID" } else { "LowID" };
                        app.connected_server_id = Some(target.id);
                        app.ed2k_state = ConnectionState::Connected;
                        app.client_id_label = format!("{kind} {cid} ({})", target.name);
                        app.push_log(LogLevel::Success, "eD2K", result.message.clone());
                        app.set_banner(result.message, false);
                    } else {
                        target.fail_count += 1;
                        app.connected_server_id = None;
                        app.ed2k_state = ConnectionState::Disconnected;
                        app.client_id_label = "Disconnected".to_string();
                        app.push_log(LogLevel::Warning, "eD2K", result.message.clone());
                        app.set_banner(result.message, true);
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    pub fn toggle_connect_all(&mut self, cx: &mut Context<Self>) {
        if self.ed2k_state != ConnectionState::Disconnected
            || self.kad_state != ConnectionState::Disconnected
        {
            self.ed2k_state = ConnectionState::Disconnected;
            self.kad_state = ConnectionState::Disconnected;
            self.connected_server_id = None;
            self.client_id_label = "Not connected".to_string();
            for s in &mut self.servers {
                s.connected = false;
            }
            self.push_log(LogLevel::Info, "Network", "Disconnected from eD2K and Kad.");
            self.set_banner("Disconnected from networks.", false);
            cx.notify();
            return;
        }

        if self.config.connect_kad && !self.kad_nodes.is_empty() {
            self.kad_state = ConnectionState::Connected;
            self.push_log(
                LogLevel::Success,
                "Kad",
                format!(
                    "Bootstrapped Kad routing table with {} nodes ({} verified).",
                    self.kad_nodes.len(),
                    self.kad_nodes.iter().filter(|n| n.verified).count()
                ),
            );
        }

        if self.config.connect_ed2k {
            if let Some(id) = self
                .selected_server_id
                .or_else(|| self.servers.first().map(|s| s.id))
            {
                self.probe_and_connect_server(id, cx);
            } else {
                self.set_banner(
                    "No eD2K servers configured yet. Add one in Networks or import via Import (aMule/eMule).",
                    true,
                );
            }
        }
        cx.notify();
    }

    pub fn add_local_shared_file(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let rx = cx.prompt_for_paths(PathPromptOptions {
            files: true,
            directories: false,
            multiple: true,
            prompt: Some("Select Local File(s) to Hash (MD4/eD2K) and Share in rMule".into()),
        });
        let ipc = self.ipc.clone();
        let has_daemon = self.daemon_pid.is_some();
        cx.spawn_in(window, async move |this, cx| {
            if let Ok(Ok(Some(paths))) = rx.await {
                if has_daemon {
                    for path in paths {
                        let ipc_step = ipc.clone();
                        let path_str = path.display().to_string();
                        let res = cx
                            .background_executor()
                            .spawn(async move {
                                ipc_step.call(RpcRequest::AddLocalSharedFile { path: path_str })
                            })
                            .await;
                        let _ = this.update_in(cx, |app, window, cx| match res {
                            Ok(RpcResponse::State {
                                message,
                                is_error,
                                snapshot,
                            }) => {
                                app.apply_daemon_snapshot(*snapshot, window, cx);
                                if let Some(msg) = message {
                                    app.set_banner(msg, is_error);
                                }
                                cx.notify();
                            }
                            Ok(RpcResponse::Error { message }) => {
                                app.set_banner(message, true);
                                cx.notify();
                            }
                            Err(e) => {
                                app.set_banner(format!("IPC error: {e}"), true);
                                cx.notify();
                            }
                            _ => {}
                        });
                    }
                    return;
                }
                for path in paths {
                    let path_clone = path.clone();
                    let hashed = cx
                        .background_executor()
                        .spawn(async move { ed2k::compute_ed2k_hash_file(&path_clone) })
                        .await;
                    let _ = this.update(cx, |app, cx| match hashed {
                        Ok((root_hash, part_hashes, size)) => {
                            let file_name = path
                                .file_name()
                                .map(|n| n.to_string_lossy().into_owned())
                                .unwrap_or_else(|| "shared_file".to_string());
                            let file_type = infer_file_type(&file_name);
                            let id = app.alloc_id();
                            app.shared_files.push(SharedFile {
                                id,
                                file_name: file_name.clone(),
                                file_path: Some(path.clone()),
                                file_hash: root_hash,
                                part_hashes,
                                aich_hash: None,
                                file_size: size,
                                file_type,
                                priority: Priority::Auto,
                                requests: 0,
                                accepted_requests: 0,
                                transferred_total: 0,
                                last_modified: chrono::Utc::now().timestamp() as u32,
                            });
                            app.push_log(
                                LogLevel::Success,
                                "Hasher",
                                format!(
                                    "Computed eD2K MD4 hash for {file_name} ({})",
                                    format_bytes(size)
                                ),
                            );
                            app.set_banner(format!("Hashed & shared {file_name}"), false);
                            app.rebuild_search_index(cx);
                            cx.notify();
                        }
                        Err(e) => {
                            app.push_log(
                                LogLevel::Error,
                                "Hasher",
                                format!("Failed hashing {}: {e}", path.display()),
                            );
                            cx.notify();
                        }
                    });
                }
            }
        })
        .detach();
    }

    pub fn save_all_downloads_as_rmdl(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.daemon_pid.is_some() {
            self.dispatch_rpc(RpcRequest::SaveAllRmdl, window, cx);
            return;
        }
        if self.downloads.is_empty() {
            self.set_banner("No transfers to save as .rmdl.", true);
            cx.notify();
            return;
        }
        let temp_dir = PathBuf::from(&self.config.temp_dir);
        let mut saved = 0usize;
        let mut errors = Vec::new();

        for dl in &mut self.downloads {
            let snap = crate::rmule::storage::rmdf::RmdlSnapshot::from_download_item(
                dl,
                !dl.is_native_rmdl,
            );
            let dest = temp_dir.join(snap.rmdl_file_name());
            match crate::rmule::storage::rmdf::save_rmdl_atomic(&dest, &snap) {
                Ok(()) => {
                    dl.is_native_rmdl = true;
                    dl.part_file_name = Some(snap.rmpart_file_name());
                    dl.source_met_path = Some(dest);
                    dl.bitmap = Some(snap.bitmap);
                    saved += 1;
                }
                Err(e) => errors.push(format!("{}: {e}", dl.file_name)),
            }
        }

        if errors.is_empty() {
            let msg = format!(
                "Saved {saved} transfer(s) in native RMDF v1.2 (.rmdl) format to {}",
                temp_dir.display()
            );
            self.push_log(LogLevel::Success, "RMDF", msg.clone());
            self.set_banner(msg, false);
        } else {
            let msg = format!(
                "Saved {saved} .rmdl file(s), {} error(s): {}",
                errors.len(),
                errors.join("; ")
            );
            self.push_log(LogLevel::Warning, "RMDF", msg.clone());
            self.set_banner(msg, true);
        }
        cx.notify();
    }

    pub fn browse_load_rmdl_directory(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let rx = cx.prompt_for_paths(PathPromptOptions {
            files: false,
            directories: true,
            multiple: false,
            prompt: Some("Select rMule Temp Directory containing *.rmdl files".into()),
        });
        cx.spawn_in(window, async move |this, cx| {
            if let Ok(Ok(Some(paths))) = rx.await
                && let Some(dir) = paths.into_iter().next()
            {
                let _ = this.update_in(cx, |app, window, cx| {
                    if app.daemon_pid.is_some() {
                        app.dispatch_rpc(
                            RpcRequest::LoadRmdlDir {
                                dir: dir.display().to_string(),
                            },
                            window,
                            cx,
                        );
                        return;
                    }
                    let (loaded, warnings) =
                        crate::rmule::storage::rmdf::load_rmdl_directory(&dir);
                    let mut existing: HashSet<[u8; 16]> =
                        app.downloads.iter().map(|d| d.file_hash).collect();
                    let mut added = 0usize;
                    for (path, snap) in loaded {
                        if existing.insert(snap.ed2k_md4) {
                            let id = app.alloc_id();
                            app.downloads.push(snap.to_download_item(id, Some(path)));
                            added += 1;
                        }
                    }
                    if app.selected_download_id.is_none() {
                        app.selected_download_id = app.downloads.first().map(|d| d.id);
                    }
                    for w in &warnings {
                        app.push_log(LogLevel::Warning, "RMDF", w.clone());
                    }
                    let msg = format!(
                        "Loaded {added} native RMDF v1.2 (.rmdl) task(s) from {}",
                        dir.display()
                    );
                    app.push_log(LogLevel::Success, "RMDF", msg.clone());
                    app.set_banner(msg, !warnings.is_empty() && added == 0);
                    app.rebuild_search_index(cx);
                    cx.notify();
                });
            }
        })
        .detach();
    }

    pub fn export_rmule_conf(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.apply_preferences_from_inputs(cx);
        let mut config = self.config.clone();
        config.download_categories = self.categories.clone();
        let content = rmule_config::format_rmule_toml(&config);
        let dir = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
        let rx = cx.prompt_for_new_path(&dir, Some("rmule.toml"));
        cx.spawn_in(window, async move |this, cx| {
            if let Ok(Ok(Some(dest))) = rx.await {
                let res = std::fs::write(&dest, content);
                let _ = this.update(cx, |app, cx| match res {
                    Ok(()) => {
                        let msg = format!("Saved rmule.toml to {}", dest.display());
                        app.push_log(LogLevel::Success, "Config", msg.clone());
                        app.set_banner(msg, false);
                        cx.notify();
                    }
                    Err(e) => {
                        app.set_banner(format!("Save failed: {e}"), true);
                        cx.notify();
                    }
                });
            }
        })
        .detach();
    }

    pub fn export_server_met(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Ok(bytes) = emule::server_met::write_server_met(&self.servers) else {
            self.set_banner("Failed to encode server.met", true);
            cx.notify();
            return;
        };
        let dir = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
        let rx = cx.prompt_for_new_path(&dir, Some("server.met"));
        cx.spawn_in(window, async move |this, cx| {
            if let Ok(Ok(Some(dest))) = rx.await {
                let res = std::fs::write(&dest, bytes);
                let _ = this.update(cx, |app, cx| match res {
                    Ok(()) => {
                        let msg = format!(
                            "Exported {} servers to {}",
                            app.servers.len(),
                            dest.display()
                        );
                        app.push_log(LogLevel::Success, "Export", msg.clone());
                        app.set_banner(msg, false);
                        cx.notify();
                    }
                    Err(e) => {
                        app.set_banner(format!("Export failed: {e}"), true);
                        cx.notify();
                    }
                });
            }
        })
        .detach();
    }

    pub fn apply_preferences_from_inputs(&mut self, cx: &mut Context<Self>) {
        self.config.nick = self.pref_nick_input.read(cx).value().to_string();
        if let Ok(p) = self.pref_tcp_input.read(cx).value().trim().parse() {
            self.config.tcp_port = p;
        }
        if let Ok(v) = self.pref_ul_input.read(cx).value().trim().parse() {
            self.config.max_upload_kbps = v;
        }
        if let Ok(v) = self.pref_dl_input.read(cx).value().trim().parse() {
            self.config.max_download_kbps = v;
        }
        self.config.incoming_dir = self.pref_incoming_input.read(cx).value().to_string();
        self.config.temp_dir = self.pref_temp_input.read(cx).value().to_string();
        if let Ok(mb) = self.pref_min_disk_input.read(cx).value().trim().parse() {
            self.config.min_free_disk_mb = mb;
        }
        if let Ok(p) = self.pref_ec_port_input.read(cx).value().trim().parse() {
            self.config.ec_port = p;
        }
        self.config.ec_password = self.pref_ec_pass_input.read(cx).value().to_string();
        self.config.proxy_type = "SOCKS5".to_string();
        self.config.proxy_host = self.pref_proxy_host_input.read(cx).value().to_string();
        if let Ok(v) = self.pref_proxy_port_input.read(cx).value().trim().parse() {
            self.config.proxy_port = v;
        }
        self.config.proxy_user = self.pref_proxy_user_input.read(cx).value().to_string();
        self.config.proxy_password = self.pref_proxy_pass_input.read(cx).value().to_string();
        if let Ok(v) = self.pref_max_peers_input.read(cx).value().trim().parse() {
            self.config.max_concurrent_peers_per_file = v;
        }
        if let Ok(v) = self.pref_rmdf_flush_input.read(cx).value().trim().parse() {
            self.config.rmdf_flush_interval_secs = v;
        }
        if let Ok(v) = self.pref_rmdf_coalesce_input.read(cx).value().trim().parse() {
            self.config.rmdf_coalesce_kb = v;
        }
    }

    pub fn rebuild_search_index(&mut self, cx: &Context<Self>) {
        let query = self
            .search_query_input
            .read(cx)
            .value()
            .to_string()
            .to_ascii_lowercase();
        let type_filter = self.search_type_filter.clone();

        let mut results = Vec::new();
        for sf in &self.shared_files {
            if (query.is_empty() || sf.file_name.to_ascii_lowercase().contains(&query))
                && (type_filter == "All" || sf.file_type.eq_ignore_ascii_case(&type_filter))
            {
                results.push(SearchResult {
                    file_name: sf.file_name.clone(),
                    file_size: sf.file_size,
                    file_hash: sf.file_hash,
                    file_type: sf.file_type.clone(),
                    sources: sf.requests.max(1),
                    complete_sources: sf.accepted_requests.max(1),
                    origin: "Shared Library".to_string(),
                });
            }
        }
        for dl in &self.downloads {
            if (query.is_empty() || dl.file_name.to_ascii_lowercase().contains(&query))
                && (type_filter == "All" || dl.file_type.eq_ignore_ascii_case(&type_filter))
            {
                results.push(SearchResult {
                    file_name: dl.file_name.clone(),
                    file_size: dl.file_size,
                    file_hash: dl.file_hash,
                    file_type: dl.file_type.clone(),
                    sources: dl.sources_total.max(1),
                    complete_sources: dl.sources_active,
                    origin: "Transfers Queue".to_string(),
                });
            }
        }
        self.search_results = results;
    }

    pub fn copy_text(&mut self, text: String, label: &str, cx: &mut Context<Self>) {
        cx.write_to_clipboard(ClipboardItem::new_string(text));
        self.set_banner(format!("Copied {label} to clipboard."), false);
        cx.notify();
    }

    pub fn send_friend_message(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let text = self.friend_msg_input.read(cx).value().trim().to_string();
        if text.is_empty() {
            return;
        }
        let Some(fid) = self.selected_friend_id else {
            return;
        };
        if self.daemon_pid.is_some() {
            self.friend_msg_input
                .update(cx, |s, cx| s.set_value("", window, cx));
            self.dispatch_rpc(
                RpcRequest::SendFriendMessage { id: fid, text },
                window,
                cx,
            );
            return;
        }
        let ts = chrono::Local::now().format("%H:%M:%S").to_string();
        if let Some(friend) = self.friends.iter_mut().find(|f| f.id == fid) {
            friend.messages.push(ChatMessage {
                from_self: true,
                timestamp: ts,
                text,
            });
            friend.last_chatted = chrono::Utc::now().timestamp() as u32;
        }
        self.friend_msg_input
            .update(cx, |s, cx| s.set_value("", window, cx));
        cx.notify();
    }

    fn render_top_toolbar(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let theme = cx.theme().colors;
        let is_connecting = self.ed2k_state == ConnectionState::Connecting
            || self.kad_state == ConnectionState::Connecting;
        let is_connected = self.ed2k_state == ConnectionState::Connected
            || self.kad_state == ConnectionState::Connected;

        h_flex()
            .w_full()
            .h(px(52.0))
            .px_4()
            .gap_3()
            .items_center()
            .justify_between()
            .bg(theme.title_bar)
            .border_b_1()
            .border_color(theme.border)
            .child(
                h_flex()
                    .gap_2()
                    .items_center()
                    .child(
                        img("icons/rmule-icon-96.png")
                            .w(px(34.0))
                            .h(px(34.0))
                            .rounded_lg()
                            .overflow_hidden(),
                    )
                    .child(
                        v_flex()
                            .child(
                                div()
                                    .text_sm()
                                    .font_bold()
                                    .text_color(theme.foreground)
                                    .child("rMule"),
                            )
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(theme.muted_foreground)
                                    .child("eD2K / Kademlia Desktop Client"),
                            ),
                    )
                    .child(div().w(px(12.0)))
                    .child(
                        Button::new("btn-connect-toggle")
                            .small()
                            .with_variant(if is_connecting {
                                gpui_kit::component::button::ButtonVariant::Warning
                            } else if is_connected {
                                gpui_kit::component::button::ButtonVariant::Danger
                            } else {
                                gpui_kit::component::button::ButtonVariant::Success
                            })
                            .icon(Icon::new(if is_connected || is_connecting {
                                IconName::Square
                            } else {
                                IconName::Play
                            }))
                            .label(if is_connecting {
                                "Connecting..."
                            } else if is_connected {
                                "Disconnect"
                            } else {
                                "Connect"
                            })
                            .on_click(cx.listener(|this, _, window, cx| {
                                if this.daemon_pid.is_some() {
                                    let pref = this.selected_server_id;
                                    if this.ed2k_state == ConnectionState::Disconnected
                                        && this.kad_state == ConnectionState::Disconnected
                                    {
                                        if this.config.connect_ed2k {
                                            this.ed2k_state = ConnectionState::Connecting;
                                        }
                                        if this.config.connect_kad {
                                            this.kad_state = ConnectionState::Connecting;
                                        }
                                        this.set_banner("Connecting to eD2K & Kad2...", false);
                                        cx.notify();
                                    }
                                    this.dispatch_rpc(
                                        RpcRequest::ToggleConnectAll {
                                            preferred_server_id: pref,
                                        },
                                        window,
                                        cx,
                                    );
                                } else {
                                    this.toggle_connect_all(cx);
                                }
                            })),
                    ),
            )
            .child(
                h_flex()
                    .flex_1()
                    .max_w(px(460.0))
                    .gap_2()
                    .items_center()
                    .child(Input::new(&self.ed2k_input).small().flex_1())
                    .child(
                        Button::new("btn-add-ed2k")
                            .small()
                            .primary()
                            .icon(Icon::new(IconName::Plus))
                            .label("Add eD2K")
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.add_ed2k_from_input(window, cx);
                            })),
                    ),
            )
            .child(
                h_flex()
                    .gap_2()
                    .items_center()
                    .child(
                        Button::new("btn-remote-toggle")
                            .small()
                            .with_variant(if self.ipc.is_remote() {
                                gpui_kit::component::button::ButtonVariant::Primary
                            } else {
                                gpui_kit::component::button::ButtonVariant::Secondary
                            })
                            .icon(Icon::new(IconName::Globe))
                            .label(if self.ipc.is_remote() {
                                format!("Remote: {}", self.ipc.target_label())
                            } else {
                                "Remote".to_string()
                            })
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.show_remote_bar = !this.show_remote_bar;
                                cx.notify();
                            })),
                    )
                    .child(
                        Button::new("btn-theme-toggle")
                            .small()
                            .ghost()
                            .icon(Icon::new(if self.dark_mode {
                                IconName::Sun
                            } else {
                                IconName::Moon
                            }))
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.dark_mode = !this.dark_mode;
                                let mode = if this.dark_mode {
                                    ThemeMode::Dark
                                } else {
                                    ThemeMode::Light
                                };
                                Theme::change(mode, Some(window), cx);
                                cx.notify();
                            })),
                    ),
            )
    }

    fn render_sidebar(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let theme = cx.theme().colors;
        let nav_items: Vec<(NavTab, &str, IconName, Option<usize>)> = vec![
            (
                NavTab::Transfers,
                "Transfers",
                IconName::ArrowDown,
                Some(self.downloads.len()),
            ),
            (
                NavTab::Networks,
                "Networks",
                IconName::Network,
                Some(self.servers.len()),
            ),
            (NavTab::Search, "Search", IconName::Search, None),
            (
                NavTab::SharedFiles,
                "Shared Files",
                IconName::HardDrive,
                Some(self.shared_files.len()),
            ),
            (
                NavTab::Friends,
                "Friends",
                IconName::User,
                Some(self.friends.len()),
            ),
            (NavTab::Statistics, "Statistics", IconName::ChartPie, None),
            (NavTab::Preferences, "Preferences", IconName::Settings, None),
        ];

        v_flex()
            .w(px(210.0))
            .h_full()
            .py_3()
            .px_2()
            .gap_1()
            .bg(theme.sidebar)
            .border_r_1()
            .border_color(theme.border)
            .child(
                div()
                    .px_3()
                    .pb_2()
                    .text_xs()
                    .font_semibold()
                    .text_color(theme.muted_foreground)
                    .child("RMULE"),
            )
            .children(nav_items.into_iter().map(|(tab, label, icon, badge)| {
                let active = self.active_tab == tab;
                let bg = if active {
                    theme.accent
                } else {
                    transparent_black()
                };
                let fg = if active {
                    theme.accent_foreground
                } else {
                    theme.foreground
                };
                h_flex()
                    .id(SharedString::from(format!("nav-{label}")))
                    .w_full()
                    .px_3()
                    .py_2()
                    .rounded_md()
                    .gap_2()
                    .items_center()
                    .justify_between()
                    .cursor_pointer()
                    .bg(bg)
                    .text_color(fg)
                    .hover(|s| s.bg(theme.accent))
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.active_tab = tab;
                        if tab == NavTab::Search {
                            this.rebuild_search_index(cx);
                        }
                        cx.notify();
                    }))
                    .child(
                        h_flex()
                            .gap_2()
                            .items_center()
                            .child(Icon::new(icon).size_4())
                            .child(div().text_sm().font_medium().child(label)),
                    )
                    .when_some(badge.filter(|&c| c > 0), |this, count| {
                        this.child(Tag::secondary().small().child(count.to_string()))
                    })
            }))
            .child(div().flex_1())
            // Low-emphasis migration entry tucked quietly at the bottom of the sidebar
            .child(
                h_flex()
                    .id("nav-import-emule-subtle")
                    .w_full()
                    .px_3()
                    .py_1p5()
                    .mb_1()
                    .rounded_md()
                    .gap_2()
                    .items_center()
                    .cursor_pointer()
                    .bg(if self.active_tab == NavTab::ImportEmule {
                        theme.accent
                    } else {
                        transparent_black()
                    })
                    .text_color(if self.active_tab == NavTab::ImportEmule {
                        theme.accent_foreground
                    } else {
                        theme.muted_foreground
                    })
                    .hover(|s| s.bg(theme.accent).text_color(theme.accent_foreground))
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.active_tab = NavTab::ImportEmule;
                        cx.notify();
                    }))
                    .child(Icon::new(IconName::FolderOpen).size(px(14.0)))
                    .child(div().text_xs().child("Import from aMule/eMule...")),
            )
            .child(
                v_flex()
                    .mx_1()
                    .p_3()
                    .rounded_md()
                    .bg(theme.secondary)
                    .border_1()
                    .border_color(theme.border)
                    .gap_1()
                    .child(
                        div()
                            .text_xs()
                            .font_semibold()
                            .text_color(theme.foreground)
                            .child(self.config.nick.clone()),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(theme.muted_foreground)
                            .child(format!(
                                "TCP {} / UDP {}",
                                self.config.tcp_port, self.config.udp_port
                            )),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(theme.muted_foreground)
                            .child(format!("Kad Nodes: {}", self.kad_nodes.len())),
                    ),
            )
    }

    fn render_status_bar(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let theme = cx.theme().colors;
        let total_dl_speed: u64 = self.downloads.iter().map(|d| d.speed_bps).sum();
        let total_ul_speed: u64 = self.uploads.iter().map(|u| u.speed_bps).sum();
        let active_dls = self
            .downloads
            .iter()
            .filter(|d| !matches!(d.status, DownloadStatus::Paused | DownloadStatus::Complete))
            .count();

        h_flex()
            .w_full()
            .h(px(30.0))
            .px_4()
            .gap_4()
            .items_center()
            .justify_between()
            .bg(theme.title_bar)
            .border_t_1()
            .border_color(theme.border)
            .text_xs()
            .text_color(theme.muted_foreground)
            .child(
                h_flex()
                    .gap_3()
                    .items_center()
                    .child(
                        h_flex()
                            .gap_1()
                            .items_center()
                            .child(
                                div()
                                    .w(px(8.0))
                                    .h(px(8.0))
                                    .rounded_full()
                                    .bg(match self.ed2k_state {
                                        ConnectionState::Connected => theme.success,
                                        ConnectionState::Connecting => theme.warning,
                                        ConnectionState::Disconnected => theme.muted_foreground,
                                    }),
                            )
                            .child(format!("eD2K: {}", self.ed2k_state.label())),
                    )
                    .child(
                        h_flex()
                            .gap_1()
                            .items_center()
                            .child(
                                div()
                                    .w(px(8.0))
                                    .h(px(8.0))
                                    .rounded_full()
                                    .bg(match self.kad_state {
                                        ConnectionState::Connected => theme.success,
                                        ConnectionState::Connecting => theme.warning,
                                        ConnectionState::Disconnected => theme.muted_foreground,
                                    }),
                            )
                            .child(format!(
                                "Kad: {} ({} nodes)",
                                self.kad_state.label(),
                                self.kad_nodes.len()
                            )),
                    )
                    .child(format!("ID: {}", self.client_id_label))
                    .child(
                        h_flex()
                            .gap_1()
                            .items_center()
                            .child(
                                div()
                                    .w(px(8.0))
                                    .h(px(8.0))
                                    .rounded_full()
                                    .bg(if self.daemon_pid.is_some() {
                                        theme.success
                                    } else {
                                        theme.warning
                                    }),
                            )
                            .child(match self.daemon_pid {
                                Some(pid) if self.ipc.is_remote() => {
                                    format!("Remote {} (PID {pid})", self.ipc.target_label())
                                }
                                Some(pid) => format!("Local rmuled PID {pid}"),
                                None => "Standalone".to_string(),
                            }),
                    ),
            )
            .child(
                h_flex()
                    .gap_4()
                    .items_center()
                    .child(format!("Down: {}", format_speed(total_dl_speed)))
                    .child(format!("Up: {}", format_speed(total_ul_speed)))
                    .child(format!("Transfers: {active_dls}/{}", self.downloads.len()))
                    .child(format!("Shared: {}", self.shared_files.len()))
                    .when_some(self.temp_free_bytes, |bar, free| {
                        bar.child(format!("Free Disk: {}", format_bytes(free)))
                    })
                    .child(format!("IPFilter: {} rules", self.ip_filter_rules.len())),
            )
    }
}

impl Render for RMuleApp {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let theme = cx.theme().colors;
        let banner = self.status_banner.clone();
        let disk_warning = self.disk_space_warning.clone();

        let content: AnyElement = match self.active_tab {
            NavTab::Transfers => self.render_transfers_view(window, cx).into_any_element(),
            NavTab::Networks => self.render_networks_view(window, cx).into_any_element(),
            NavTab::Search => self.render_search_view(window, cx).into_any_element(),
            NavTab::SharedFiles => self.render_shared_view(window, cx).into_any_element(),
            NavTab::Friends => self.render_friends_view(window, cx).into_any_element(),
            NavTab::Statistics => self.render_statistics_view(window, cx).into_any_element(),
            NavTab::Preferences => self.render_preferences_view(window, cx).into_any_element(),
            NavTab::ImportEmule => self.render_import_view(window, cx).into_any_element(),
        };

        let show_remote = self.show_remote_bar;
        let is_remote = self.ipc.is_remote();

        v_flex()
            .relative()
            .size_full()
            .bg(theme.background)
            .text_color(theme.foreground)
            .child(self.render_top_toolbar(cx))
            .when(show_remote, |this| {
                this.child(
                    h_flex()
                        .w_full()
                        .px_4()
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
                                .child("REMOTE DAEMON (aMuleGUI):"),
                        )
                        .child(Input::new(&self.remote_host_input).small().w(px(180.0)))
                        .child(Input::new(&self.remote_port_input).small().w(px(72.0)))
                        .child(Input::new(&self.remote_pass_input).small().w(px(200.0)))
                        .child(
                            Button::new("btn-connect-remote")
                                .small()
                                .primary()
                                .label("Connect Remote")
                                .on_click(cx.listener(|this, _, window, cx| {
                                    let host = this.remote_host_input.read(cx).value().trim().to_string();
                                    let port: u16 = this
                                        .remote_port_input
                                        .read(cx)
                                        .value()
                                        .trim()
                                        .parse()
                                        .unwrap_or(4712);
                                    let pass = this.remote_pass_input.read(cx).value().to_string();
                                    if host.is_empty() {
                                        this.set_banner("Enter a remote host or IP address.", true);
                                        cx.notify();
                                        return;
                                    }
                                    this.connect_to_daemon(
                                        IpcClient::remote(host, port, pass),
                                        window,
                                        cx,
                                    );
                                })),
                        )
                        .when(is_remote, |bar| {
                            bar.child(
                                Button::new("btn-switch-local")
                                    .small()
                                    .secondary()
                                    .label("Switch to Local")
                                    .on_click(cx.listener(|this, _, window, cx| {
                                        this.connect_to_daemon(IpcClient::default(), window, cx);
                                    })),
                            )
                        }),
                )
            })
            .when_some(disk_warning, |this, warn_msg| {
                this.child(
                    h_flex()
                        .w_full()
                        .px_4()
                        .py_2()
                        .bg(theme.danger.opacity(0.20))
                        .border_b_1()
                        .border_color(theme.danger)
                        .items_center()
                        .gap_2()
                        .text_xs()
                        .font_semibold()
                        .text_color(theme.danger)
                        .child(Icon::new(IconName::TriangleAlert))
                        .child(warn_msg),
                )
            })
            .when_some(banner, |this, (msg, is_err)| {
                let bg = if is_err {
                    theme.danger.opacity(0.14)
                } else {
                    theme.success.opacity(0.14)
                };
                let fg = if is_err { theme.danger } else { theme.success };
                this.child(
                    h_flex()
                        .w_full()
                        .px_4()
                        .py_1p5()
                        .bg(bg)
                        .border_b_1()
                        .border_color(theme.border)
                        .items_center()
                        .justify_between()
                        .child(
                            h_flex()
                                .gap_2()
                                .items_center()
                                .text_xs()
                                .text_color(fg)
                                .child(Icon::new(if is_err {
                                    IconName::TriangleAlert
                                } else {
                                    IconName::CircleCheck
                                }))
                                .child(msg),
                        )
                        .child(
                            Button::new("btn-dismiss-banner")
                                .xsmall()
                                .ghost()
                                .icon(Icon::new(IconName::Close))
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.status_banner = None;
                                    cx.notify();
                                })),
                        ),
                )
            })
            .child(
                h_flex()
                    .flex_1()
                    .min_h_0()
                    .w_full()
                    .child(self.render_sidebar(cx))
                    .child(
                        div()
                            .flex_1()
                            .h_full()
                            .min_w_0()
                            .min_h_0()
                            .overflow_hidden()
                            .child(content),
                    ),
            )
            .child(self.render_status_bar(cx))
            .when_some(self.transfer_context_menu.clone(), |root, menu| {
                root.child(self.render_transfer_context_menu(menu, cx))
            })
            .when_some(self.file_details_dialog_id, |root, dl_id| {
                root.child(self.render_file_details_dialog(dl_id, cx))
            })
            .when_some(self.client_details_dialog_addr.clone(), |root, addr| {
                root.child(self.render_client_details_dialog(addr, cx))
            })
    }
}

fn update_preferences_from_daemon(
    last_config: &mut Option<RMuleConfig>,
    draft: &mut RMuleConfig,
    incoming: RMuleConfig,
) -> bool {
    if last_config.as_ref() == Some(&incoming) {
        return false;
    }
    draft.clone_from(&incoming);
    *last_config = Some(incoming);
    true
}

#[cfg(test)]
mod preference_sync_tests {
    use super::{RMuleConfig, update_preferences_from_daemon};

    #[test]
    fn snapshots_sync_proxy_and_limits_without_overwriting_edits_on_each_poll() {
        let mut last = None;
        let mut draft = RMuleConfig::default();
        let incoming = RMuleConfig {
            max_download_kbps: 256,
            proxy_host: "proxy.example".to_owned(),
            ..Default::default()
        };
        assert!(update_preferences_from_daemon(&mut last, &mut draft, incoming.clone()));
        assert_eq!(draft.proxy_host, "proxy.example");
        assert_eq!(draft.max_download_kbps, 256);
        draft.proxy_enabled = !draft.proxy_enabled;
        assert!(!update_preferences_from_daemon(&mut last, &mut draft, incoming.clone()));
        assert_ne!(draft.proxy_enabled, incoming.proxy_enabled);

        let updated = RMuleConfig { max_download_kbps: 512, ..incoming };
        assert!(update_preferences_from_daemon(&mut last, &mut draft, updated));
        assert_eq!(draft.max_download_kbps, 512);
    }
}
