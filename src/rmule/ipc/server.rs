//! Headless `rmuled` core state & NDJSON IPC server.
//! Runs with ZERO GPUI/Metal/AppKit dependency (~3-6 MB RSS in the background).

use crate::rmule::emule::{self, ImportedEmuleData};
use crate::rmule::config as rmule_config;
use crate::rmule::defaults;
use crate::rmule::ed2k;
use crate::rmule::ipc::protocol::{
    DaemonSnapshot, DownloadAction, RpcEnvelope, RpcRequest, RpcResponse,
};
use crate::rmule::ipc::transport::{LocalListener, LocalStream};
use crate::rmule::kad;
use crate::rmule::model::{
    AichHashSetEntry, ChatMessage, ClientCredit, ClientIdentity, ConnectionState,
    DownloadCategory, DownloadItem, DownloadStatus, FriendEntry, GapRange, ImportReport,
    IpFilterRule, KadNode, LogEntry, LogLevel, PeerSourceInfo, Priority, RMuleConfig,
    SearchResult, SearchScope, SearchSession, ServerEntry, SharedFile, StatSample, UploadSession,
    dedup_ip_filter_rules, encode_hex_upper, format_bytes, infer_file_type, is_ip_blocked,
};
use crate::rmule::network;
use crate::rmule::storage::bitmap::TransferBitmap;
use crate::rmule::storage::daemon_state;
use crate::rmule::storage::part_store::PartStore;
use crate::rmule::storage::platform;
use crate::rmule::storage::rmdf::{RmdlSnapshot, load_rmdl_directory, save_rmdl_atomic};
use serde::de::DeserializeOwned;
use std::collections::{HashMap, HashSet, VecDeque};
use std::fs;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Shutdown, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError, SyncSender};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const IDENTITY_FILE: &str = "identity.cbor";
const SERVERS_FILE: &str = "server.cbor";
const SHARED_FILES_FILE: &str = "shared_files.cbor";
const AICH_HASHSETS_FILE: &str = "aich_hashsets.cbor";
const KAD_NODES_FILE: &str = "nodes.cbor";
const CREDITS_FILE: &str = "clients.cbor";
const CANCELLED_HASHES_FILE: &str = "cancelled.cbor";
const FRIENDS_FILE: &str = "friends.cbor";
const SHARED_DIRS_FILE: &str = "shareddir.cbor";
const SERVER_URLS_FILE: &str = "addresses.cbor";
const IP_FILTER_RULES_FILE: &str = "ipfilter.cbor";

pub struct DaemonState {
    pub started_at: Instant,
    pub config_dir: PathBuf,
    pub config: RMuleConfig,
    config_load_error: Option<String>,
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
    pub ed2k_state: ConnectionState,
    pub kad_state: ConnectionState,
    pub connected_server_id: Option<u64>,
    pub client_id_label: String,
    pub searches: Vec<SearchSession>,
    pub stat_history: Vec<StatSample>,
    pub disk_space_warning: Option<String>,
    pub temp_free_bytes: Option<u64>,
    pub last_import_report: Option<ImportReport>,
    pub next_id: u64,
    pub state_rev: u64,
    server_stats_in_progress: bool,
}

impl DaemonState {
    pub fn new(config_dir: PathBuf) -> Self {
        let (config, loaded_conf_path, config_load_error) =
            match rmule_config::load_rmule_config(&config_dir) {
                Ok((config, path)) => (config, path, None),
                Err(err) => (RMuleConfig::default(), None, Some(err.to_string())),
            };

        let initial_categories = rmule_config::extract_categories(&config);
        let default_srvs = defaults::default_servers(1);
        let next_id = default_srvs.len() as u64 + 1;

        let mut state = Self {
            started_at: Instant::now(),
            config_dir,
            config,
            config_load_error,
            identity: None,
            categories: initial_categories,
            servers: default_srvs,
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
            searches: Vec::new(),
            stat_history: Vec::new(),
            disk_space_warning: None,
            temp_free_bytes: None,
            last_import_report: None,
            next_id,
            state_rev: 1,
            server_stats_in_progress: false,
        };

        state.push_log(
            LogLevel::Info,
            "rmuled",
            format!(
                "rmuled headless daemon started (PID {}) with {} built-in default eD2K servers.",
                std::process::id(),
                state.servers.len()
            ),
        );
        if let Some(conf_path) = loaded_conf_path {
            state.push_log(
                LogLevel::Success,
                "Config",
                format!("Loaded config from {}", conf_path.display()),
            );
        }

        if let Some(err) = &state.config_load_error {
            state.push_log(
                LogLevel::Error,
                "Config",
                format!("Could not load rmule.toml. Repair the file and restart before saving preferences: {err}"),
            );
        }

        // Restore persisted daemon state (servers, shared files, friends, cancelled hashes, Kad nodes, etc.)
        state.load_persisted_state_best_effort();

        // Auto-load any existing native RMDF v1.2 .rmdl tasks from configured TempDir
        let temp_dir = PathBuf::from(&state.config.temp_dir);
        if temp_dir.is_dir() {
            let (loaded, warnings) = load_rmdl_directory(&temp_dir);
            let count = loaded.len();
            for (path, mut snap) in loaded {
                if snap.status != DownloadStatus::Complete
                    && let Err(e) = PartStore::recover_snapshot(&temp_dir, &mut snap)
                {
                    state.push_log(
                        LogLevel::Warning,
                        "RMDF",
                        format!("Failed to reconcile {}: {e}", path.display()),
                    );
                }
                let id = state.alloc_id();
                state.downloads.push(snap.to_download_item(id, Some(path)));
            }
            if count > 0 {
                state.push_log(
                    LogLevel::Success,
                    "RMDF",
                    format!("Auto-loaded {count} native .rmdl task(s) from {}", temp_dir.display()),
                );
            }
            for w in warnings {
                state.push_log(LogLevel::Warning, "RMDF", w);
            }
        }

        state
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
        self.touch();
    }

    pub fn touch(&mut self) {
        self.state_rev = self.state_rev.wrapping_add(1).max(1);
    }

    pub fn snapshot(&self) -> DaemonSnapshot {
        DaemonSnapshot {
            pid: std::process::id(),
            uptime_secs: self.started_at.elapsed().as_secs(),
            state_rev: self.state_rev,
            config: self.config.clone(),
            identity: self.identity.clone(),
            categories: self.categories.clone(),
            servers: self.servers.clone(),
            downloads: self.downloads.clone(),
            uploads: self.uploads.clone(),
            shared_files: self.shared_files.clone(),
            aich_hashsets: self.aich_hashsets.clone(),
            kad_nodes: self.kad_nodes.clone(),
            credits: self.credits.clone(),
            cancelled_hashes: self.cancelled_hashes.clone(),
            friends: self.friends.clone(),
            shared_dirs: self.shared_dirs.clone(),
            server_urls: self.server_urls.clone(),
            ip_filter_rules: self.ip_filter_rules.clone(),
            logs: self.logs.clone(),
            ed2k_state: self.ed2k_state,
            kad_state: self.kad_state,
            connected_server_id: self.connected_server_id,
            client_id_label: self.client_id_label.clone(),
            searches: self.searches.clone(),
            stat_history: self.stat_history.clone(),
            disk_space_warning: self.disk_space_warning.clone(),
            temp_free_bytes: self.temp_free_bytes,
            last_import_report: self.last_import_report.clone(),
        }
    }

    pub fn apply_imported(&mut self, data: ImportedEmuleData) -> (String, bool) {
        if let Some(cfg) = data.config {
            self.config = cfg;
        }
        if let Some(ident) = data.identity {
            self.identity = Some(ident);
        }
        let mut categories_changed = false;
        for cat in data.categories {
            if !self.categories.iter().any(|c| c.id == cat.id) {
                self.categories.push(cat);
                categories_changed = true;
            }
        }
        self.categories.sort_by_key(|c| c.id);
        if categories_changed {
            self.persist_config_best_effort();
        }

        let mut existing_srv: HashMap<String, usize> = self
            .servers
            .iter()
            .enumerate()
            .map(|(idx, s)| (s.address().to_ascii_lowercase(), idx))
            .collect();
        for mut srv in data.servers {
            let key = srv.address().to_ascii_lowercase();
            if let Some(&idx) = existing_srv.get(&key) {
                self.servers[idx].is_static |= srv.is_static;
            } else {
                existing_srv.insert(key, self.servers.len());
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
            dedup_ip_filter_rules(&mut self.ip_filter_rules);
        }

        let summary = data.report.summary_line();
        let is_err = !data.report.warnings.is_empty() && data.report.total_items() == 0;
        if data.report.warnings.is_empty() {
            self.push_log(LogLevel::Success, "aMule/eMule Import", summary.clone());
        } else {
            for w in &data.report.warnings {
                self.push_log(LogLevel::Warning, "aMule/eMule Import", w.clone());
            }
        }
        let msg = if data.report.warnings.is_empty() {
            summary
        } else {
            format!("{} ({} warning(s))", summary, data.report.warnings.len())
        };
        self.last_import_report = Some(data.report);
        self.persist_state_best_effort();
        (msg, is_err)
    }

    pub(super) fn clear_completed_downloads(&mut self) -> (usize, Vec<String>) {
        let temp_dir = Path::new(&self.config.temp_dir);
        let mut cleared = 0;
        let mut errors = Vec::new();
        self.downloads.retain(|dl| {
            if dl.status != DownloadStatus::Complete {
                return true;
            }
            let file_name = format!("{}.rmdl", encode_hex_upper(&dl.file_hash));
            let path = temp_dir.join(file_name);
            match fs::remove_file(&path) {
                Ok(()) => {}
                Err(err) if err.kind() == io::ErrorKind::NotFound => {}
                Err(err) => {
                    errors.push(format!("{}: {err}", path.display()));
                    return true;
                }
            }
            cleared += 1;
            false
        });
        (cleared, errors)
    }

    pub fn save_all_rmdl(&mut self) -> (String, bool) {
        if self.downloads.is_empty() {
            return ("No transfers to save as .rmdl.".to_string(), false);
        }
        let temp_dir = PathBuf::from(&self.config.temp_dir);
        let mut saved = 0usize;
        let mut errors = Vec::new();
        for dl in &mut self.downloads {
            let mut snap = RmdlSnapshot::from_download_item(dl, !dl.is_native_rmdl);
            let dest = temp_dir.join(snap.rmdl_file_name());
            if let Ok(existing) = crate::rmule::storage::rmdf::load_rmdl(&dest) {
                if existing.bitmap.completed_bytes() > snap.bitmap.completed_bytes() {
                    continue;
                }
                if ed2k::verify_ed2k_hashset(snap.file_size, &snap.ed2k_md4, &existing.ed2k_part_hashes) {
                    snap.ed2k_part_hashes = existing.ed2k_part_hashes;
                }
            }
            match persist_download_snapshot(&temp_dir, dl, &mut snap) {
                Ok(()) => {
                    saved += 1;
                }
                Err(e) => errors.push(format!("{}: {e}", dl.file_name)),
            }
        }
        if errors.is_empty() {
            let msg = format!(
                "Saved {saved} transfer(s) in RMDF v1.2 (.rmdl) to {}",
                temp_dir.display()
            );
            self.push_log(LogLevel::Success, "RMDF", msg.clone());
            (msg, false)
        } else {
            let msg = format!(
                "Saved {saved} .rmdl file(s), {} error(s): {}",
                errors.len(),
                errors.join("; ")
            );
            self.push_log(LogLevel::Warning, "RMDF", msg.clone());
            (msg, true)
        }
    }

    pub(super) fn publishable_shared_files(&self) -> Vec<SharedFile> {
        self.shared_files.iter()
            .filter(|file| file.file_path.as_ref().is_some_and(|path| path.is_file()))
            .take(200)
            .cloned()
            .collect()
    }

    pub(super) fn register_completed_share(&mut self, snap: &RmdlSnapshot, path: PathBuf) {
        if let Some(file) = self.shared_files.iter_mut().find(|f| f.file_hash == snap.ed2k_md4) {
            file.file_path = Some(path);
            file.file_name = snap.file_name.clone();
            file.file_size = snap.file_size;
            file.part_hashes.clone_from(&snap.ed2k_part_hashes);
            file.aich_hash.clone_from(&snap.aich_hash);
            return;
        }
        let id = self.alloc_id();
        self.shared_files.push(SharedFile {
            id,
            file_name: snap.file_name.clone(),
            file_path: Some(path),
            file_hash: snap.ed2k_md4,
            part_hashes: snap.ed2k_part_hashes.clone(),
            aich_hash: snap.aich_hash.clone(),
            file_size: snap.file_size,
            file_type: infer_file_type(&snap.file_name),
            priority: Priority::Auto,
            requests: 0,
            accepted_requests: 0,
            transferred_total: 0,
            last_modified: chrono::Utc::now().timestamp() as u32,
        });
    }

    pub(super) fn apply_discovered_sources(
        &mut self,
        download_id: u64,
        source_count: usize,
        cancel: &AtomicBool,
        shutdown: &AtomicBool,
    ) -> bool {
        if cancel.load(Ordering::Acquire) || shutdown.load(Ordering::Acquire) {
            return false;
        }
        let Some(dl) = self.downloads.iter_mut().find(|d| {
            d.id == download_id
                && matches!(d.status, DownloadStatus::Downloading | DownloadStatus::Waiting)
        }) else {
            return false;
        };
        dl.sources_total = dl.sources_total.max(source_count as u32);
        dl.status = if source_count == 0 {
            DownloadStatus::Waiting
        } else {
            DownloadStatus::Downloading
        };
        true
    }

    pub fn is_peer_ip_blocked(&self, ip: Ipv4Addr) -> bool {
        self.config.ip_filter_enabled
            && is_ip_blocked(&self.ip_filter_rules, ip, self.config.ip_filter_level)
    }

    pub fn is_server_ip_blocked(&self, ip: Ipv4Addr) -> bool {
        self.config.ip_filter_enabled
            && self.config.ip_filter_servers
            && is_ip_blocked(&self.ip_filter_rules, ip, self.config.ip_filter_level)
    }

    pub fn persist_config_best_effort(&self) {
        let _ = self.persist_config(&self.config);
    }

    fn persist_config(&self, config: &RMuleConfig) -> io::Result<()> {
        if self.config_load_error.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Repair rmule.toml and restart before saving preferences",
            ));
        }
        let mut config = config.clone();
        config.download_categories = self.categories.clone();
        rmule_config::save_rmule_toml_atomic(&self.config_dir.join("rmule.toml"), &config)
    }

    pub fn load_persisted_state_best_effort(&mut self) {
        self.identity = self.load_state_file(IDENTITY_FILE).unwrap_or(None);
        if let Some(mut servers) = self.load_state_file::<Vec<ServerEntry>>(SERVERS_FILE) {
            for server in &mut servers {
                server.connected = false;
            }
            self.servers = servers;
        }
        if let Some(value) = self.load_state_file(SHARED_FILES_FILE) {
            self.shared_files = value;
        }
        if let Some(value) = self.load_state_file(AICH_HASHSETS_FILE) {
            self.aich_hashsets = value;
        }
        if let Some(value) = self.load_state_file(KAD_NODES_FILE) {
            self.kad_nodes = value;
        }
        if let Some(value) = self.load_state_file(CREDITS_FILE) {
            self.credits = value;
        }
        if let Some(value) = self.load_state_file(CANCELLED_HASHES_FILE) {
            self.cancelled_hashes = value;
        }
        if let Some(value) = self.load_state_file(FRIENDS_FILE) {
            self.friends = value;
        }
        if let Some(value) = self.load_state_file(SHARED_DIRS_FILE) {
            self.shared_dirs = value;
        }
        if let Some(value) = self.load_state_file(SERVER_URLS_FILE) {
            self.server_urls = value;
        }
        if let Some(value) = self.load_state_file(IP_FILTER_RULES_FILE) {
            self.ip_filter_rules = value;
        }

        // Ensure next_id stays strictly above every restored ID
        let max_id = self
            .servers
            .iter()
            .map(|s| s.id)
            .chain(self.shared_files.iter().map(|f| f.id))
            .chain(self.friends.iter().map(|f| f.id))
            .max()
            .unwrap_or(0);
        if self.next_id <= max_id {
            self.next_id = max_id + 1;
        }
        self.push_log(
            LogLevel::Info,
            "State",
            format!(
                "Restored daemon state ({} servers, {} shared, {} friends, {} Kad nodes, {} cancelled).",
                self.servers.len(),
                self.shared_files.len(),
                self.friends.len(),
                self.kad_nodes.len(),
                self.cancelled_hashes.len()
            ),
        );
    }

    fn load_state_file<T: DeserializeOwned>(&mut self, name: &str) -> Option<T> {
        match daemon_state::load(&self.config_dir.join(name)) {
            Ok(value) => value,
            Err(err) => {
                self.push_log(
                    LogLevel::Warning,
                    "State",
                    format!("Could not load {name}: {err}"),
                );
                None
            }
        }
    }

    fn persist_state_file(&mut self, name: &str, result: io::Result<()>) {
        if let Err(err) = result {
            self.push_log(
                LogLevel::Warning,
                "State",
                format!("Could not save {name}: {err}"),
            );
        }
    }

    pub fn persist_state_best_effort(&mut self) {
        self.persist_state_file(
            IDENTITY_FILE,
            daemon_state::save(&self.config_dir.join(IDENTITY_FILE), &self.identity),
        );
        self.persist_state_file(
            SERVERS_FILE,
            daemon_state::save(&self.config_dir.join(SERVERS_FILE), &self.servers),
        );
        self.persist_state_file(
            SHARED_FILES_FILE,
            daemon_state::save(&self.config_dir.join(SHARED_FILES_FILE), &self.shared_files),
        );
        self.persist_state_file(
            AICH_HASHSETS_FILE,
            daemon_state::save(&self.config_dir.join(AICH_HASHSETS_FILE), &self.aich_hashsets),
        );
        self.persist_state_file(
            KAD_NODES_FILE,
            daemon_state::save(&self.config_dir.join(KAD_NODES_FILE), &self.kad_nodes),
        );
        self.persist_state_file(
            CREDITS_FILE,
            daemon_state::save(&self.config_dir.join(CREDITS_FILE), &self.credits),
        );
        self.persist_state_file(
            CANCELLED_HASHES_FILE,
            daemon_state::save(&self.config_dir.join(CANCELLED_HASHES_FILE), &self.cancelled_hashes),
        );
        self.persist_state_file(
            FRIENDS_FILE,
            daemon_state::save(&self.config_dir.join(FRIENDS_FILE), &self.friends),
        );
        self.persist_state_file(
            SHARED_DIRS_FILE,
            daemon_state::save(&self.config_dir.join(SHARED_DIRS_FILE), &self.shared_dirs),
        );
        self.persist_state_file(
            SERVER_URLS_FILE,
            daemon_state::save(&self.config_dir.join(SERVER_URLS_FILE), &self.server_urls),
        );
        self.persist_state_file(
            IP_FILTER_RULES_FILE,
            daemon_state::save(&self.config_dir.join(IP_FILTER_RULES_FILE), &self.ip_filter_rules),
        );
    }
}

pub(crate) struct LiveServer {
    stream: TcpStream,
    generation: u64,
    search_reply: Option<SyncSender<Vec<SearchResult>>>,
}

struct LocalSearchJob {
    id: u64,
    packet: Vec<u8>,
    cancel: Arc<AtomicBool>,
}

#[derive(Default)]
pub(crate) struct LocalSearchQueue {
    jobs: VecDeque<LocalSearchJob>,
    running: bool,
}

pub struct DaemonRuntime {
    pub state: Arc<Mutex<DaemonState>>,
    pub shutdown: Arc<AtomicBool>,
    pub session_gen: Arc<AtomicU64>,
    pub(crate) server_tx: Arc<Mutex<Option<LiveServer>>>,
    pub(crate) local_search_queue: Mutex<LocalSearchQueue>,
    pub search_cancels: Arc<Mutex<HashMap<u64, Arc<AtomicBool>>>>,
    pub download_cancels: Arc<Mutex<HashMap<u64, Arc<AtomicBool>>>>,
    pub download_locks: Arc<Mutex<HashMap<u64, Arc<Mutex<()>>>>>,
    pub found_sources: Arc<Mutex<HashMap<[u8; 16], Vec<(Ipv4Addr, u16)>>>>,
    pub(crate) download_rate_limiter: network::DownloadRateLimiter,
    pub upload_ctrl: Arc<network::UploadController>,
    pub server_connect_lock: Mutex<()>,
}

pub struct DaemonServer {
    endpoint_path: PathBuf,
    remote_listen: Option<(String, String)>,
    runtime: Arc<DaemonRuntime>,
}

impl DaemonServer {
    pub fn new(endpoint_path: PathBuf, config_dir: PathBuf) -> Self {
        Self {
            endpoint_path,
            remote_listen: None,
            runtime: Arc::new(DaemonRuntime {
                state: Arc::new(Mutex::new(DaemonState::new(config_dir))),
                shutdown: Arc::new(AtomicBool::new(false)),
                session_gen: Arc::new(AtomicU64::new(0)),
                server_tx: Arc::new(Mutex::new(None)),
                local_search_queue: Mutex::new(LocalSearchQueue::default()),
                search_cancels: Arc::new(Mutex::new(HashMap::new())),
                download_cancels: Arc::new(Mutex::new(HashMap::new())),
                download_locks: Arc::new(Mutex::new(HashMap::new())),
                found_sources: Arc::new(Mutex::new(HashMap::new())),
                download_rate_limiter: network::DownloadRateLimiter::default(),
                upload_ctrl: Arc::new(network::UploadController::new(
                    network::DEFAULT_UPLOAD_SLOTS,
                )),
                server_connect_lock: Mutex::new(()),
            }),
        }
    }

    /// Configures an explicit remote TCP RPC listener (`bind_addr`, e.g. `"0.0.0.0:4712"`)
    /// authenticated with `password` (like aMule's External Connect / `amuled`).
    pub fn with_remote_listen(mut self, bind_addr: String, password: String) -> Self {
        self.remote_listen = Some((bind_addr, password));
        self
    }

    pub fn shutdown_handle(&self) -> Arc<AtomicBool> {
        self.runtime.shutdown.clone()
    }

    /// Runs the blocking IPC accept loop until `Shutdown` RPC or `shutdown_flag` is set.
    pub fn run_forever(&self) -> io::Result<()> {
        let listener = LocalListener::bind(&self.endpoint_path)?;
        let expected_token = listener.auth_token().map(ToString::to_string);
        spawn_inbound_p2p_listener(self.runtime.clone());
        spawn_stats_sampler(self.runtime.clone());

        // Auto-resume any loaded .rmdl downloads that were active prior to restart
        let resume_ids: Vec<u64> = {
            let mut st = self.runtime.state.lock().unwrap();
            let candidates: Vec<u64> = st
                .downloads
                .iter()
                .filter(|d| {
                    matches!(
                        d.status,
                        DownloadStatus::Downloading | DownloadStatus::Waiting
                    ) && d.file_size > 0
                })
                .map(|d| d.id)
                .collect();
            if candidates.is_empty() {
                Vec::new()
            } else if let Err(warn_msg) = check_all_download_volumes(&st.config) {
                st.disk_space_warning = Some(warn_msg.clone());
                for dl in &mut st.downloads {
                    if candidates.contains(&dl.id) {
                        dl.status = DownloadStatus::Paused;
                        dl.speed_bps = 0;
                        dl.sources_active = 0;
                    }
                }
                st.push_log(LogLevel::Error, "DiskGuard", warn_msg);
                Vec::new()
            } else {
                st.push_log(
                    LogLevel::Info,
                    "RMDF",
                    format!(
                        "Auto-resuming {} active download(s) from previous session.",
                        candidates.len()
                    ),
                );
                candidates
            }
        };
        for id in resume_ids {
            spawn_download_worker(self.runtime.clone(), id);
        }

        // Start authenticated remote TCP RPC listener if requested via CLI or rmule.conf
        let remote_cfg = self.remote_listen.clone().or_else(|| {
            let st = self.runtime.state.lock().ok()?;
            if st.config.external_connections && !st.config.ec_password.trim().is_empty() {
                Some((
                    format!("0.0.0.0:{}", st.config.ec_port),
                    st.config.ec_password.clone(),
                ))
            } else {
                None
            }
        });
        if let Some((bind_addr, password)) = remote_cfg {
            spawn_remote_rpc_listener(self.runtime.clone(), bind_addr, password);
        }

        let active_local_rpc = Arc::new(AtomicUsize::new(0));
        while !self.runtime.shutdown.load(Ordering::Acquire)
            && !platform::signal_shutdown_requested()
        {
            match listener.accept_nonblocking() {
                Ok(Some(stream)) => {
                    let Some(slot) = try_acquire_conn_slot(&active_local_rpc, MAX_CONCURRENT_LOCAL_RPC) else {
                        continue;
                    };
                    let rt = self.runtime.clone();
                    let token = expected_token.clone();
                    let _ = std::thread::Builder::new().spawn(move || {
                        let _slot = slot;
                        let _ = handle_client(stream, rt, token);
                    });
                }
                Ok(None) => {
                    std::thread::sleep(Duration::from_millis(15));
                }
                Err(_) => {
                    std::thread::sleep(Duration::from_millis(50));
                }
            }
        }

        // Signal any active eD2K server session, searches, and downloads to stop cleanly
        self.runtime.session_gen.fetch_add(1, Ordering::AcqRel);
        if let Ok(mut tx) = self.runtime.server_tx.lock() {
            *tx = None;
        }
        if let Ok(cancels) = self.runtime.search_cancels.lock() {
            for flag in cancels.values() {
                flag.store(true, Ordering::Release);
            }
        }
        if let Ok(cancels) = self.runtime.download_cancels.lock() {
            for flag in cancels.values() {
                flag.store(true, Ordering::Release);
            }
        }

        // Cleanly persist RMDF snapshots, state, & config on graceful shutdown
        if let Ok(mut guard) = self.runtime.state.lock() {
            if !guard.downloads.is_empty() {
                let _ = guard.save_all_rmdl();
            }
            guard.persist_state_best_effort();
            guard.persist_config_best_effort();
        }
        Ok(())
    }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub(crate) const MAX_RPC_LINE_BYTES: usize = 1024 * 1024;
const MAX_CONCURRENT_LOCAL_RPC: usize = 32;
const MAX_SERVER_STATS_WORKERS: usize = 8;
const MAX_CONCURRENT_REMOTE_RPC: usize = 32;
const DEFAULT_INBOUND_P2P_CONNS: usize = 64;
const MAX_INBOUND_P2P_CONNS_CAP: usize = 256;
const MAX_AUTH_FAILURES_BEFORE_LOCKOUT: u32 = 5;
const AUTH_LOCKOUT_DURATION: Duration = Duration::from_secs(30);
pub(crate) const MAX_FOUND_SOURCE_HASHES: usize = 256;
pub(crate) const MAX_SOURCES_PER_HASH: usize = 200;
pub(crate) const MAX_SEARCH_SESSIONS: usize = 16;

pub(crate) fn insert_bounded_sources(
    map: &mut HashMap<[u8; 16], Vec<(Ipv4Addr, u16)>>,
    file_hash: [u8; 16],
    peers: &[(Ipv4Addr, u16)],
) -> u32 {
    if !map.contains_key(&file_hash) && map.len() >= MAX_FOUND_SOURCE_HASHES {
        if let Some(evict_key) = map.keys().next().copied() {
            map.remove(&evict_key);
        }
    }
    let entry = map.entry(file_hash).or_default();
    for &p in peers {
        if entry.len() >= MAX_SOURCES_PER_HASH {
            break;
        }
        if !entry.contains(&p) {
            entry.push(p);
        }
    }
    entry.len() as u32
}

pub(crate) fn prune_search_sessions(
    searches: &mut Vec<SearchSession>,
    max_sessions: usize,
) -> Vec<u64> {
    let mut evicted = Vec::new();
    while searches.len() > max_sessions {
        let idx = searches
            .iter()
            .position(|s| !s.in_progress)
            .unwrap_or(0);
        let removed = searches.remove(idx);
        evicted.push(removed.id);
    }
    evicted
}

pub(crate) struct ActiveConnGuard(Arc<AtomicUsize>);

impl Drop for ActiveConnGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

pub(crate) fn try_acquire_conn_slot(
    counter: &Arc<AtomicUsize>,
    limit: usize,
) -> Option<ActiveConnGuard> {
    let mut cur = counter.load(Ordering::Acquire);
    while cur < limit {
        match counter.compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => return Some(ActiveConnGuard(counter.clone())),
            Err(observed) => cur = observed,
        }
    }
    None
}

pub(crate) fn effective_inbound_p2p_limit(max_connections: u32) -> usize {
    if max_connections == 0 {
        DEFAULT_INBOUND_P2P_CONNS
    } else {
        (max_connections as usize).clamp(1, MAX_INBOUND_P2P_CONNS_CAP)
    }
}

#[derive(Default)]
struct RemoteAuthLimiter {
    entries: HashMap<IpAddr, (u32, Option<Instant>)>,
}

impl RemoteAuthLimiter {
    fn is_locked(&mut self, ip: IpAddr) -> bool {
        if let Some((_, Some(until))) = self.entries.get(&ip) {
            if Instant::now() < *until {
                return true;
            }
            self.entries.remove(&ip);
        }
        false
    }

    fn record_failure(&mut self, ip: IpAddr) {
        if self.entries.len() >= 1024 && !self.entries.contains_key(&ip) {
            let now = Instant::now();
            self.entries
                .retain(|_, (_, until)| until.is_some_and(|t| now < t));
            if self.entries.len() >= 1024 {
                self.entries.clear();
            }
        }
        let entry = self.entries.entry(ip).or_insert((0, None));
        entry.0 = entry.0.saturating_add(1);
        if entry.0 >= MAX_AUTH_FAILURES_BEFORE_LOCKOUT {
            entry.1 = Some(Instant::now() + AUTH_LOCKOUT_DURATION);
        }
    }

    fn record_success(&mut self, ip: IpAddr) {
        self.entries.remove(&ip);
    }
}

fn spawn_remote_rpc_listener(rt: Arc<DaemonRuntime>, bind_addr: String, password: String) {
    if password.trim().is_empty() {
        if let Ok(mut st) = rt.state.lock() {
            st.push_log(
                LogLevel::Warning,
                "RemoteRPC",
                "Refused to bind remote RPC listener without a non-empty password (ECPassword).",
            );
        }
        return;
    }
    let listener = match TcpListener::bind(&bind_addr) {
        Ok(l) => l,
        Err(e) => {
            if let Ok(mut st) = rt.state.lock() {
                st.push_log(
                    LogLevel::Error,
                    "RemoteRPC",
                    format!("Failed to bind remote RPC listener on {bind_addr}: {e}"),
                );
            }
            return;
        }
    };
    let _ = listener.set_nonblocking(true);
    let actual_addr = listener
        .local_addr()
        .map(|a| a.to_string())
        .unwrap_or_else(|_| bind_addr.clone());
    if let Ok(mut st) = rt.state.lock() {
        st.push_log(
            LogLevel::Success,
            "RemoteRPC",
            format!("Listening for authenticated remote rMule GUI connections on {actual_addr}."),
        );
    }

    let active_conns = Arc::new(AtomicUsize::new(0));
    let auth_limiter = Arc::new(Mutex::new(RemoteAuthLimiter::default()));

    std::thread::spawn(move || {
        while !rt.shutdown.load(Ordering::Acquire) {
            match listener.accept() {
                Ok((stream, peer)) => {
                    let Some(guard) = try_acquire_conn_slot(&active_conns, MAX_CONCURRENT_REMOTE_RPC) else {
                        continue;
                    };
                    let _ = stream.set_nodelay(true);
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
                    let _ = stream.set_write_timeout(Some(Duration::from_secs(30)));
                    let rt_c = rt.clone();
                    let pw = password.clone();
                    let limiter = auth_limiter.clone();
                    let peer_ip = peer.ip();
                    let _ = std::thread::Builder::new().spawn(move || {
                        let _guard = guard;
                        let _ = handle_stream(stream, rt_c, Some(pw), Some((peer_ip, limiter)));
                    });
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(25));
                }
                Err(_) => {
                    std::thread::sleep(Duration::from_millis(100));
                }
            }
        }
    });
}

fn handle_client(
    stream: LocalStream,
    rt: Arc<DaemonRuntime>,
    expected_token: Option<String>,
) -> io::Result<()> {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(30)));
    handle_stream(stream, rt, expected_token, None)
}

fn write_rpc_response<W: Write>(stream: &mut W, response: &RpcResponse) -> io::Result<()> {
    let mut payload = serde_json::to_string(response).unwrap_or_else(|_| {
        "{\"status\":\"error\",\"message\":\"Serialization failure\"}".to_string()
    });
    payload.push('\n');
    stream.write_all(payload.as_bytes())?;
    stream.flush()
}

fn handle_stream<S: Read + Write>(
    mut stream: S,
    rt: Arc<DaemonRuntime>,
    expected_token: Option<String>,
    remote_auth: Option<(IpAddr, Arc<Mutex<RemoteAuthLimiter>>)>,
) -> io::Result<()> {
    if let Some((ip, ref limiter)) = remote_auth
        && limiter.lock().ok().is_some_and(|mut l| l.is_locked(ip))
    {
        return write_rpc_response(
            &mut stream,
            &RpcResponse::Error {
                message: "Too many failed authentication attempts; try again later.".to_string(),
            },
        );
    }

    let mut raw = Vec::new();
    {
        let mut reader = BufReader::new((&mut stream).take((MAX_RPC_LINE_BYTES + 1) as u64));
        let n = reader.read_until(b'\n', &mut raw)?;
        if n == 0 {
            return Ok(());
        }
    }
    if raw.len() > MAX_RPC_LINE_BYTES {
        return write_rpc_response(
            &mut stream,
            &RpcResponse::Error {
                message: "RPC request exceeds maximum allowed size (1 MiB).".to_string(),
            },
        );
    }
    let line = match String::from_utf8(raw) {
        Ok(s) => s,
        Err(_) => {
            return write_rpc_response(
                &mut stream,
                &RpcResponse::Error {
                    message: "RPC request must be valid UTF-8.".to_string(),
                },
            );
        }
    };

    let response = match serde_json::from_str::<RpcEnvelope>(line.trim()) {
        Ok(env) => {
            if let Some(ref expected) = expected_token {
                let supplied = env.token.as_deref().unwrap_or("");
                if !constant_time_eq(supplied.as_bytes(), expected.as_bytes()) {
                    if let Some((ip, ref limiter)) = remote_auth
                        && let Ok(mut l) = limiter.lock()
                    {
                        l.record_failure(ip);
                    }
                    RpcResponse::Error {
                        message: "Unauthorized remote RPC password/token".to_string(),
                    }
                } else {
                    if let Some((ip, ref limiter)) = remote_auth
                        && let Ok(mut l) = limiter.lock()
                    {
                        l.record_success(ip);
                    }
                    let is_remote = remote_auth.is_some();
                    if is_remote {
                        match env.request {
                            RpcRequest::AddLocalSharedFile { .. }
                            | RpcRequest::ImportPath { .. }
                            | RpcRequest::LoadRmdlDir { .. } => RpcResponse::Error {
                                message: "Local filesystem paths cannot be accessed over remote RPC."
                                    .to_string(),
                            },
                            RpcRequest::UpdateConfig { mut config } => {
                                if let Ok(st) = rt.state.lock() {
                                    config.incoming_dir = st.config.incoming_dir.clone();
                                    config.temp_dir = st.config.temp_dir.clone();
                                    if config.ec_password.is_empty() {
                                        config.ec_password = st.config.ec_password.clone();
                                    }
                                    if config.proxy_password.is_empty() {
                                        config.proxy_password = st.config.proxy_password.clone();
                                    }
                                }
                                let mut resp =
                                    dispatch_request(RpcRequest::UpdateConfig { config }, &rt);
                                if let RpcResponse::State { ref mut snapshot, .. } = resp {
                                    snapshot.config.ec_password.clear();
                                    snapshot.config.proxy_password.clear();
                                }
                                resp
                            }
                            other => {
                                let mut resp = dispatch_request(other, &rt);
                                if let RpcResponse::State { ref mut snapshot, .. } = resp {
                                    snapshot.config.ec_password.clear();
                                    snapshot.config.proxy_password.clear();
                                }
                                resp
                            }
                        }
                    } else {
                        dispatch_request(env.request, &rt)
                    }
                }
            } else {
                dispatch_request(env.request, &rt)
            }
        }
        Err(e) => RpcResponse::Error {
            message: format!("Malformed RPC request: {e}"),
        },
    };

    write_rpc_response(&mut stream, &response)
}

fn merge_search_results(session: &mut SearchSession, incoming: Vec<SearchResult>) {
    let mut existing: HashMap<[u8; 16], usize> = session
        .results
        .iter()
        .enumerate()
        .map(|(i, r)| (r.file_hash, i))
        .collect();
    for item in incoming {
        if let Some(&idx) = existing.get(&item.file_hash) {
            let cur = &mut session.results[idx];
            cur.sources = cur.sources.max(item.sources);
            cur.complete_sources = cur.complete_sources.max(item.complete_sources);
        } else {
            let idx = session.results.len();
            existing.insert(item.file_hash, idx);
            session.results.push(item);
        }
    }
    session.results.sort_by(|a, b| {
        b.sources
            .cmp(&a.sources)
            .then_with(|| b.complete_sources.cmp(&a.complete_sources))
            .then_with(|| a.file_name.cmp(&b.file_name))
    });
    if session.results.len() > 300 {
        session.results.truncate(300);
    }
}

fn retire_live_server(rt: &DaemonRuntime, generation: u64) {
    let mut st = rt.state.lock().unwrap();
    let mut tx = rt.server_tx.lock().unwrap();
    if tx.as_ref().is_none_or(|server| server.generation != generation) {
        return;
    }
    if let Some(server) = tx.take() {
        let _ = server.stream.shutdown(Shutdown::Both);
    }
    if rt.session_gen.load(Ordering::Acquire) == generation {
        st.connected_server_id = None;
        st.ed2k_state = ConnectionState::Disconnected;
        st.client_id_label = "Disconnected".to_string();
        for server in &mut st.servers {
            server.connected = false;
        }
        st.touch();
    }
}

fn queue_local_search(rt: &Arc<DaemonRuntime>, job: LocalSearchJob) {
    let mut queue = rt.local_search_queue.lock().unwrap();
    queue.jobs.retain(|job| !job.cancel.load(Ordering::Acquire));
    queue.jobs.push_back(job);
    if queue.running {
        return;
    }
    queue.running = true;
    let runtime = rt.clone();
    if let Err(e) = std::thread::Builder::new().spawn(move || {
        loop {
            let job = {
                let mut queue = runtime.local_search_queue.lock().unwrap();
                let Some(job) = queue.jobs.pop_front() else {
                    queue.running = false;
                    break;
                };
                job
            };
            run_local_search(&runtime, &job);
            runtime.search_cancels.lock().unwrap().remove(&job.id);
        }
    }) {
        queue.running = false;
        for job in queue.jobs.drain(..) {
            rt.search_cancels.lock().unwrap().remove(&job.id);
            finish_local_search(rt, job.id, None, format!("Could not start server search: {e}"));
        }
    }
}

fn finish_local_search(
    rt: &DaemonRuntime,
    id: u64,
    results: Option<Vec<SearchResult>>,
    status: String,
) {
    let mut st = rt.state.lock().unwrap();
    if let Some(session) = st.searches.iter_mut().find(|s| s.id == id && s.in_progress) {
        if let Some(results) = results {
            merge_search_results(session, results);
        }
        session.in_progress = false;
        session.progress = 100;
        session.status_text = status;
        st.touch();
    }
}

fn run_local_search(rt: &Arc<DaemonRuntime>, job: &LocalSearchJob) {
    let cancelled = || job.cancel.load(Ordering::Acquire) || rt.shutdown.load(Ordering::Acquire);
    if cancelled() {
        return;
    }
    if !ensure_server_connected_for_work(rt) {
        finish_local_search(rt, job.id, None, "Could not connect to an eD2K server.".to_owned());
        return;
    }
    if cancelled() {
        return;
    }
    let (reply, receiver) = mpsc::sync_channel(1);
    let sent = {
        let mut tx = rt.server_tx.lock().unwrap();
        tx.as_mut()
            .filter(|server| server.generation == rt.session_gen.load(Ordering::Acquire))
            .map(|server| {
                server.search_reply = Some(reply);
                (server.generation, server.stream.write_all(&job.packet))
            })
    };
    let Some((generation, result)) = sent else {
        finish_local_search(rt, job.id, None, "eD2K server disconnected.".to_owned());
        return;
    };
    if result.is_err() {
        retire_live_server(rt, generation);
        finish_local_search(rt, job.id, None, "Could not send server search.".to_owned());
        return;
    }

    {
        let mut st = rt.state.lock().unwrap();
        if let Some(session) = st.searches.iter_mut().find(|s| s.id == job.id && s.in_progress) {
            session.progress = 35;
            session.status_text = "Waiting for server search response...".to_owned();
            st.touch();
        }
    }
    let deadline = Instant::now() + Duration::from_secs(5);
    while !cancelled() && Instant::now() < deadline {
        match receiver.recv_timeout(Duration::from_millis(100)) {
            Ok(results) => {
                if !cancelled() {
                    let status = format!("Server returned {} result(s).", results.len());
                    finish_local_search(rt, job.id, Some(results), status);
                }
                return;
            }
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => {
                finish_local_search(rt, job.id, None, "eD2K server disconnected.".to_owned());
                return;
            }
        }
    }
    // A reply to this abandoned request has no identifier. It cannot share the next request's stream.
    retire_live_server(rt, generation);
    finish_local_search(rt, job.id, None, "Server search timed out.".to_owned());
}

fn spawn_live_ed2k_session(
    server_id: u64,
    server_name: String,
    mut stream: TcpStream,
    my_gen: u64,
    rt: Arc<DaemonRuntime>,
) {
    if let Ok(cloned) = stream.try_clone()
        && let Ok(mut tx) = rt.server_tx.lock()
    {
        *tx = Some(LiveServer { stream: cloned, generation: my_gen, search_reply: None });
    }

    std::thread::spawn(move || {
        let _ = stream.set_read_timeout(Some(Duration::from_millis(300)));
        let mut pending = Vec::with_capacity(16 * 1024);
        let mut buf = [0u8; 16 * 1024];
        while !rt.shutdown.load(Ordering::Acquire)
            && rt.session_gen.load(Ordering::Acquire) == my_gen
        {
            match stream.read(&mut buf) {
                Ok(0) => {
                    retire_live_server(&rt, my_gen);
                    break;
                }
                Ok(n) => {
                    pending.extend_from_slice(&buf[..n]);
                    let events = network::drain_ed2k_frames(&mut pending);
                    if !events.is_empty() && rt.session_gen.load(Ordering::Acquire) == my_gen {
                        for ev in events {
                            match ev {
                                network::ServerTcpEvent::ServerStatus { users, files } => {
                                    if let Ok(mut st) = rt.state.lock()
                                        && let Some(srv) =
                                            st.servers.iter_mut().find(|s| s.id == server_id)
                                    {
                                        srv.users = users;
                                        srv.files = files;
                                    }
                                }
                                network::ServerTcpEvent::IdChange {
                                    client_id,
                                    is_high_id,
                                    ..
                                } => {
                                    if let Ok(mut st) = rt.state.lock() {
                                        let kind = if is_high_id { "HighID" } else { "LowID" };
                                        st.client_id_label =
                                            format!("{kind} {client_id} ({server_name})");
                                    }
                                }
                                network::ServerTcpEvent::ServerMessage(msg) => {
                                    if let Ok(mut st) = rt.state.lock() {
                                        st.push_log(LogLevel::Info, "Server", msg);
                                    }
                                }
                                network::ServerTcpEvent::SearchResults(mut results) => {
                                    for r in &mut results {
                                        r.origin = server_name.clone();
                                    }
                                    if let Ok(mut tx) = rt.server_tx.lock()
                                        && let Some(server) = tx.as_mut()
                                        && server.generation == my_gen
                                        && let Some(reply) = server.search_reply.take()
                                    {
                                        let _ = reply.try_send(results);
                                    }
                                }
                                network::ServerTcpEvent::FoundSources {
                                    file_hash,
                                    peers,
                                    low_id_sources,
                                } => {
                                    let total_peers = if let Ok(mut map) = rt.found_sources.lock() {
                                        insert_bounded_sources(&mut map, file_hash, &peers)
                                    } else {
                                        0
                                    };
                                    let is_high_id = rt
                                        .state
                                        .lock()
                                        .map(|st| st.client_id_label.starts_with("HighID"))
                                        .unwrap_or(false);
                                    if is_high_id
                                        && !low_id_sources.is_empty()
                                        && let Ok(mut tx_guard) = rt.server_tx.lock()
                                        && let Some(ref mut tx) = *tx_guard
                                    {
                                        for low_id in low_id_sources.into_iter().take(8) {
                                            let pkt =
                                                network::build_callback_request_packet(low_id);
                                            let _ = tx.stream.write_all(&pkt);
                                        }
                                    }
                                    if let Ok(mut st) = rt.state.lock()
                                        && let Some(dl) = st
                                            .downloads
                                            .iter_mut()
                                            .find(|d| d.file_hash == file_hash)
                                    {
                                        dl.sources_total = dl.sources_total.max(total_peers);
                                    }
                                }
                                network::ServerTcpEvent::CallbackRequested {
                                    requester_ip,
                                    requester_port,
                                } => {
                                    let rt_cb = rt.clone();
                                    std::thread::spawn(move || {
                                        let (
                                            blocked,
                                            nick,
                                            port,
                                            user_hash,
                                            max_upload_kbps,
                                            upload_queue_size,
                                            peer_privileges,
                                            obfuscation,
                                            shared_files,
                                            proxy,
                                        ) = {
                                            let st = rt_cb.state.lock().unwrap();
                                            let mut privs: HashMap<[u8; 16], (bool, f32)> =
                                                HashMap::new();
                                            for c in &st.credits {
                                                privs.insert(c.user_hash, (false, c.score_ratio()));
                                            }
                                            for f in &st.friends {
                                                if f.has_friend_slot {
                                                    let entry = privs
                                                        .entry(f.user_hash)
                                                        .or_insert((false, 1.0));
                                                    entry.0 = true;
                                                }
                                            }
                                            (
                                                st.is_peer_ip_blocked(requester_ip),
                                                st.config.nick.clone(),
                                                st.config.tcp_port,
                                                st.identity.as_ref().map(|i| i.user_hash),
                                                st.config.max_upload_kbps,
                                                st.config.upload_queue_size as usize,
                                                privs,
                                                network::ObfuscationPolicy {
                                                    supported: st.config.obfuscation_supported,
                                                    requested: st.config.obfuscation_requested,
                                                    required: st.config.obfuscation_required,
                                                },
                                                st.shared_files.clone(),
                                                network::Socks5Config::from_rmule_config(
                                                    &st.config,
                                                ),
                                            )
                                        };
                                        if blocked {
                                            return;
                                        }
                                        let peer_label =
                                            format!("{requester_ip}:{requester_port}");
                                        let Ok(stream) = network::connect_tcp_maybe_socks5(
                                            std::net::SocketAddrV4::new(
                                                requester_ip,
                                                requester_port,
                                            ),
                                            Duration::from_secs(4),
                                            proxy.as_ref(),
                                        ) else {
                                            return;
                                        };
                                        network::handle_inbound_peer(
                                            stream,
                                            &peer_label,
                                            &nick,
                                            port,
                                            user_hash,
                                            max_upload_kbps,
                                            upload_queue_size,
                                            &rt_cb.upload_ctrl,
                                            &peer_privileges,
                                            obfuscation,
                                            shared_files,
                                            &rt_cb.shutdown,
                                            |fname, bytes, speed| {
                                                if let Ok(mut st) = rt_cb.state.lock() {
                                                    if let Some(u) = st
                                                        .uploads
                                                        .iter_mut()
                                                        .find(|u| u.peer_address == peer_label)
                                                    {
                                                        u.file_name = fname.to_string();
                                                        u.transferred_bytes = bytes;
                                                        u.speed_bps = speed;
                                                        u.status = "Uploading".to_string();
                                                    } else {
                                                        st.uploads.push(UploadSession {
                                                            peer_address: peer_label.clone(),
                                                            file_name: fname.to_string(),
                                                            transferred_bytes: bytes,
                                                            speed_bps: speed,
                                                            status: "Uploading".to_string(),
                                                        });
                                                    }
                                                }
                                            },
                                        );
                                        if let Ok(mut st) = rt_cb.state.lock() {
                                            st.uploads.retain(|u| u.peer_address != peer_label);
                                        }
                                    });
                                }
                                network::ServerTcpEvent::CallbackFailed { .. } => {}
                            }
                        }
                    }
                }
                Err(e)
                    if e.kind() == io::ErrorKind::WouldBlock
                        || e.kind() == io::ErrorKind::TimedOut =>
                {
                    continue;
                }
                Err(_) => {
                    retire_live_server(&rt, my_gen);
                    break;
                }
            }
        }
    });
}

fn connect_single_server(id: u64, rt: &Arc<DaemonRuntime>) -> Option<(bool, String)> {
    let target = {
        let mut st = rt.state.lock().unwrap();
        if !st.config.connect_ed2k {
            return Some((false, "The eD2K server network is disabled.".to_string()));
        }
        let user_hash = st.identity.as_ref().map(|i| i.user_hash);
        let proxy = network::Socks5Config::from_rmule_config(&st.config);
        let found = st.servers.iter().find(|s| s.id == id).map(|s| {
            (
                s.ip,
                s.port,
                st.config.nick.clone(),
                st.config.tcp_port,
                user_hash,
                proxy,
            )
        })?;
        if st.is_server_ip_blocked(found.0) {
            let msg = format!("Blocked server {} by IPFilter.", found.0);
            st.push_log(LogLevel::Warning, "IPFilter", msg.clone());
            return Some((false, msg));
        }
        found
    };
    let (ip, port, nick, client_port, user_hash, proxy) = target;

    // Close any prior live eD2K server session before connecting to a new one
    let my_gen = rt.session_gen.fetch_add(1, Ordering::AcqRel) + 1;
    if let Ok(mut tx) = rt.server_tx.lock() {
        *tx = None;
    }

    // Run TCP connect (direct or via SOCKS5) + OP_LOGINREQUEST -> OP_IDCHANGE outside the state lock
    let (res, live_stream) = network::connect_ed2k_server(
        id,
        ip,
        port,
        &nick,
        client_port,
        user_hash,
        proxy.as_ref(),
    );

    let mut st = rt.state.lock().unwrap();
    if rt.session_gen.load(Ordering::Acquire) != my_gen || rt.shutdown.load(Ordering::Acquire) {
        return Some((false, "Server connection superseded.".to_owned()));
    }
    for s in &mut st.servers {
        s.connected = false;
    }

    for srv_msg in &res.server_messages {
        let lower = srv_msg.to_ascii_lowercase();
        let lvl = if lower.starts_with("error") {
            LogLevel::Error
        } else if lower.starts_with("warning") {
            LogLevel::Warning
        } else {
            LogLevel::Info
        };
        st.push_log(lvl, "Server", srv_msg.clone());
    }

    if let Some(srv) = st.servers.iter_mut().find(|s| s.id == id) {
        if res.reachable {
            srv.ping_ms = res.latency_ms;
            if let Some(u) = res.users {
                srv.users = u;
            }
            if let Some(f) = res.files {
                srv.files = f;
            }
            if let Some(m) = res.max_users {
                srv.max_users = m;
            }
            if let Some(sf) = res.soft_files {
                srv.soft_files = sf;
            }
            if let Some(hf) = res.hard_files {
                srv.hard_files = hf;
            }
            if let Some(li) = res.low_id_users {
                srv.low_id_users = li;
            }
            srv.connected = true;
            srv.fail_count = 0;
            let name = srv.name.clone();
            let cid = res.client_id.unwrap_or(0);
            let kind = if res.is_high_id { "HighID" } else { "LowID" };
            st.connected_server_id = Some(id);
            st.ed2k_state = ConnectionState::Connected;
            st.client_id_label = format!("{kind} {cid} ({name})");
            st.push_log(LogLevel::Success, "eD2K", res.message.clone());

            if let Some(stream) = live_stream {
                let files = st.publishable_shared_files();
                if !files.is_empty()
                    && let Ok(mut tx) = stream.try_clone()
                {
                    let offer = network::build_offer_files_packet(
                        &files,
                        cid,
                        st.config.tcp_port,
                        res.tcp_flags,
                    );
                    let _ = tx.write_all(&offer);
                }
                spawn_live_ed2k_session(id, name, stream, my_gen, rt.clone());
            }
        } else {
            srv.fail_count += 1;
            st.connected_server_id = None;
            st.ed2k_state = ConnectionState::Disconnected;
            st.client_id_label = "Disconnected".to_string();
            st.push_log(LogLevel::Warning, "eD2K", res.message.clone());
        }
    }

    Some((res.reachable, res.message))
}

pub(crate) fn ensure_server_connected_for_work(rt: &Arc<DaemonRuntime>) -> bool {
    if !rt.state.lock().unwrap().config.connect_ed2k {
        return false;
    }
    if rt
        .server_tx
        .lock()
        .ok()
        .and_then(|g| g.as_ref().map(|_| ()))
        .is_some()
    {
        return true;
    }
    let _connect_guard = rt.server_connect_lock.lock().unwrap();
    if rt
        .server_tx
        .lock()
        .ok()
        .and_then(|g| g.as_ref().map(|_| ()))
        .is_some()
    {
        return true;
    }
    let candidates: Vec<u64> = {
        let st = rt.state.lock().unwrap();
        let mut rest: Vec<(u64, u32, bool, u32)> = st
            .servers
            .iter()
            .map(|s| (s.id, s.fail_count, s.is_static, s.users))
            .collect();
        rest.sort_by(|a, b| {
            a.1.cmp(&b.1)
                .then_with(|| b.2.cmp(&a.2))
                .then_with(|| b.3.cmp(&a.3))
        });
        rest.into_iter().take(4).map(|x| x.0).collect()
    };
    for sid in candidates {
        if let Some((true, _)) = connect_single_server(sid, rt) {
            return true;
        }
    }
    false
}

pub(super) fn source_discovery_servers(state: &DaemonState) -> Vec<(Ipv4Addr, u16)> {
    if !state.config.connect_ed2k {
        return Vec::new();
    }
    state.servers.iter()
        .filter(|server| !state.is_server_ip_blocked(server.ip))
        .map(|server| (server.ip, server.port))
        .collect()
}

fn same_volume(a: &Path, b: &Path) -> bool {
    if a == b {
        return true;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        fn existing(mut p: &Path) -> &Path {
            while !p.exists() {
                match p.parent() {
                    Some(parent) if parent != p => p = parent,
                    _ => break,
                }
            }
            p
        }
        if let (Ok(ma), Ok(mb)) = (fs::metadata(existing(a)), fs::metadata(existing(b))) {
            return ma.dev() == mb.dev();
        }
    }
    false
}

fn check_all_download_volumes(config: &RMuleConfig) -> Result<u64, String> {
    let temp_path = Path::new(&config.temp_dir);
    if !config.check_disk_space {
        return Ok(
            crate::rmule::storage::platform::available_disk_space_bytes(temp_path)
                .unwrap_or(u64::MAX),
        );
    }
    let incoming_path = Path::new(&config.incoming_dir);
    let temp_free = crate::rmule::storage::platform::check_disk_space_guard(
        temp_path,
        config.min_free_disk_mb,
    )?;
    if !same_volume(temp_path, incoming_path) {
        let _ = crate::rmule::storage::platform::check_disk_space_guard(
            incoming_path,
            config.min_free_disk_mb,
        )?;
    }
    Ok(temp_free)
}

fn spawn_stats_sampler(rt: Arc<DaemonRuntime>) {
    std::thread::spawn(move || {
        let mut last_disk_check: Option<Instant> = None;
        while !rt.shutdown.load(Ordering::Acquire) {
            std::thread::sleep(Duration::from_secs(1));
            if rt.shutdown.load(Ordering::Acquire) {
                break;
            }
            let check_ctx = rt.state.lock().ok().map(|s| {
                let active_dl = s
                    .downloads
                    .iter()
                    .any(|d| d.status == DownloadStatus::Downloading);
                (
                    s.config.clone(),
                    active_dl || s.disk_space_warning.is_some(),
                )
            });

            let disk_check = if let Some((cfg, is_active)) = check_ctx {
                let interval = if is_active {
                    Duration::from_secs(2)
                } else {
                    Duration::from_secs(30)
                };
                if last_disk_check.is_none_or(|t| t.elapsed() >= interval) {
                    last_disk_check = Some(Instant::now());
                    Some(check_all_download_volumes(&cfg))
                } else {
                    None
                }
            } else {
                None
            };

            if let Ok(mut st) = rt.state.lock() {
                match disk_check {
                    Some(Ok(free_bytes)) => {
                        st.temp_free_bytes = Some(free_bytes);
                        st.disk_space_warning = None;
                    }
                    Some(Err(warn_msg)) => {
                        st.temp_free_bytes =
                            crate::rmule::storage::platform::available_disk_space_bytes(Path::new(
                                &st.config.temp_dir,
                            ))
                            .ok();
                        let was_already_warned = st.disk_space_warning.is_some();
                        st.disk_space_warning = Some(warn_msg.clone());
                        // Immediately pause & cancel all active downloads so .rmdl metadata is never corrupted
                        if let Ok(cancels) = rt.download_cancels.lock() {
                            for flag in cancels.values() {
                                flag.store(true, Ordering::Release);
                            }
                        }
                        let mut paused_any = false;
                        for dl in &mut st.downloads {
                            if matches!(
                                dl.status,
                                DownloadStatus::Downloading | DownloadStatus::Waiting
                            ) {
                                dl.status = DownloadStatus::Paused;
                                dl.speed_bps = 0;
                                dl.sources_active = 0;
                                paused_any = true;
                            }
                        }
                        if paused_any || !was_already_warned {
                            st.push_log(LogLevel::Error, "DiskGuard", warn_msg);
                        }
                    }
                    None => {}
                }

                let dl_bps: u64 = st.downloads.iter().map(|d| d.speed_bps).sum();
                let ul_bps: u64 = st.uploads.iter().map(|u| u.speed_bps).sum();
                let active_peers: u32 = st
                    .downloads
                    .iter()
                    .map(|d| d.sources_active)
                    .sum::<u32>()
                    .saturating_add(st.uploads.len() as u32);
                st.touch();
                st.stat_history.push(StatSample {
                    dl_bps,
                    ul_bps,
                    active_peers,
                });
                if st.stat_history.len() > 60 {
                    let excess = st.stat_history.len() - 60;
                    st.stat_history.drain(0..excess);
                }
            }
        }
    });
}

fn spawn_inbound_p2p_listener(rt: Arc<DaemonRuntime>) {
    let tcp_port = rt.state.lock().map(|s| s.config.tcp_port).unwrap_or(4662);
    if tcp_port == 0 {
        return;
    }
    let Ok(listener) = TcpListener::bind(("0.0.0.0", tcp_port)) else {
        return;
    };
    let _ = listener.set_nonblocking(true);
    if let Ok(mut st) = rt.state.lock() {
        st.push_log(
            LogLevel::Info,
            "P2P",
            format!("Listening for inbound eD2K peer connections on TCP port {tcp_port} (HighID / Uploads ready)."),
        );
    }

    let active_conns = Arc::new(AtomicUsize::new(0));

    std::thread::spawn(move || {
        while !rt.shutdown.load(Ordering::Acquire) {
            match listener.accept() {
                Ok((stream, peer_addr)) => {
                    let (blocked, limit) = rt
                        .state
                        .lock()
                        .map(|s| {
                            let is_blocked = match peer_addr.ip() {
                                IpAddr::V4(v4) => s.is_peer_ip_blocked(v4),
                                IpAddr::V6(_) => false,
                            };
                            (is_blocked, effective_inbound_p2p_limit(s.config.max_connections))
                        })
                        .unwrap_or((false, DEFAULT_INBOUND_P2P_CONNS));
                    if blocked {
                        drop(stream);
                        continue;
                    }
                    let Some(guard) = try_acquire_conn_slot(&active_conns, limit) else {
                        drop(stream);
                        continue;
                    };
                    let rt_peer = rt.clone();
                    let peer_label = peer_addr.to_string();
                    std::thread::spawn(move || {
                        let _guard = guard;
                        let (
                            nick,
                            port,
                            user_hash,
                            max_upload_kbps,
                            upload_queue_size,
                            peer_privileges,
                            obfuscation,
                            shared_files,
                        ) = {
                            let st = rt_peer.state.lock().unwrap();
                            let mut privs: HashMap<[u8; 16], (bool, f32)> = HashMap::new();
                            for c in &st.credits {
                                privs.insert(c.user_hash, (false, c.score_ratio()));
                            }
                            for f in &st.friends {
                                if f.has_friend_slot {
                                    let entry = privs.entry(f.user_hash).or_insert((false, 1.0));
                                    entry.0 = true;
                                }
                            }
                            (
                                st.config.nick.clone(),
                                st.config.tcp_port,
                                st.identity.as_ref().map(|i| i.user_hash),
                                st.config.max_upload_kbps,
                                st.config.upload_queue_size as usize,
                                privs,
                                network::ObfuscationPolicy {
                                    supported: st.config.obfuscation_supported,
                                    requested: st.config.obfuscation_requested,
                                    required: st.config.obfuscation_required,
                                },
                                st.shared_files.clone(),
                            )
                        };
                        network::handle_inbound_peer(
                            stream,
                            &peer_label,
                            &nick,
                            port,
                            user_hash,
                            max_upload_kbps,
                            upload_queue_size,
                            &rt_peer.upload_ctrl,
                            &peer_privileges,
                            obfuscation,
                            shared_files,
                            &rt_peer.shutdown,
                            |fname, bytes, speed| {
                                if let Ok(mut st) = rt_peer.state.lock() {
                                    if let Some(u) = st
                                        .uploads
                                        .iter_mut()
                                        .find(|u| u.peer_address == peer_label)
                                    {
                                        u.file_name = fname.to_string();
                                        u.transferred_bytes = bytes;
                                        u.speed_bps = speed;
                                        u.status = "Uploading".to_string();
                                    } else {
                                        st.uploads.push(UploadSession {
                                            peer_address: peer_label.clone(),
                                            file_name: fname.to_string(),
                                            transferred_bytes: bytes,
                                            speed_bps: speed,
                                            status: "Uploading".to_string(),
                                        });
                                    }
                                }
                            },
                        );
                        if let Ok(mut st) = rt_peer.state.lock() {
                            st.uploads.retain(|u| u.peer_address != peer_label);
                        }
                    });
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(80));
                }
                Err(_) => {
                    std::thread::sleep(Duration::from_millis(100));
                }
            }
        }
    });
}

/// Computes the delay before re-asking servers for download sources.
/// Uses a short 3s pause after productive rounds and exponential backoff
/// (30s -> 60s -> ... -> 20 min cap, matching aMule's ~20-minute re-ask cycle)
/// when no bytes were transferred.
pub(crate) fn compute_source_reask_delay(made_progress: bool, no_progress_streak: u32) -> Duration {
    if made_progress {
        return Duration::from_secs(3);
    }
    let exp = no_progress_streak.saturating_sub(1).min(6);
    Duration::from_secs((30u64 << exp).min(1200))
}

fn sleep_interruptible(dur: Duration, cancel: &AtomicBool, shutdown: &AtomicBool) -> bool {
    let deadline = Instant::now() + dur;
    while Instant::now() < deadline {
        if cancel.load(Ordering::Acquire) || shutdown.load(Ordering::Acquire) {
            return false;
        }
        let rem = deadline.saturating_duration_since(Instant::now());
        std::thread::sleep(rem.min(Duration::from_millis(100)));
    }
    !cancel.load(Ordering::Acquire) && !shutdown.load(Ordering::Acquire)
}

fn get_download_worker_lock(rt: &DaemonRuntime, download_id: u64) -> Arc<Mutex<()>> {
    let mut locks = rt.download_locks.lock().unwrap();
    locks
        .entry(download_id)
        .or_insert_with(|| Arc::new(Mutex::new(())))
        .clone()
}

fn persist_download_snapshot(
    temp_dir: &Path,
    dl: &mut DownloadItem,
    snap: &mut RmdlSnapshot,
) -> crate::rmule::storage::rmdf::RmdfResult<()> {
    if !dl.is_native_rmdl && let Some(path) = dl.source_met_path.as_deref() {
        PartStore::migrate_legacy_part(temp_dir, path, snap)?;
    }
    let dest = temp_dir.join(snap.rmdl_file_name());
    save_rmdl_atomic(&dest, snap)?;
    dl.is_native_rmdl = true;
    dl.part_file_name = Some(snap.rmpart_file_name());
    dl.source_met_path = Some(dest);
    dl.completed_bytes = snap.bitmap.completed_bytes();
    dl.gaps = snap.bitmap.to_emule_gaps();
    dl.bitmap = Some(snap.bitmap.clone());
    Ok(())
}

fn spawn_download_worker(rt: Arc<DaemonRuntime>, download_id: u64) {
    let cancel = Arc::new(AtomicBool::new(false));
    if let Ok(mut map) = rt.download_cancels.lock()
        && let Some(prev) = map.insert(download_id, cancel.clone())
    {
        prev.store(true, Ordering::Release);
    }
    let task_lock = get_download_worker_lock(&rt, download_id);

    std::thread::spawn(move || {
        // Serialize workers per download_id so an old worker fully exits before a new one opens PartStore
        let _worker_guard = task_lock.lock().unwrap();
        if cancel.load(Ordering::Acquire) || rt.shutdown.load(Ordering::Acquire) {
            return;
        }
        let (
            mut snap,
            temp_dir,
            incoming_dir,
            nick,
            client_port,
            user_hash,
            max_dl_kbps,
            max_peers_per_file,
            rmdf_flush_secs,
            rmdf_coalesce_bytes,
            proxy,
        ) = {
            let mut st = rt.state.lock().unwrap();
            let temp_dir = PathBuf::from(&st.config.temp_dir);
            let Some(dl) = st.downloads.iter_mut().find(|d| d.id == download_id) else {
                return;
            };
            if !matches!(dl.status, DownloadStatus::Downloading | DownloadStatus::Waiting)
                || cancel.load(Ordering::Acquire)
            {
                return;
            }
            let mut snap = RmdlSnapshot::from_download_item(dl, !dl.is_native_rmdl);
            if snap.bitmap.chunk_count > 1
                && !ed2k::verify_ed2k_hashset(snap.file_size, &snap.ed2k_md4, &snap.ed2k_part_hashes)
            {
                snap.ed2k_part_hashes.clear();
            }
            if !dl.is_native_rmdl
                && let Err(err) = persist_download_snapshot(&temp_dir, dl, &mut snap)
            {
                dl.status = DownloadStatus::Error(err.to_string());
                st.push_log(LogLevel::Error, "RMDF", format!("Could not migrate legacy download: {err}"));
                return;
            }
            (
                snap,
                PathBuf::from(&st.config.temp_dir),
                PathBuf::from(&st.config.incoming_dir),
                st.config.nick.clone(),
                st.config.tcp_port,
                st.identity.as_ref().map(|i| i.user_hash),
                st.config.max_download_kbps,
                st.config.max_concurrent_peers_per_file.clamp(1, 16) as usize,
                st.config.rmdf_flush_interval_secs.clamp(2, 300),
                (st.config.rmdf_coalesce_kb.clamp(64, 8192) as usize) * 1024,
                network::Socks5Config::from_rmule_config(&st.config),
            )
        };

        let file_hash = snap.ed2k_md4;
        let file_name = snap.file_name.clone();
        let file_size = snap.file_size;

        let store = match PartStore::open(&temp_dir, &snap).and_then(|mut store| {
            store.rescue_completed_chunks(&mut snap)?;
            store.flush_durable(&mut snap)?;
            Ok(store)
        }) {
            Ok(mut s) => {
                s.set_durable_flush_interval(Duration::from_secs(rmdf_flush_secs));
                s.set_coalesce_limit(rmdf_coalesce_bytes);
                s
            }
            Err(e) => {
                if let Ok(mut st) = rt.state.lock() {
                    if let Some(dl) = st.downloads.iter_mut().find(|d| d.id == download_id) {
                        dl.status = DownloadStatus::Error(e.to_string());
                    }
                    st.push_log(
                        LogLevel::Error,
                        "Download",
                        format!("Failed to prepare RMDF data for {file_name}: {e}"),
                    );
                }
                return;
            }
        };
        if let Ok(mut st) = rt.state.lock()
            && let Some(dl) = st.downloads.iter_mut().find(|d| d.id == download_id)
        {
            dl.completed_bytes = snap.bitmap.completed_bytes();
            dl.gaps = snap.bitmap.to_emule_gaps();
            dl.bitmap = Some(snap.bitmap.clone());
        }

        let shared = Arc::new(Mutex::new(network::SharedDownloadContext {
            store,
            snap,
            claimed_blocks: HashSet::new(),
        }));

        let mut no_progress_streak = 0u32;
        let mut first_cycle = true;

        // Ongoing source discovery + multi-peer download loop with aMule-style periodic re-ask
        loop {
            let (before_bytes, ready) = shared
                .lock()
                .map(|c| (c.snap.bitmap.completed_bytes(), c.snap.ready_for_verification()))
                .unwrap_or((file_size, true));
            if cancel.load(Ordering::Acquire)
                || rt.shutdown.load(Ordering::Acquire)
                || ready
            {
                break;
            }

            // Refresh current server list in case servers were added/updated while waiting
            let cur_servers: Vec<(Ipv4Addr, u16)> = rt
                .state
                .lock()
                .map(|s| source_discovery_servers(&s))
                .unwrap_or_default();

            // 1. Discover HighID peer sources (connected TCP server OP_GETSOURCES + UDP OP_GLOBGETSOURCES)
            let mut peers: Vec<(Ipv4Addr, u16, &'static str)> = Vec::new();
            let mut seen: HashSet<(Ipv4Addr, u16)> = HashSet::new();
            if !cur_servers.is_empty() {
                let _ = ensure_server_connected_for_work(&rt);
                if let Ok(mut tx_guard) = rt.server_tx.lock()
                    && let Some(ref mut tx) = *tx_guard
                {
                    let pkt = network::build_get_sources_packet(&file_hash, file_size);
                    let _ = tx.stream.write_all(&pkt);
                }

                let udp_peers = network::query_udp_sources(&cur_servers, &file_hash, file_size);
                for p in udp_peers {
                    if seen.insert(p) {
                        peers.push((p.0, p.1, "UDP Global"));
                    }
                }

                let wait_until = Instant::now() + Duration::from_millis(1200);
                while Instant::now() < wait_until
                    && !cancel.load(Ordering::Acquire)
                    && !rt.shutdown.load(Ordering::Acquire)
                {
                    let tcp_count = rt
                        .found_sources
                        .lock()
                        .ok()
                        .and_then(|m| m.get(&file_hash).map(|v| v.len()))
                        .unwrap_or(0);
                    if tcp_count > 0 {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(100));
                }

                if let Ok(map) = rt.found_sources.lock()
                    && let Some(tcp_peers) = map.get(&file_hash)
                {
                    for &p in tcp_peers {
                        if seen.insert(p) {
                            peers.push((p.0, p.1, "eD2K Server"));
                        }
                    }
                }
            }

            // Also query Kademlia2 DHT for sources when Kad nodes are available
            let kad_seeds: Vec<KadNode> = rt
                .state
                .lock()
                .map(|s| {
                    if s.config.connect_kad {
                        s.kad_nodes
                            .iter()
                            .filter(|n| !s.is_peer_ip_blocked(n.ip))
                            .cloned()
                            .collect()
                    } else {
                        Vec::new()
                    }
                })
                .unwrap_or_default();
            if !kad_seeds.is_empty() && !cancel.load(Ordering::Acquire) {
                let kad_peers = kad::query_kad2_sources(&kad_seeds, &file_hash, file_size, &cancel);
                for p in kad_peers {
                    if seen.insert(p) {
                        peers.push((p.0, p.1, "Kad2 DHT"));
                    }
                }
            }

            if let Ok(mut st) = rt.state.lock() {
                if !st.apply_discovered_sources(download_id, peers.len(), &cancel, &rt.shutdown) {
                    break;
                }
                if first_cycle || !peers.is_empty() {
                    st.push_log(
                        LogLevel::Info,
                        "Download",
                        format!(
                            "Found {} HighID peer source(s) for {} ({}).",
                            peers.len(),
                            file_name,
                            format_bytes(file_size)
                        ),
                    );
                }
            }
            first_cycle = false;

            if cancel.load(Ordering::Acquire) || rt.shutdown.load(Ordering::Acquire) {
                break;
            }

            if !peers.is_empty() {
                let peer_queue = Arc::new(Mutex::new(VecDeque::from(peers.clone())));
                let worker_count = peers.len().clamp(1, max_peers_per_file);

                let mut handles = Vec::with_capacity(worker_count);
                for _ in 0..worker_count {
                    let q = peer_queue.clone();
                    let sh = shared.clone();
                    let rt_w = rt.clone();
                    let cancel_w = cancel.clone();
                    let nick_w = nick.clone();
                    let proxy_w = proxy.clone();
                    handles.push(std::thread::spawn(move || {
                        while !cancel_w.load(Ordering::Acquire)
                            && !rt_w.shutdown.load(Ordering::Acquire)
                        {
                            let done = sh
                                .lock()
                                .map(|c| c.snap.ready_for_verification())
                                .unwrap_or(true);
                            if done {
                                break;
                            }
                            let next_peer = q.lock().ok().and_then(|mut dq| dq.pop_front());
                            let Some((pip, pport, origin_label)) = next_peer else {
                                break;
                            };
                            if rt_w
                                .state
                                .lock()
                                .map(|st| st.is_peer_ip_blocked(pip))
                                .unwrap_or(false)
                            {
                                continue;
                            }
                            let peer_addr_str = format!("{pip}:{pport}");
                            if let Ok(mut st) = rt_w.state.lock()
                                && let Some(dl) =
                                    st.downloads.iter_mut().find(|d| d.id == download_id)
                            {
                                if let Some(p) = dl
                                    .active_peers
                                    .iter_mut()
                                    .find(|p| p.address == peer_addr_str)
                                {
                                    p.status = "Connecting".to_string();
                                    p.speed_bps = 0;
                                    if p.origin.is_empty() {
                                        p.origin = origin_label.to_string();
                                    }
                                } else {
                                    dl.active_peers.push(PeerSourceInfo {
                                        address: peer_addr_str.clone(),
                                        user_name: String::new(),
                                        client_version: String::new(),
                                        origin: origin_label.to_string(),
                                        remote_file_name: String::new(),
                                        available_parts: Vec::new(),
                                        status: "Connecting".to_string(),
                                        speed_bps: 0,
                                        downloaded_bytes: 0,
                                    });
                                }
                            }

                            let mut last_ui_sync = Instant::now();
                            let mut peer_bytes = 0u64;
                            let res = network::download_from_peer_shared(
                                pip,
                                pport,
                                &nick_w,
                                client_port,
                                user_hash,
                                &rt_w.download_rate_limiter,
                                max_dl_kbps,
                                proxy_w.as_ref(),
                                &sh,
                                &cancel_w,
                                |upd, cur_snap| {
                                    peer_bytes += upd.bytes_received_delta;
                                    let has_meta = upd.user_name.is_some()
                                        || upd.client_version.is_some()
                                        || upd.remote_file_name.is_some()
                                        || upd.available_parts.is_some();
                                    let should_sync = has_meta
                                        || ((upd.bytes_received_delta > 0
                                            || upd.queue_rank.is_some())
                                            && last_ui_sync.elapsed() >= Duration::from_millis(120));
                                    if should_sync
                                        && let Ok(mut st) = rt_w.state.lock()
                                        && !cancel_w.load(Ordering::Acquire)
                                        && let Some(dl) = st.downloads.iter_mut().find(|d| {
                                            d.id == download_id && d.status == DownloadStatus::Downloading
                                        })
                                    {
                                        if let Some(p) = dl
                                            .active_peers
                                            .iter_mut()
                                            .find(|p| p.address == peer_addr_str)
                                        {
                                            if let Some(u) = upd.user_name {
                                                p.user_name = u;
                                            }
                                            if let Some(v) = upd.client_version {
                                                p.client_version = v;
                                            }
                                            if let Some(rn) = upd.remote_file_name {
                                                p.remote_file_name = rn;
                                            }
                                            if let Some(parts) = upd.available_parts {
                                                p.available_parts = parts;
                                            }
                                            if let Some(qr) = upd.queue_rank {
                                                p.status = format!("On Queue (QR {qr})");
                                            } else if upd.bytes_received_delta > 0 {
                                                p.status = "Downloading".to_string();
                                            }
                                            if upd.speed_bps > 0 || upd.bytes_received_delta > 0 {
                                                p.speed_bps = upd.speed_bps;
                                            }
                                            p.downloaded_bytes = peer_bytes;
                                        }
                                        if upd.bytes_received_delta > 0 {
                                            dl.status = DownloadStatus::Downloading;
                                            dl.sources_active = dl
                                                .active_peers
                                                .iter()
                                                .filter(|p| p.status == "Downloading")
                                                .count()
                                                as u32;
                                            dl.speed_bps =
                                                dl.active_peers.iter().map(|p| p.speed_bps).sum();
                                            dl.transferred = cur_snap.transferred_bytes;
                                            dl.completed_bytes = cur_snap.bitmap.completed_bytes();
                                            dl.gaps = cur_snap.bitmap.to_emule_gaps();
                                            last_ui_sync = Instant::now();
                                        }
                                    }
                                },
                            );

                            if let Ok(mut st) = rt_w.state.lock()
                                && let Some(dl) =
                                    st.downloads.iter_mut().find(|d| d.id == download_id)
                            {
                                if let Some(p) = dl
                                    .active_peers
                                    .iter_mut()
                                    .find(|p| p.address == peer_addr_str)
                                {
                                    p.speed_bps = 0;
                                    p.downloaded_bytes = peer_bytes;
                                    p.status = match res {
                                        Ok(got) if got > 0 => "Finished".to_string(),
                                        Ok(_) => {
                                            if p.status.starts_with("On Queue")
                                                || p.status.starts_with("Queued")
                                            {
                                                p.status.clone()
                                            } else {
                                                "Idle".to_string()
                                            }
                                        }
                                        Err(_) => "Unreachable".to_string(),
                                    };
                                }
                                dl.sources_active = dl
                                    .active_peers
                                    .iter()
                                    .filter(|p| p.status == "Downloading")
                                    .count() as u32;
                                dl.speed_bps = dl.active_peers.iter().map(|p| p.speed_bps).sum();
                            }
                        }
                    }));
                }

                for h in handles {
                    let _ = h.join();
                }

                // Durable flush after each round
                if let Ok(mut ctx) = shared.lock() {
                    let network::SharedDownloadContext { store, snap, .. } = &mut *ctx;
                    if store.flush_durable(snap).is_ok()
                        && let Ok(mut st) = rt.state.lock()
                        && let Some(dl) = st.downloads.iter_mut().find(|d| d.id == download_id)
                    {
                        dl.transferred = snap.transferred_bytes;
                        dl.completed_bytes = snap.bitmap.completed_bytes();
                        dl.gaps = snap.bitmap.to_emule_gaps();
                        dl.bitmap = Some(snap.bitmap.clone());
                        dl.part_hashes.clone_from(&snap.ed2k_part_hashes);
                    }
                }
            }

            let (after_bytes, ready) = shared
                .lock()
                .map(|c| (c.snap.bitmap.completed_bytes(), c.snap.ready_for_verification()))
                .unwrap_or((file_size, true));
            if ready {
                break;
            }

            let made_progress = after_bytes > before_bytes;
            if made_progress {
                no_progress_streak = 0;
            } else {
                no_progress_streak = no_progress_streak.saturating_add(1);
                if let Ok(mut st) = rt.state.lock()
                    && let Some(dl) = st.downloads.iter_mut().find(|d| d.id == download_id)
                    && dl.status == DownloadStatus::Downloading
                {
                    dl.status = DownloadStatus::Waiting;
                    dl.speed_bps = 0;
                    dl.sources_active = 0;
                }
            }

            let delay = compute_source_reask_delay(made_progress, no_progress_streak);
            if !sleep_interruptible(delay, &cancel, &rt.shutdown) {
                break;
            }
        }

        // Unwrap SharedDownloadContext cleanly (all worker threads have joined)
        let Ok(mutex) = Arc::try_unwrap(shared) else {
            return;
        };
        let Ok(ctx) = mutex.into_inner() else {
            return;
        };
        let mut store = ctx.store;
        let mut snap = ctx.snap;

        if store.is_dirty()
            && let Err(e) = store.flush_durable(&mut snap)
        {
            if let Ok(mut st) = rt.state.lock() {
                if let Some(dl) = st.downloads.iter_mut().find(|d| d.id == download_id) {
                    if let Some(bitmap) = &dl.bitmap {
                        dl.completed_bytes = bitmap.completed_bytes();
                        dl.gaps = bitmap.to_emule_gaps();
                    }
                    dl.status = DownloadStatus::Error(e.to_string());
                    dl.speed_bps = 0;
                    dl.sources_active = 0;
                }
                st.push_log(LogLevel::Error, "RMDF", format!("Failed to flush {file_name}: {e}"));
            }
            return;
        }

        if cancel.load(Ordering::Acquire)
            || rt.shutdown.load(Ordering::Acquire)
            || rt.state.lock().unwrap().downloads.iter().all(|dl| {
                dl.id != download_id || dl.status == DownloadStatus::Paused
            })
        {
            return;
        }

        // 3. Verify MD4 & Atomically Finalize if all bytes downloaded!
        if snap.ready_for_verification() && file_size > 0 {
            let mut all_ok = if snap.bitmap.chunk_count > 1 {
                ed2k::verify_ed2k_hashset(file_size, &file_hash, &snap.ed2k_part_hashes)
            } else {
                true
            };
            if all_ok {
                for c in 0..snap.bitmap.chunk_count {
                    match store.verify_chunk(c, &mut snap) {
                        Ok(true) => {}
                        Ok(false) | Err(_) => all_ok = false,
                    }
                }
            }

            if all_ok
                && let Ok(Some(false)) = store.verify_aich_root(&snap)
            {
                all_ok = false;
                if let Ok(mut st) = rt.state.lock() {
                    st.push_log(
                        LogLevel::Warning,
                        "AICH",
                        format!(
                            "AICH SHA-1 root hash mismatch on {}; refusing to finalize corrupt file.",
                            file_name
                        ),
                    );
                }
            }

            if all_ok {
                match store.finalize(&mut snap, &incoming_dir) {
                    Ok(final_path) => {
                        if let Ok(mut map) = rt.found_sources.lock() {
                            map.remove(&file_hash);
                        }
                        if let Ok(mut st) = rt.state.lock() {
                            if let Some(dl) =
                                st.downloads.iter_mut().find(|d| d.id == download_id)
                            {
                                dl.status = DownloadStatus::Complete;
                                dl.completed_bytes = file_size;
                                dl.transferred = snap.transferred_bytes.max(file_size);
                                dl.speed_bps = 0;
                                dl.sources_active = 0;
                                dl.gaps.clear();
                                dl.bitmap = Some(snap.bitmap.clone());
                                dl.source_met_path = Some(final_path.clone());
                            }
                            st.register_completed_share(&snap, final_path.clone());
                            st.push_log(
                                LogLevel::Success,
                                "Download",
                                format!(
                                    "Completed & MD4-verified {} ({}) -> {}",
                                    file_name,
                                    format_bytes(file_size),
                                    final_path.display()
                                ),
                            );
                        }
                    }
                    Err(e) => {
                        if let Ok(mut st) = rt.state.lock() {
                            st.push_log(
                                LogLevel::Error,
                                "Download",
                                format!("Finalize failed for {file_name}: {e}"),
                            );
                        }
                    }
                }
            } else if let Ok(mut st) = rt.state.lock() {
                if let Some(dl) = st.downloads.iter_mut().find(|d| d.id == download_id) {
                    dl.status = DownloadStatus::Waiting;
                    dl.completed_bytes = snap.bitmap.completed_bytes();
                    dl.gaps = snap.bitmap.to_emule_gaps();
                    dl.bitmap = Some(snap.bitmap.clone());
                }
                st.push_log(
                    LogLevel::Warning,
                    "Download",
                    format!("MD4 verification failed for {file_name}; corrupt chunk reset."),
                );
            }
        } else {
            let is_still_current = rt
                .download_cancels
                .lock()
                .ok()
                .and_then(|m| m.get(&download_id).map(|cur| Arc::ptr_eq(cur, &cancel)))
                .unwrap_or(false);
            if is_still_current
                && let Ok(mut st) = rt.state.lock()
                && let Some(dl) = st.downloads.iter_mut().find(|d| d.id == download_id)
                && dl.status == DownloadStatus::Downloading
            {
                dl.status = if cancel.load(Ordering::Acquire) {
                    DownloadStatus::Paused
                } else {
                    DownloadStatus::Waiting
                };
                dl.speed_bps = 0;
                dl.sources_active = 0;
            }
        }
    });
}

fn start_server_stats_refresh(rt: &Arc<DaemonRuntime>, server_id: Option<u64>) -> RpcResponse {
    let mut st = rt.state.lock().unwrap();
    let targets: Vec<_> = st.servers.iter()
        .filter(|server| server_id.is_none_or(|id| server.id == id))
        .filter(|server| !st.is_server_ip_blocked(server.ip))
        .map(|server| (server.id, server.ip, server.port))
        .collect();
    if targets.is_empty() {
        return RpcResponse::Error { message: "No eligible servers to probe.".to_string() };
    }
    let message = if st.server_stats_in_progress {
        "UDP server status refresh already in progress."
    } else {
        st.server_stats_in_progress = true;
        let runtime = rt.clone();
        if let Err(e) = std::thread::Builder::new().spawn(move || {
            let next = AtomicUsize::new(0);
            let results = std::thread::scope(|scope| {
                (0..targets.len().min(MAX_SERVER_STATS_WORKERS))
                    .filter_map(|_| std::thread::Builder::new().spawn_scoped(scope, || {
                        let mut results = Vec::new();
                        while !runtime.shutdown.load(Ordering::Acquire) {
                            let i = next.fetch_add(1, Ordering::Relaxed);
                            let Some(&(id, ip, port)) = targets.get(i) else {
                                break;
                            };
                            results.push(network::query_server_udp_stats(id, ip, port));
                        }
                        results
                    }).ok())
                    .collect::<Vec<_>>()
                    .into_iter()
                    .filter_map(|worker| worker.join().ok())
                    .flatten()
                    .collect::<Vec<_>>()
            });
            let mut st = runtime.state.lock().unwrap();
            let mut updated = 0;
            for result in results {
                if let Some(server) = st.servers.iter_mut().find(|s| s.id == result.server_id) {
                    if result.reachable {
                        server.ping_ms = result.latency_ms;
                        server.users = result.users.unwrap_or(server.users);
                        server.files = result.files.unwrap_or(server.files);
                        server.max_users = result.max_users.unwrap_or(server.max_users);
                        server.soft_files = result.soft_files.unwrap_or(server.soft_files);
                        server.hard_files = result.hard_files.unwrap_or(server.hard_files);
                        server.low_id_users = result.low_id_users.unwrap_or(server.low_id_users);
                        server.fail_count = 0;
                        updated += 1;
                    } else if server_id.is_some() {
                        server.fail_count = server.fail_count.saturating_add(1);
                    }
                }
            }
            st.server_stats_in_progress = false;
            st.push_log(
                if updated > 0 { LogLevel::Success } else { LogLevel::Warning },
                "Servers",
                format!("UDP status refresh completed: {updated}/{} servers responded.", targets.len()),
            );
        }) {
            st.server_stats_in_progress = false;
            return RpcResponse::Error { message: format!("Failed to start server status refresh: {e}") };
        }
        "Started UDP server status refresh."
    };
    RpcResponse::State {
        message: Some(message.to_owned()),
        is_error: false,
        snapshot: Box::new(st.snapshot()),
    }
}

fn dispatch_request(req: RpcRequest, rt: &Arc<DaemonRuntime>) -> RpcResponse {
    let is_read_only = matches!(
        req,
        RpcRequest::Ping | RpcRequest::GetState | RpcRequest::GetStateIfChanged { .. }
    );
    if !is_read_only
        && let Ok(mut st) = rt.state.lock()
    {
        st.touch();
    }
    let state_lock = &rt.state;
    let shutdown = &rt.shutdown;
    match req {
        RpcRequest::Ping => {
            let uptime = state_lock
                .lock()
                .map(|s| s.started_at.elapsed().as_secs())
                .unwrap_or(0);
            RpcResponse::Pong {
                pid: std::process::id(),
                uptime_secs: uptime,
                version: env!("CARGO_PKG_VERSION").to_string(),
            }
        }
        RpcRequest::GetState => {
            let snap = state_lock.lock().unwrap().snapshot();
            RpcResponse::State {
                message: None,
                is_error: false,
                snapshot: Box::new(snap),
            }
        }
        RpcRequest::GetStateIfChanged { since_rev } => {
            let st = state_lock.lock().unwrap();
            if since_rev != 0 && st.state_rev == since_rev {
                return RpcResponse::Unchanged {
                    state_rev: st.state_rev,
                };
            }
            RpcResponse::State {
                message: None,
                is_error: false,
                snapshot: Box::new(st.snapshot()),
            }
        }
        RpcRequest::ImportPath { path } => {
            let p = PathBuf::from(&path);
            let next_id = state_lock.lock().unwrap().next_id;
            let data = if p.is_dir() {
                emule::import_emule_directory(&p, next_id)
            } else {
                emule::import_single_file(&p, next_id)
            };
            let mut st = state_lock.lock().unwrap();
            let (msg, is_err) = st.apply_imported(data);
            RpcResponse::State {
                message: Some(msg),
                is_error: is_err,
                snapshot: Box::new(st.snapshot()),
            }
        }
        RpcRequest::GenerateDemoEmule => {
            let sample_dir = std::env::temp_dir().join("rmule_demo_emule_profile");
            match emule::generate_sample_emule_dir(&sample_dir) {
                Ok(()) => {
                    let next_id = state_lock.lock().unwrap().next_id;
                    let data = emule::import_emule_directory(&sample_dir, next_id);
                    let mut st = state_lock.lock().unwrap();
                    let (msg, is_err) = st.apply_imported(data);
                    RpcResponse::State {
                        message: Some(msg),
                        is_error: is_err,
                        snapshot: Box::new(st.snapshot()),
                    }
                }
                Err(e) => RpcResponse::Error {
                    message: format!("Failed to generate demo profile: {e}"),
                },
            }
        }
        RpcRequest::AddEd2kLinks { text } => {
            let links = ed2k::parse_ed2k_links_from_text(&text);
            if links.is_empty() {
                let st = state_lock.lock().unwrap();
                return RpcResponse::State {
                    message: Some("No valid ed2k:// link found.".to_string()),
                    is_error: true,
                    snapshot: Box::new(st.snapshot()),
                };
            }
            let (added_files, added_servers, spawn_ids, disk_warn) = {
                let mut st = state_lock.lock().unwrap();
                let add_paused = st.config.add_downloads_paused;
                let default_prio = if st.config.new_downloads_auto_priority {
                    Priority::Auto
                } else {
                    Priority::Normal
                };
                let disk_warn = if !add_paused {
                    check_all_download_volumes(&st.config).err()
                } else {
                    None
                };
                if let Some(ref w) = disk_warn {
                    st.disk_space_warning = Some(w.clone());
                    st.push_log(LogLevel::Error, "DiskGuard", w.clone());
                }

                let mut added_files = 0usize;
                let mut added_servers = 0usize;
                let mut spawn_ids = Vec::new();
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
                            if !st.downloads.iter().any(|d| d.file_hash == hash) {
                                let id = st.alloc_id();
                                let file_type = infer_file_type(&name);
                                let gaps = if size > 0 {
                                    vec![GapRange {
                                        start: 0,
                                        end: size - 1,
                                    }]
                                } else {
                                    Vec::new()
                                };
                                let should_start = !add_paused && disk_warn.is_none();
                                st.downloads.push(DownloadItem {
                                    id,
                                    file_name: name,
                                    part_file_name: Some(format!(
                                        "{}.rmpart",
                                        crate::rmule::model::encode_hex_upper(&hash)
                                    )),
                                    source_met_path: None,
                                    file_hash: hash,
                                    part_hashes,
                                    aich_hash,
                                    file_size: size,
                                    transferred: 0,
                                    completed_bytes: 0,
                                    gaps,
                                    status: if should_start {
                                        DownloadStatus::Downloading
                                    } else {
                                        DownloadStatus::Paused
                                    },
                                    priority: default_prio,
                                    category: 0,
                                    file_type,
                                    speed_bps: 0,
                                    sources_total: 0,
                                    sources_active: 0,
                                    active_peers: Vec::new(),
                                    last_seen_complete: None,
                                    added_timestamp: chrono::Utc::now().timestamp() as u32,
                                    raw_tags: Vec::new(),
                                    bitmap: Some(TransferBitmap::new(size)),
                                    is_native_rmdl: true,
                                });
                                if should_start {
                                    spawn_ids.push(id);
                                }
                                added_files += 1;
                            }
                        }
                        ed2k::Ed2kLink::Server { ip, port } => {
                            if let Ok(ipv4) = ip.parse::<Ipv4Addr>()
                                && !st.servers.iter().any(|s| s.ip == ipv4 && s.port == port)
                            {
                                let id = st.alloc_id();
                                st.servers.push(ServerEntry {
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
                            if !st.server_urls.contains(&url) {
                                st.server_urls.push(url);
                            }
                        }
                    }
                }
                let msg = format!(
                    "Added {added_files} download(s) and {added_servers} server(s) via rmuled."
                );
                st.push_log(LogLevel::Success, "eD2K", msg);
                (added_files, added_servers, spawn_ids, disk_warn)
            };

            for id in spawn_ids {
                spawn_download_worker(rt.clone(), id);
            }

            let st = state_lock.lock().unwrap();
            let (msg, is_err) = if let Some(w) = disk_warn {
                (w, true)
            } else {
                (
                    format!(
                        "Added {added_files} download(s) and {added_servers} server(s) via rmuled."
                    ),
                    false,
                )
            };
            RpcResponse::State {
                message: Some(msg),
                is_error: is_err,
                snapshot: Box::new(st.snapshot()),
            }
        }
        RpcRequest::DownloadAction { id, action } => {
            let mut should_spawn = false;
            let mut deferred_delete: Option<(PathBuf, String, Option<PathBuf>, Arc<Mutex<()>>)> =
                None;
            {
                let mut st = state_lock.lock().unwrap();
                match action {
                    DownloadAction::Resume => {
                        if let Err(warn_msg) = check_all_download_volumes(&st.config) {
                            st.disk_space_warning = Some(warn_msg.clone());
                            st.push_log(LogLevel::Error, "DiskGuard", warn_msg.clone());
                            return RpcResponse::State {
                                message: Some(warn_msg),
                                is_error: true,
                                snapshot: Box::new(st.snapshot()),
                            };
                        }
                        if let Some(d) = st.downloads.iter_mut().find(|d| d.id == id)
                            && d.status != DownloadStatus::Complete
                        {
                            d.status = DownloadStatus::Downloading;
                            should_spawn = true;
                        }
                    }
                    DownloadAction::Pause => {
                        if let Ok(cancels) = rt.download_cancels.lock()
                            && let Some(flag) = cancels.get(&id)
                        {
                            flag.store(true, Ordering::Release);
                        }
                        if let Some(d) = st.downloads.iter_mut().find(|d| d.id == id)
                            && d.status != DownloadStatus::Complete
                        {
                            d.status = DownloadStatus::Paused;
                            d.speed_bps = 0;
                            d.sources_active = 0;
                        }
                    }
                    DownloadAction::CyclePriority => {
                        if let Some(d) = st.downloads.iter_mut().find(|d| d.id == id) {
                            d.priority = d.priority.cycle();
                        }
                    }
                    DownloadAction::SetPriority(prio) => {
                        if let Some(d) = st.downloads.iter_mut().find(|d| d.id == id) {
                            d.priority = prio;
                        }
                    }
                    DownloadAction::Remove => {
                        if let Ok(cancels) = rt.download_cancels.lock()
                            && let Some(flag) = cancels.get(&id)
                        {
                            flag.store(true, Ordering::Release);
                        }
                        let removed_info = st
                            .downloads
                            .iter()
                            .find(|d| d.id == id)
                            .map(|d| (d.file_hash, d.status.clone(), d.source_met_path.clone()));
                        if let Some((h, status, met_path)) = removed_info {
                            if status != DownloadStatus::Complete {
                                if !st.cancelled_hashes.contains(&h) {
                                    st.cancelled_hashes.push(h);
                                }
                                let temp_dir = PathBuf::from(&st.config.temp_dir);
                                let hex = encode_hex_upper(&h);
                                let task_lock = get_download_worker_lock(rt, id);
                                deferred_delete = Some((temp_dir, hex, met_path, task_lock));
                            }
                        }
                        let removed_hash = st
                            .downloads
                            .iter()
                            .find(|d| d.id == id)
                            .map(|d| d.file_hash);
                        st.downloads.retain(|d| d.id != id);
                        if let Some(h) = removed_hash
                            && let Ok(mut map) = rt.found_sources.lock()
                        {
                            map.remove(&h);
                        }
                        if let Ok(mut cancels) = rt.download_cancels.lock() {
                            cancels.remove(&id);
                        }
                        st.persist_state_best_effort();
                    }
                }
            }
            if let Some((temp_dir, hex, met_path, task_lock)) = deferred_delete {
                // Wait for any active download worker for this task to exit before deleting files
                // so a final flush can never resurrect the deleted .rmdl / .rmpart.
                let _guard = task_lock.lock().unwrap();
                let _ = fs::remove_file(temp_dir.join(format!("{hex}.rmdl")));
                let _ = fs::remove_file(temp_dir.join(format!("{hex}.rmdl.tmp")));
                let _ = fs::remove_file(temp_dir.join(format!("{hex}.rmpart")));
                if let Some(p) = met_path
                    && p.extension().and_then(|e| e.to_str()) == Some("rmdl")
                {
                    let _ = fs::remove_file(p);
                }
                if let Ok(mut locks) = rt.download_locks.lock() {
                    locks.remove(&id);
                }
            }
            if should_spawn {
                spawn_download_worker(rt.clone(), id);
            }
            let st = state_lock.lock().unwrap();
            RpcResponse::State {
                message: None,
                is_error: false,
                snapshot: Box::new(st.snapshot()),
            }
        }
        RpcRequest::ClearCompletedDownloads => {
            let mut st = state_lock.lock().unwrap();
            let (cleared, errors) = st.clear_completed_downloads();
            let mut msg = format!("Cleared {cleared} completed download(s) from list.");
            let is_error = !errors.is_empty();
            if is_error {
                msg.push_str(&format!(" Could not remove snapshots: {}", errors.join(", ")));
                st.push_log(LogLevel::Warning, "Transfers", msg.clone());
            } else if cleared > 0 {
                st.push_log(LogLevel::Info, "Transfers", msg.clone());
            }
            RpcResponse::State {
                message: Some(msg),
                is_error,
                snapshot: Box::new(st.snapshot()),
            }
        }
        RpcRequest::DropDownloadSource {
            download_id,
            peer_address,
        } => {
            let mut st = state_lock.lock().unwrap();
            if let Some(d) = st.downloads.iter_mut().find(|d| d.id == download_id) {
                d.active_peers.retain(|p| p.address != peer_address);
                d.sources_active = d
                    .active_peers
                    .iter()
                    .filter(|p| p.status == "Downloading")
                    .count() as u32;
                d.sources_total = d.sources_total.min(d.active_peers.len() as u32);
            }
            RpcResponse::State {
                message: Some(format!("Dropped source {peer_address}.")),
                is_error: false,
                snapshot: Box::new(st.snapshot()),
            }
        }
        RpcRequest::DropUnreachableSources { download_id } => {
            let mut st = state_lock.lock().unwrap();
            let mut dropped = 0usize;
            if let Some(d) = st.downloads.iter_mut().find(|d| d.id == download_id) {
                let before = d.active_peers.len();
                d.active_peers.retain(|p| {
                    !matches!(p.status.as_str(), "Unreachable" | "Idle" | "Finished")
                });
                dropped = before.saturating_sub(d.active_peers.len());
            }
            RpcResponse::State {
                message: Some(format!("Dropped {dropped} unreachable/idle source(s).")),
                is_error: false,
                snapshot: Box::new(st.snapshot()),
            }
        }
        RpcRequest::SetDownloadCategory {
            download_id,
            category,
        } => {
            let mut st = state_lock.lock().unwrap();
            if let Some(d) = st.downloads.iter_mut().find(|d| d.id == download_id) {
                d.category = category;
            }
            RpcResponse::State {
                message: None,
                is_error: false,
                snapshot: Box::new(st.snapshot()),
            }
        }
        RpcRequest::SaveAllRmdl => {
            let mut st = state_lock.lock().unwrap();
            let (msg, is_err) = st.save_all_rmdl();
            RpcResponse::State {
                message: Some(msg),
                is_error: is_err,
                snapshot: Box::new(st.snapshot()),
            }
        }
        RpcRequest::LoadRmdlDir { dir } => {
            let p = PathBuf::from(&dir);
            let (loaded, warnings) = load_rmdl_directory(&p);
            let mut st = state_lock.lock().unwrap();
            let mut existing: HashSet<[u8; 16]> =
                st.downloads.iter().map(|d| d.file_hash).collect();
            let mut added = 0usize;
            for (path, snap) in loaded {
                if existing.insert(snap.ed2k_md4) {
                    let id = st.alloc_id();
                    st.downloads.push(snap.to_download_item(id, Some(path)));
                    added += 1;
                }
            }
            for w in &warnings {
                st.push_log(LogLevel::Warning, "RMDF", w.clone());
            }
            let msg = format!("Loaded {added} native .rmdl task(s) from {}", p.display());
            st.push_log(LogLevel::Success, "RMDF", msg.clone());
            RpcResponse::State {
                message: Some(msg),
                is_error: !warnings.is_empty() && added == 0,
                snapshot: Box::new(st.snapshot()),
            }
        }
        RpcRequest::AddServer { name, ip, port } => {
            let mut st = state_lock.lock().unwrap();
            let id = st.alloc_id();
            let label = if name.trim().is_empty() {
                format!("{ip}:{port}")
            } else {
                name
            };
            st.servers.push(ServerEntry {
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
            let msg = format!("Added eD2K server {label} ({ip}:{port})");
            st.push_log(LogLevel::Success, "Servers", msg.clone());
            RpcResponse::State {
                message: Some(msg),
                is_error: false,
                snapshot: Box::new(st.snapshot()),
            }
        }
        RpcRequest::RemoveServer { id } => {
            let mut st = state_lock.lock().unwrap();
            st.servers.retain(|s| s.id != id);
            st.persist_state_best_effort();
            RpcResponse::State {
                message: None,
                is_error: false,
                snapshot: Box::new(st.snapshot()),
            }
        }
        RpcRequest::ProbeServer { id } => {
            let Some((reachable, message)) = connect_single_server(id, rt) else {
                return RpcResponse::Error {
                    message: format!("Server id {id} not found"),
                };
            };
            let st = state_lock.lock().unwrap();
            RpcResponse::State {
                message: Some(message),
                is_error: !reachable,
                snapshot: Box::new(st.snapshot()),
            }
        }
        RpcRequest::ProbeServerStats { id } => start_server_stats_refresh(rt, Some(id)),
        RpcRequest::RefreshServerStats => start_server_stats_refresh(rt, None),
        RpcRequest::BootstrapKad => {
            let seeds: Vec<KadNode> = {
                let st = state_lock.lock().unwrap();
                st.kad_nodes
                    .iter()
                    .filter(|n| !st.is_peer_ip_blocked(n.ip))
                    .cloned()
                    .collect()
            };
            let res = kad::bootstrap_kad2(&seeds);
            let mut st = state_lock.lock().unwrap();
            st.kad_nodes = res.discovered_nodes;
            if res.live_responders > 0 {
                st.kad_state = ConnectionState::Connected;
                st.push_log(LogLevel::Success, "Kad", res.message.clone());
            } else {
                st.kad_state = ConnectionState::Disconnected;
                st.push_log(LogLevel::Warning, "Kad", res.message.clone());
            }
            RpcResponse::State {
                message: Some(res.message),
                is_error: res.live_responders == 0,
                snapshot: Box::new(st.snapshot()),
            }
        }
        RpcRequest::RestoreDefaultServers => {
            let mut st = state_lock.lock().unwrap();
            let mut existing: HashSet<(Ipv4Addr, u16)> =
                st.servers.iter().map(|s| (s.ip, s.port)).collect();
            let mut added = 0usize;
            for mut srv in defaults::default_servers(1) {
                if existing.insert((srv.ip, srv.port)) {
                    srv.id = st.alloc_id();
                    st.servers.push(srv);
                    added += 1;
                }
            }
            let msg = format!("Restored {added} built-in default eD2K server(s).");
            st.push_log(LogLevel::Success, "Servers", msg.clone());
            RpcResponse::State {
                message: Some(msg),
                is_error: false,
                snapshot: Box::new(st.snapshot()),
            }
        }
        RpcRequest::UpdateFromUrl { url } => {
            let trimmed = url.trim().to_string();
            match network::fetch_http_bytes(&trimmed) {
                Ok(bytes) => {
                    let is_nodes = trimmed.to_ascii_lowercase().contains("nodes.dat");
                    if is_nodes {
                        match emule::nodes_dat::parse_nodes_dat(&bytes) {
                            Ok((ver, nodes)) => {
                                let mut st = state_lock.lock().unwrap();
                                let mut existing: HashSet<[u8; 16]> =
                                    st.kad_nodes.iter().map(|n| n.kad_id).collect();
                                let mut added = 0usize;
                                for n in nodes {
                                    if existing.insert(n.kad_id) {
                                        st.kad_nodes.push(n);
                                        added += 1;
                                    }
                                }
                                let msg = format!(
                                    "Updated Kad routing table from URL (v{ver}): +{added} new node(s)."
                                );
                                st.push_log(LogLevel::Success, "Kad", msg.clone());
                                RpcResponse::State {
                                    message: Some(msg),
                                    is_error: false,
                                    snapshot: Box::new(st.snapshot()),
                                }
                            }
                            Err(e) => RpcResponse::Error {
                                message: format!("Downloaded nodes.dat but failed to parse: {e}"),
                            },
                        }
                    } else {
                        match emule::server_met::parse_server_met(&bytes, 1) {
                            Ok(servers) => {
                                let mut st = state_lock.lock().unwrap();
                                let mut existing: HashSet<(Ipv4Addr, u16)> =
                                    st.servers.iter().map(|s| (s.ip, s.port)).collect();
                                let mut added = 0usize;
                                for mut s in servers {
                                    if existing.insert((s.ip, s.port)) {
                                        s.id = st.alloc_id();
                                        st.servers.push(s);
                                        added += 1;
                                    }
                                }
                                let msg = format!(
                                    "Updated server.met from {trimmed}: +{added} new server(s) ({} total).",
                                    st.servers.len()
                                );
                                st.push_log(LogLevel::Success, "Servers", msg.clone());
                                RpcResponse::State {
                                    message: Some(msg),
                                    is_error: false,
                                    snapshot: Box::new(st.snapshot()),
                                }
                            }
                            Err(e) => RpcResponse::Error {
                                message: format!("Downloaded server.met but failed to parse: {e}"),
                            },
                        }
                    }
                }
                Err(e) => RpcResponse::Error {
                    message: format!("HTTP fetch failed for {trimmed}: {e}"),
                },
            }
        }
        RpcRequest::ToggleConnectAll { preferred_server_id } => {
            let should_disconnect = {
                let st = state_lock.lock().unwrap();
                st.ed2k_state != ConnectionState::Disconnected
                    || st.kad_state != ConnectionState::Disconnected
            };
            if should_disconnect {
                rt.session_gen.fetch_add(1, Ordering::AcqRel);
                if let Ok(mut tx) = rt.server_tx.lock() {
                    *tx = None;
                }
                let mut st = state_lock.lock().unwrap();
                st.ed2k_state = ConnectionState::Disconnected;
                st.kad_state = ConnectionState::Disconnected;
                st.connected_server_id = None;
                st.client_id_label = "Not connected".to_string();
                for s in &mut st.servers {
                    s.connected = false;
                }
                st.push_log(LogLevel::Info, "Network", "Disconnected from eD2K and Kad.");
                return RpcResponse::State {
                    message: Some("Disconnected from networks.".to_string()),
                    is_error: false,
                    snapshot: Box::new(st.snapshot()),
                };
            }

            let (should_bootstrap_kad, kad_seeds, candidates): (bool, Vec<KadNode>, Vec<u64>) = {
                let mut st = state_lock.lock().unwrap();
                if st.config.connect_ed2k && !st.servers.is_empty() {
                    st.ed2k_state = ConnectionState::Connecting;
                }
                if st.config.connect_kad {
                    st.kad_state = ConnectionState::Connecting;
                }
                let list = if st.config.connect_ed2k {
                    let mut list = Vec::new();
                    if let Some(pid) = preferred_server_id
                        && st.servers.iter().any(|s| s.id == pid)
                    {
                        list.push(pid);
                    }
                    let mut rest: Vec<(u64, u32, bool, u32)> = st
                        .servers
                        .iter()
                        .filter(|s| {
                            Some(s.id) != preferred_server_id
                                && (!st.config.auto_connect_static_only || s.is_static)
                        })
                        .map(|s| (s.id, s.fail_count, s.is_static, s.users))
                        .collect();
                    rest.sort_by(|a, b| {
                        a.1.cmp(&b.1)
                            .then_with(|| b.2.cmp(&a.2))
                            .then_with(|| b.3.cmp(&a.3))
                    });
                    for (sid, _, _, _) in rest {
                        list.push(sid);
                    }
                    list.truncate(5);
                    list
                } else {
                    Vec::new()
                };
                (st.config.connect_kad, st.kad_nodes.clone(), list)
            };

            // Kick off real Kademlia2 UDP bootstrap in parallel when connect_kad is enabled
            if should_bootstrap_kad {
                let rt_kad = rt.clone();
                std::thread::spawn(move || {
                    let res = kad::bootstrap_kad2(&kad_seeds);
                    if let Ok(mut st) = rt_kad.state.lock() {
                        st.kad_nodes = res.discovered_nodes;
                        if res.live_responders > 0 {
                            st.kad_state = ConnectionState::Connected;
                            st.push_log(LogLevel::Success, "Kad", res.message);
                        } else {
                            st.kad_state = ConnectionState::Disconnected;
                            st.push_log(LogLevel::Warning, "Kad", res.message);
                        }
                    }
                });
            }

            if candidates.is_empty() {
                let st = state_lock.lock().unwrap();
                return RpcResponse::State {
                    message: Some(
                        "No eD2K servers configured yet. Add one in Networks or import from aMule/eMule."
                            .to_string(),
                    ),
                    is_error: true,
                    snapshot: Box::new(st.snapshot()),
                };
            }

            let mut last_msg = "Failed to connect to any eD2K server.".to_string();
            for sid in candidates {
                if let Some((reachable, msg)) = connect_single_server(sid, rt) {
                    last_msg = msg;
                    if reachable {
                        let st = state_lock.lock().unwrap();
                        return RpcResponse::State {
                            message: Some(last_msg),
                            is_error: false,
                            snapshot: Box::new(st.snapshot()),
                        };
                    }
                }
            }
            let st = state_lock.lock().unwrap();
            RpcResponse::State {
                message: Some(last_msg),
                is_error: true,
                snapshot: Box::new(st.snapshot()),
            }
        }
        RpcRequest::AddLocalSharedFile { path } => {
            let p = Path::new(&path);
            match ed2k::compute_ed2k_hash_file(p) {
                Ok((root_hash, part_hashes, size)) => {
                    let file_name = p
                        .file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_else(|| "shared_file".to_string());
                    let file_type = infer_file_type(&file_name);
                    let mut st = state_lock.lock().unwrap();
                    let id = st.alloc_id();
                    st.shared_files.push(SharedFile {
                        id,
                        file_name: file_name.clone(),
                        file_path: Some(p.to_path_buf()),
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
                    let msg = format!(
                        "Computed eD2K MD4 hash for {file_name} ({})",
                        format_bytes(size)
                    );
                    st.push_log(LogLevel::Success, "Hasher", msg.clone());
                    RpcResponse::State {
                        message: Some(msg),
                        is_error: false,
                        snapshot: Box::new(st.snapshot()),
                    }
                }
                Err(e) => RpcResponse::Error {
                    message: format!("Failed hashing {}: {e}", p.display()),
                },
            }
        }
        RpcRequest::RemoveSharedFile { id } => {
            let mut st = state_lock.lock().unwrap();
            st.shared_files.retain(|f| f.id != id);
            st.persist_state_best_effort();
            RpcResponse::State {
                message: None,
                is_error: false,
                snapshot: Box::new(st.snapshot()),
            }
        }
        RpcRequest::StartSearch {
            query,
            scope,
            file_type,
        } => {
            let trimmed = query.trim().to_string();
            if trimmed.is_empty() && scope != SearchScope::LocalLibrary {
                let st = state_lock.lock().unwrap();
                return RpcResponse::State {
                    message: Some("Enter a search keyword first.".to_string()),
                    is_error: true,
                    snapshot: Box::new(st.snapshot()),
                };
            }

            let (search_id, evicted_ids) = {
                let mut st = state_lock.lock().unwrap();
                let sid = st.alloc_id();
                st.searches.push(SearchSession {
                    id: sid,
                    query: if trimmed.is_empty() {
                        "*".to_string()
                    } else {
                        trimmed.clone()
                    },
                    scope,
                    file_type: file_type.clone(),
                    progress: if scope == SearchScope::LocalLibrary {
                        100
                    } else {
                        5
                    },
                    in_progress: scope != SearchScope::LocalLibrary,
                    status_text: format!("Starting {} search...", scope.label()),
                    results: Vec::new(),
                });
                let evicted = prune_search_sessions(&mut st.searches, MAX_SEARCH_SESSIONS);
                (sid, evicted)
            };
            if !evicted_ids.is_empty()
                && let Ok(mut cancels) = rt.search_cancels.lock()
            {
                for eid in evicted_ids {
                    if let Some(flag) = cancels.remove(&eid) {
                        flag.store(true, Ordering::Release);
                    }
                }
            }

            match scope {
                SearchScope::LocalLibrary => {
                    let mut st = state_lock.lock().unwrap();
                    let q_lower = trimmed.to_ascii_lowercase();
                    let mut matches = Vec::new();
                    for sf in &st.shared_files {
                        if (q_lower.is_empty()
                            || sf.file_name.to_ascii_lowercase().contains(&q_lower))
                            && (file_type == "All"
                                || sf.file_type.eq_ignore_ascii_case(&file_type))
                        {
                            matches.push(SearchResult {
                                file_name: sf.file_name.clone(),
                                file_size: sf.file_size,
                                file_hash: sf.file_hash,
                                file_type: sf.file_type.clone(),
                                sources: sf.requests.max(1),
                                complete_sources: sf.accepted_requests.max(1),
                                origin: "Local Shared".to_string(),
                            });
                        }
                    }
                    for dl in &st.downloads {
                        if (q_lower.is_empty()
                            || dl.file_name.to_ascii_lowercase().contains(&q_lower))
                            && (file_type == "All"
                                || dl.file_type.eq_ignore_ascii_case(&file_type))
                        {
                            matches.push(SearchResult {
                                file_name: dl.file_name.clone(),
                                file_size: dl.file_size,
                                file_hash: dl.file_hash,
                                file_type: dl.file_type.clone(),
                                sources: dl.sources_total.max(1),
                                complete_sources: dl.sources_active,
                                origin: "Local Queue".to_string(),
                            });
                        }
                    }
                    if let Some(sess) = st.searches.iter_mut().find(|s| s.id == search_id) {
                        merge_search_results(sess, matches);
                        sess.progress = 100;
                        sess.in_progress = false;
                        sess.status_text =
                            format!("Local library: {} match(es).", sess.results.len());
                    }
                    RpcResponse::State {
                        message: None,
                        is_error: false,
                        snapshot: Box::new(st.snapshot()),
                    }
                }
                SearchScope::LocalServer => {
                    let cancel = Arc::new(AtomicBool::new(false));
                    rt.search_cancels.lock().unwrap().insert(search_id, cancel.clone());
                    let packet = network::build_tcp_search_packet(&trimmed, &file_type);
                    queue_local_search(rt, LocalSearchJob { id: search_id, packet, cancel });
                    let st = state_lock.lock().unwrap();
                    RpcResponse::State {
                        message: Some(format!("Started Local Server search for \"{trimmed}\"")),
                        is_error: false,
                        snapshot: Box::new(st.snapshot()),
                    }
                }
                SearchScope::Kad => {
                    let (kad_connected, seeds) = {
                        let st = state_lock.lock().unwrap();
                        (st.kad_state == ConnectionState::Connected, st.kad_nodes.clone())
                    };
                    if !kad_connected || seeds.is_empty() {
                        let mut st = state_lock.lock().unwrap();
                        let msg = format!(
                            "Kad is disconnected ({} node(s)). Click Connect or Bootstrap Kad2 in Networks -> Kad Nodes first.",
                            seeds.len()
                        );
                        if let Some(sess) = st.searches.iter_mut().find(|s| s.id == search_id) {
                            sess.progress = 100;
                            sess.in_progress = false;
                            sess.status_text = msg.clone();
                        }
                        st.push_log(LogLevel::Warning, "Kad", msg.clone());
                        return RpcResponse::State {
                            message: Some(msg),
                            is_error: true,
                            snapshot: Box::new(st.snapshot()),
                        };
                    }

                    let cancel = Arc::new(AtomicBool::new(false));
                    if let Ok(mut map) = rt.search_cancels.lock() {
                        map.insert(search_id, cancel.clone());
                    }
                    let rt_bg = rt.clone();
                    let q_bg = trimmed.clone();
                    let ft_bg = file_type.clone();
                    std::thread::spawn(move || {
                        kad::run_kad2_keyword_search(
                            &seeds,
                            &q_bg,
                            &ft_bg,
                            &cancel,
                            |pct, status, batch| {
                                if let Ok(mut st) = rt_bg.state.lock()
                                    && let Some(sess) =
                                        st.searches.iter_mut().find(|s| s.id == search_id)
                                {
                                    if !batch.is_empty() {
                                        merge_search_results(sess, batch);
                                    }
                                    sess.progress = pct;
                                    sess.in_progress = pct < 100;
                                    sess.status_text =
                                        format!("{status} ({} result(s))", sess.results.len());
                                }
                            },
                        );
                    });
                    let st = state_lock.lock().unwrap();
                    RpcResponse::State {
                        message: Some(format!("Started Kad2 DHT search for \"{trimmed}\"")),
                        is_error: false,
                        snapshot: Box::new(st.snapshot()),
                    }
                }
                SearchScope::GlobalServers => {
                    let (ed2k_connected, servers) = {
                        let st = state_lock.lock().unwrap();
                        (
                            st.config.connect_ed2k && st.ed2k_state == ConnectionState::Connected,
                            st.servers
                                .iter()
                                .filter(|s| !st.is_server_ip_blocked(s.ip))
                                .map(|s| (s.name.clone(), s.ip, s.port, s.udp_flags))
                                .collect::<Vec<_>>(),
                        )
                    };
                    if !ed2k_connected {
                        let mut st = state_lock.lock().unwrap();
                        let msg = "eD2K is disconnected. Click Connect first before running a Global Servers search.".to_string();
                        if let Some(sess) = st.searches.iter_mut().find(|s| s.id == search_id) {
                            sess.progress = 100;
                            sess.in_progress = false;
                            sess.status_text = msg.clone();
                        }
                        st.push_log(LogLevel::Warning, "Search", msg.clone());
                        return RpcResponse::State {
                            message: Some(msg),
                            is_error: true,
                            snapshot: Box::new(st.snapshot()),
                        };
                    }
                    let cancel = Arc::new(AtomicBool::new(false));
                    if let Ok(mut map) = rt.search_cancels.lock() {
                        map.insert(search_id, cancel.clone());
                    }
                    let rt_bg = rt.clone();
                    let q_bg = trimmed.clone();
                    let ft_bg = file_type.clone();
                    std::thread::spawn(move || {
                        network::run_udp_global_search(
                            &servers,
                            &q_bg,
                            &ft_bg,
                            &cancel,
                            |pct, status, batch| {
                                if let Ok(mut st) = rt_bg.state.lock()
                                    && let Some(sess) =
                                        st.searches.iter_mut().find(|s| s.id == search_id)
                                {
                                    if !batch.is_empty() {
                                        merge_search_results(sess, batch);
                                    }
                                    sess.progress = pct;
                                    sess.in_progress = pct < 100;
                                    sess.status_text =
                                        format!("{status} ({} result(s))", sess.results.len());
                                }
                            },
                        );
                    });
                    let st = state_lock.lock().unwrap();
                    RpcResponse::State {
                        message: Some(format!(
                            "Started {} search for \"{trimmed}\"",
                            scope.label()
                        )),
                        is_error: false,
                        snapshot: Box::new(st.snapshot()),
                    }
                }
            }
        }
        RpcRequest::StopSearch { search_id } => {
            if let Ok(map) = rt.search_cancels.lock()
                && let Some(flag) = map.get(&search_id)
            {
                flag.store(true, Ordering::Release);
            }
            let mut st = state_lock.lock().unwrap();
            if let Some(sess) = st.searches.iter_mut().find(|s| s.id == search_id) {
                sess.in_progress = false;
                sess.progress = 100;
                sess.status_text = format!("Stopped ({} result(s)).", sess.results.len());
            }
            RpcResponse::State {
                message: None,
                is_error: false,
                snapshot: Box::new(st.snapshot()),
            }
        }
        RpcRequest::CloseSearch { search_id } => {
            if let Ok(mut map) = rt.search_cancels.lock()
                && let Some(flag) = map.remove(&search_id)
            {
                flag.store(true, Ordering::Release);
            }
            let mut st = state_lock.lock().unwrap();
            st.searches.retain(|s| s.id != search_id);
            RpcResponse::State {
                message: None,
                is_error: false,
                snapshot: Box::new(st.snapshot()),
            }
        }
        RpcRequest::CloseAllSearches => {
            if let Ok(mut map) = rt.search_cancels.lock() {
                for flag in map.values() {
                    flag.store(true, Ordering::Release);
                }
                map.clear();
            }
            let mut st = state_lock.lock().unwrap();
            st.searches.clear();
            RpcResponse::State {
                message: None,
                is_error: false,
                snapshot: Box::new(st.snapshot()),
            }
        }
        RpcRequest::StartDownloadFromSearch {
            file_name,
            file_size,
            file_hash,
            file_type,
            sources,
        } => {
            {
                let mut st = state_lock.lock().unwrap();
                if let Err(warn_msg) = check_all_download_volumes(&st.config) {
                    st.disk_space_warning = Some(warn_msg.clone());
                    st.push_log(LogLevel::Error, "DiskGuard", warn_msg.clone());
                    return RpcResponse::State {
                        message: Some(warn_msg),
                        is_error: true,
                        snapshot: Box::new(st.snapshot()),
                    };
                }
            }
            let (dl_id, already_existed, start_paused) = {
                let mut st = state_lock.lock().unwrap();
                let add_paused = st.config.add_downloads_paused;
                let default_prio = if st.config.new_downloads_auto_priority {
                    Priority::Auto
                } else {
                    Priority::Normal
                };
                if let Some(existing) = st.downloads.iter_mut().find(|d| d.file_hash == file_hash) {
                    if existing.status != DownloadStatus::Complete {
                        existing.status = DownloadStatus::Downloading;
                    }
                    (existing.id, true, false)
                } else {
                    let id = st.alloc_id();
                    let gaps = if file_size > 0 {
                        vec![GapRange {
                            start: 0,
                            end: file_size - 1,
                        }]
                    } else {
                        Vec::new()
                    };
                    st.downloads.push(DownloadItem {
                        id,
                        file_name: file_name.clone(),
                        part_file_name: Some(format!("{}.rmpart", encode_hex_upper(&file_hash))),
                        source_met_path: None,
                        file_hash,
                        part_hashes: Vec::new(),
                        aich_hash: None,
                        file_size,
                        transferred: 0,
                        completed_bytes: 0,
                        gaps,
                        status: if add_paused {
                            DownloadStatus::Paused
                        } else {
                            DownloadStatus::Downloading
                        },
                        priority: default_prio,
                        category: 0,
                        file_type: if file_type.is_empty() {
                            infer_file_type(&file_name)
                        } else {
                            file_type
                        },
                        speed_bps: 0,
                        sources_total: sources,
                        sources_active: 0,
                        active_peers: Vec::new(),
                        last_seen_complete: None,
                        added_timestamp: chrono::Utc::now().timestamp() as u32,
                        raw_tags: Vec::new(),
                        bitmap: Some(TransferBitmap::new(file_size)),
                        is_native_rmdl: true,
                    });
                    st.push_log(
                        LogLevel::Info,
                        "Download",
                        format!(
                            "Queued {} ({}){}",
                            file_name,
                            format_bytes(file_size),
                            if add_paused {
                                " in paused mode."
                            } else {
                                " — querying eD2K sources..."
                            }
                        ),
                    );
                    (id, false, add_paused)
                }
            };

            if !start_paused {
                spawn_download_worker(rt.clone(), dl_id);
            }

            let st = state_lock.lock().unwrap();
            let msg = if already_existed {
                format!("Resumed download for {file_name}.")
            } else {
                format!("Started downloading {file_name} ({})...", format_bytes(file_size))
            };
            RpcResponse::State {
                message: Some(msg),
                is_error: false,
                snapshot: Box::new(st.snapshot()),
            }
        }
        RpcRequest::AddFriend { name, ip, port } => {
            let mut st = state_lock.lock().unwrap();
            let already = st
                .friends
                .iter()
                .any(|f| f.last_ip == Some(ip) && f.last_port == port);
            let msg = if already {
                format!("Peer {ip}:{port} is already in Friends.")
            } else {
                let fid = st.alloc_id();
                let mut hash = [0u8; 16];
                let ip_bytes = ip.octets();
                hash[0..4].copy_from_slice(&ip_bytes);
                hash[4..6].copy_from_slice(&port.to_le_bytes());
                let now = chrono::Utc::now().timestamp() as u32;
                let display = if name.trim().is_empty() {
                    format!("Peer {ip}:{port}")
                } else {
                    name.trim().to_string()
                };
                st.friends.push(FriendEntry {
                    id: fid,
                    name: display.clone(),
                    user_hash: hash,
                    last_ip: Some(ip),
                    last_port: port,
                    last_seen: now,
                    last_chatted: 0,
                    has_friend_slot: false,
                    messages: Vec::new(),
                });
                st.push_log(
                    LogLevel::Success,
                    "Friends",
                    format!("Added peer {display} ({ip}:{port}) to Friends."),
                );
                format!("Added {display} to Friends.")
            };
            st.persist_state_best_effort();
            RpcResponse::State {
                message: Some(msg),
                is_error: false,
                snapshot: Box::new(st.snapshot()),
            }
        }
        RpcRequest::ToggleFriendSlot { id } => {
            let mut st = state_lock.lock().unwrap();
            if let Some(f) = st.friends.iter_mut().find(|x| x.id == id) {
                f.has_friend_slot = !f.has_friend_slot;
            }
            RpcResponse::State {
                message: None,
                is_error: false,
                snapshot: Box::new(st.snapshot()),
            }
        }
        RpcRequest::SendFriendMessage { id, text } => {
            let mut st = state_lock.lock().unwrap();
            let ts = chrono::Local::now().format("%H:%M:%S").to_string();
            if let Some(f) = st.friends.iter_mut().find(|x| x.id == id) {
                f.messages.push(ChatMessage {
                    from_self: true,
                    timestamp: ts,
                    text,
                });
                f.last_chatted = chrono::Utc::now().timestamp() as u32;
            }
            RpcResponse::State {
                message: None,
                is_error: false,
                snapshot: Box::new(st.snapshot()),
            }
        }
        RpcRequest::UpdateConfig { config } => {
            let mut st = state_lock.lock().unwrap();
            if let Err(err) = st.persist_config(&config) {
                return RpcResponse::Error {
                    message: format!("Could not save rmule.toml: {err}"),
                };
            }
            st.config = config;
            st.push_log(
                LogLevel::Success,
                "Config",
                "Updated & persisted rmule.toml in rmuled.",
            );
            RpcResponse::State {
                message: Some("rMule preferences saved to rmule.toml.".to_string()),
                is_error: false,
                snapshot: Box::new(st.snapshot()),
            }
        }
        RpcRequest::Shutdown => {
            shutdown.store(true, Ordering::Release);
            RpcResponse::Ack {
                message: "rmuled shutting down cleanly (flushing .rmdl snapshots).".to_string(),
            }
        }
    }
}
