//! NDJSON (Newline-Delimited JSON) RPC protocol shared between `rmuled` and `rmule`.

use crate::rmule::model::{
    AichHashSetEntry, ClientCredit, ClientIdentity, ConnectionState, DownloadCategory,
    DownloadItem, FriendEntry, ImportReport, IpFilterRule, KadNode, LogEntry, Priority,
    RMuleConfig, SearchScope, SearchSession, ServerEntry, SharedFile, StatSample, UploadSession,
};
use serde::{Deserialize, Serialize};
use std::net::Ipv4Addr;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DownloadAction {
    Resume,
    Pause,
    CyclePriority,
    SetPriority(Priority),
    Remove,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DaemonSnapshot {
    pub pid: u32,
    pub uptime_secs: u64,
    #[serde(default)]
    pub state_rev: u64,
    pub config: RMuleConfig,
    pub identity: Option<ClientIdentity>,
    pub categories: Vec<DownloadCategory>,
    pub servers: Vec<ServerEntry>,
    pub downloads: Vec<DownloadItem>,
    #[serde(default)]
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
    #[serde(default)]
    pub stat_history: Vec<StatSample>,
    #[serde(default)]
    pub disk_space_warning: Option<String>,
    #[serde(default)]
    pub temp_free_bytes: Option<u64>,
    pub last_import_report: Option<ImportReport>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RpcEnvelope {
    pub token: Option<String>,
    pub request: RpcRequest,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum RpcRequest {
    Ping,
    GetState,
    GetStateIfChanged { since_rev: u64 },
    ImportPath { path: String },
    #[serde(rename = "generate_demo_amule")]
    GenerateDemoEmule,
    AddEd2kLinks { text: String },
    DownloadAction { id: u64, action: DownloadAction },
    ClearCompletedDownloads,
    DropDownloadSource { download_id: u64, peer_address: String },
    DropUnreachableSources { download_id: u64 },
    SetDownloadCategory { download_id: u64, category: u32 },
    SaveAllRmdl,
    LoadRmdlDir { dir: String },
    AddServer { name: String, ip: Ipv4Addr, port: u16 },
    RemoveServer { id: u64 },
    ProbeServer { id: u64 },
    ProbeServerStats { id: u64 },
    RefreshServerStats,
    BootstrapKad,
    RestoreDefaultServers,
    UpdateFromUrl { url: String },
    ToggleConnectAll { preferred_server_id: Option<u64> },
    AddLocalSharedFile { path: String },
    RemoveSharedFile { id: u64 },
    StartSearch {
        query: String,
        scope: SearchScope,
        file_type: String,
    },
    StopSearch { search_id: u64 },
    CloseSearch { search_id: u64 },
    CloseAllSearches,
    StartDownloadFromSearch {
        file_name: String,
        file_size: u64,
        file_hash: [u8; 16],
        file_type: String,
        sources: u32,
    },
    AddFriend {
        name: String,
        ip: Ipv4Addr,
        port: u16,
    },
    ToggleFriendSlot { id: u64 },
    SendFriendMessage { id: u64, text: String },
    UpdateConfig { config: Box<RMuleConfig> },
    Shutdown,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum RpcResponse {
    Pong {
        pid: u32,
        uptime_secs: u64,
        version: String,
    },
    State {
        message: Option<String>,
        is_error: bool,
        snapshot: Box<DaemonSnapshot>,
    },
    Unchanged {
        state_rev: u64,
    },
    Ack {
        message: String,
    },
    Error {
        message: String,
    },
}
