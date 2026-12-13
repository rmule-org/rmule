use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::path::PathBuf;

/// Standard eD2K chunk size: 9,728,000 bytes (9.28 MiB = 9500 KiB).
pub const ED2K_CHUNK_SIZE: u64 = 9_728_000;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum DownloadStatus {
    Downloading,
    Waiting,
    Paused,
    Stopped,
    Completing,
    Complete,
    Error(String),
}

impl DownloadStatus {
    pub fn label(&self) -> String {
        match self {
            DownloadStatus::Downloading => "Downloading".to_string(),
            DownloadStatus::Waiting => "Waiting".to_string(),
            DownloadStatus::Paused => "Paused".to_string(),
            DownloadStatus::Stopped => "Stopped".to_string(),
            DownloadStatus::Completing => "Completing".to_string(),
            DownloadStatus::Complete => "Complete".to_string(),
            DownloadStatus::Error(e) => format!("Error: {e}"),
        }
    }

    pub fn from_part_status(code: u32) -> Self {
        match code {
            0 => DownloadStatus::Waiting,
            1 => DownloadStatus::Paused,
            2 => DownloadStatus::Stopped,
            4 => DownloadStatus::Completing,
            5 => DownloadStatus::Complete,
            _ => DownloadStatus::Waiting,
        }
    }

    pub fn to_part_status(&self) -> u32 {
        match self {
            DownloadStatus::Downloading | DownloadStatus::Waiting => 0,
            DownloadStatus::Paused => 1,
            DownloadStatus::Stopped => 2,
            DownloadStatus::Completing => 4,
            DownloadStatus::Complete => 5,
            DownloadStatus::Error(_) => 1,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Priority {
    Auto,
    Low,
    Normal,
    High,
    Release,
}

impl Priority {
    pub fn label(self) -> &'static str {
        match self {
            Priority::Auto => "Auto",
            Priority::Low => "Low",
            Priority::Normal => "Normal",
            Priority::High => "High",
            Priority::Release => "Release",
        }
    }

    pub fn from_ed2k_dl(val: u32) -> Self {
        match val {
            0 => Priority::Low,
            1 => Priority::Normal,
            2 => Priority::High,
            5 => Priority::Auto,
            _ => Priority::Normal,
        }
    }

    pub fn from_ed2k_ul(val: u32) -> Self {
        match val {
            0 => Priority::Low,
            1 => Priority::Normal,
            2 => Priority::High,
            3 => Priority::Release,
            4 => Priority::Low,
            5 => Priority::Auto,
            _ => Priority::Auto,
        }
    }

    pub fn from_server_pref(val: u32) -> Self {
        match val {
            1 => Priority::High,
            2 => Priority::Low,
            _ => Priority::Normal,
        }
    }

    pub fn to_server_pref(self) -> u32 {
        match self {
            Priority::High | Priority::Release => 1,
            Priority::Low => 2,
            Priority::Normal | Priority::Auto => 0,
        }
    }

    pub fn to_ed2k_dl(self) -> u32 {
        match self {
            Priority::Low => 0,
            Priority::Normal => 1,
            Priority::High | Priority::Release => 2,
            Priority::Auto => 5,
        }
    }

    pub fn cycle(self) -> Self {
        match self {
            Priority::Auto => Priority::Low,
            Priority::Low => Priority::Normal,
            Priority::Normal => Priority::High,
            Priority::High => Priority::Release,
            Priority::Release => Priority::Auto,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GapRange {
    pub start: u64,
    pub end: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChunkState {
    Complete,
    Partial,
    Missing,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerSourceInfo {
    pub address: String,
    #[serde(default)]
    pub user_name: String,
    #[serde(default)]
    pub client_version: String,
    #[serde(default)]
    pub origin: String,
    #[serde(default)]
    pub remote_file_name: String,
    #[serde(default)]
    pub available_parts: Vec<bool>,
    pub status: String,
    pub speed_bps: u64,
    pub downloaded_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UploadSession {
    pub peer_address: String,
    pub file_name: String,
    pub transferred_bytes: u64,
    pub speed_bps: u64,
    pub status: String,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct StatSample {
    pub dl_bps: u64,
    pub ul_bps: u64,
    pub active_peers: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DownloadItem {
    pub id: u64,
    pub file_name: String,
    pub part_file_name: Option<String>,
    pub source_met_path: Option<PathBuf>,
    pub file_hash: [u8; 16],
    pub part_hashes: Vec<[u8; 16]>,
    pub aich_hash: Option<String>,
    pub file_size: u64,
    pub transferred: u64,
    pub completed_bytes: u64,
    pub gaps: Vec<GapRange>,
    pub status: DownloadStatus,
    pub priority: Priority,
    pub category: u32,
    pub file_type: String,
    pub speed_bps: u64,
    pub sources_total: u32,
    pub sources_active: u32,
    #[serde(default)]
    pub active_peers: Vec<PeerSourceInfo>,
    pub last_seen_complete: Option<u32>,
    pub added_timestamp: u32,
    pub raw_tags: Vec<(String, String)>,
    pub bitmap: Option<crate::rmule::storage::bitmap::TransferBitmap>,
    pub is_native_rmdl: bool,
}

impl DownloadItem {
    pub fn hash_hex(&self) -> String {
        encode_hex_upper(&self.file_hash)
    }

    pub fn progress(&self) -> f32 {
        if self.file_size == 0 {
            return 0.0;
        }
        (self.completed_bytes.min(self.file_size) as f64 / self.file_size as f64) as f32
    }

    pub fn chunk_count(&self) -> usize {
        if self.file_size == 0 {
            return 1;
        }
        self.file_size.div_ceil(ED2K_CHUNK_SIZE) as usize
    }

    /// Computes per-chunk (9.28 MiB) completion status from the gap list.
    pub fn chunk_states(&self) -> Vec<ChunkState> {
        let count = self.chunk_count();
        let mut states = Vec::with_capacity(count);
        for i in 0..count {
            let chunk_start = i as u64 * ED2K_CHUNK_SIZE;
            let chunk_end = ((i as u64 + 1) * ED2K_CHUNK_SIZE).min(self.file_size);
            let chunk_len = chunk_end.saturating_sub(chunk_start);
            if chunk_len == 0 {
                states.push(ChunkState::Complete);
                continue;
            }
            let mut missing_bytes = 0u64;
            for gap in &self.gaps {
                let gap_end = if gap.end >= self.file_size {
                    self.file_size
                } else {
                    gap.end.saturating_add(1).min(self.file_size)
                };
                let overlap_start = chunk_start.max(gap.start);
                let overlap_end = chunk_end.min(gap_end);
                if overlap_end > overlap_start {
                    missing_bytes = missing_bytes.saturating_add(overlap_end - overlap_start);
                }
            }
            if missing_bytes == 0 {
                states.push(ChunkState::Complete);
            } else if missing_bytes >= chunk_len {
                states.push(ChunkState::Missing);
            } else {
                states.push(ChunkState::Partial);
            }
        }
        states
    }

    /// Returns RMDF 4-state chunks (Verified / Unverified / Partial / Missing),
    /// deriving from the compact bitmap when present or falling back to gaps.
    pub fn rmdf_chunk_states(&self) -> Vec<crate::rmule::storage::bitmap::RmdfChunkState> {
        if let Some(ref bm) = self.bitmap {
            return bm.all_chunk_states();
        }
        self.chunk_states()
            .into_iter()
            .map(|c| match c {
                ChunkState::Complete => crate::rmule::storage::bitmap::RmdfChunkState::Unverified,
                ChunkState::Partial => crate::rmule::storage::bitmap::RmdfChunkState::Partial,
                ChunkState::Missing => crate::rmule::storage::bitmap::RmdfChunkState::Missing,
            })
            .collect()
    }

    pub fn ed2k_link(&self) -> String {
        crate::rmule::ed2k::format_file_link(
            &self.file_name,
            self.file_size,
            &self.file_hash,
            self.aich_hash.as_deref(),
        )
    }

    /// Formats a standard aMule/eMule Magnet URI (`magnet:?xt=urn:ed2k:...&xl=...&dn=...`).
    pub fn magnet_uri(&self) -> String {
        let mut uri = format!(
            "magnet:?dn={}&xl={}&xt=urn:ed2k:{}",
            urlencoding::encode(&self.file_name),
            self.file_size,
            self.hash_hex()
        );
        if let Some(ref aich) = self.aich_hash
            && !aich.trim().is_empty()
        {
            uri.push_str("&xt=urn:aich:");
            uri.push_str(aich.trim());
        }
        uri
    }

    pub fn recompute_completed_from_gaps(&mut self) {
        if self.file_size == 0 {
            self.completed_bytes = 0;
            return;
        }
        if self.gaps.is_empty() {
            if self.transferred > 0 {
                self.completed_bytes = self.transferred.min(self.file_size);
            } else {
                self.completed_bytes = self.file_size;
            }
            return;
        }
        let mut sorted: Vec<(u64, u64)> = self
            .gaps
            .iter()
            .filter_map(|g| {
                let s = g.start.min(self.file_size);
                let e = g.end.min(self.file_size);
                if e > s { Some((s, e)) } else { None }
            })
            .collect();
        sorted.sort_by_key(|&(s, _)| s);
        let mut missing = 0u64;
        let mut cur_s = 0u64;
        let mut cur_e = 0u64;
        for (s, e) in sorted {
            if s > cur_e {
                missing += cur_e - cur_s;
                cur_s = s;
                cur_e = e;
            } else {
                cur_e = cur_e.max(e);
            }
        }
        missing += cur_e - cur_s;
        self.completed_bytes = self.file_size.saturating_sub(missing);
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SharedFile {
    pub id: u64,
    pub file_name: String,
    pub file_path: Option<PathBuf>,
    pub file_hash: [u8; 16],
    pub part_hashes: Vec<[u8; 16]>,
    pub aich_hash: Option<String>,
    pub file_size: u64,
    pub file_type: String,
    pub priority: Priority,
    pub requests: u32,
    pub accepted_requests: u32,
    pub transferred_total: u64,
    pub last_modified: u32,
}

impl SharedFile {
    pub fn hash_hex(&self) -> String {
        encode_hex_upper(&self.file_hash)
    }

    pub fn ed2k_link(&self) -> String {
        crate::rmule::ed2k::format_file_link(
            &self.file_name,
            self.file_size,
            &self.file_hash,
            self.aich_hash.as_deref(),
        )
    }

    /// Formats a standard aMule/eMule Magnet URI (`magnet:?xt=urn:ed2k:...&xl=...&dn=...`).
    pub fn magnet_uri(&self) -> String {
        let mut uri = format!(
            "magnet:?dn={}&xl={}&xt=urn:ed2k:{}",
            urlencoding::encode(&self.file_name),
            self.file_size,
            self.hash_hex()
        );
        if let Some(ref aich) = self.aich_hash
            && !aich.trim().is_empty()
        {
            uri.push_str("&xt=urn:aich:");
            uri.push_str(aich.trim());
        }
        uri
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerEntry {
    pub id: u64,
    pub name: String,
    pub description: String,
    pub ip: Ipv4Addr,
    pub port: u16,
    pub dyn_ip: Option<String>,
    pub users: u32,
    pub max_users: u32,
    pub low_id_users: u32,
    pub files: u32,
    pub soft_files: u32,
    pub hard_files: u32,
    pub ping_ms: Option<u32>,
    pub fail_count: u32,
    pub priority: Priority,
    pub version: String,
    pub is_static: bool,
    pub connected: bool,
    pub udp_flags: u32,
    pub aux_ports: Option<String>,
}

impl ServerEntry {
    pub fn address(&self) -> String {
        if let Some(ref dyn_ip) = self.dyn_ip
            && !dyn_ip.is_empty()
        {
            return format!("{dyn_ip}:{}", self.port);
        }
        format!("{}:{}", self.ip, self.port)
    }

    pub fn ed2k_link(&self) -> String {
        format!("ed2k://|server|{}|{}|/", self.ip, self.port)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KadNode {
    pub kad_id: [u8; 16],
    pub ip: Ipv4Addr,
    pub udp_port: u16,
    pub tcp_port: u16,
    pub kad_version: u8,
    pub udp_key: u32,
    pub udp_key_ip: Ipv4Addr,
    pub verified: bool,
}

impl KadNode {
    pub fn kad_id_hex(&self) -> String {
        encode_hex_upper(&self.kad_id)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChatMessage {
    pub from_self: bool,
    pub timestamp: String,
    pub text: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FriendEntry {
    pub id: u64,
    pub name: String,
    pub user_hash: [u8; 16],
    pub last_ip: Option<Ipv4Addr>,
    pub last_port: u16,
    pub last_seen: u32,
    pub last_chatted: u32,
    pub has_friend_slot: bool,
    pub messages: Vec<ChatMessage>,
}

#[derive(PartialEq, Eq, Hash)]
pub(crate) enum FriendIdentity {
    Hash([u8; 16]),
    Endpoint(Ipv4Addr, u16),
    Name(String),
}

impl FriendEntry {
    pub fn hash_hex(&self) -> String {
        encode_hex_upper(&self.user_hash)
    }

    pub(crate) fn identity(&self) -> FriendIdentity {
        if self.user_hash != [0; 16] {
            FriendIdentity::Hash(self.user_hash)
        } else if let Some(ip) = self.last_ip
            && self.last_port != 0
        {
            FriendIdentity::Endpoint(ip, self.last_port)
        } else {
            FriendIdentity::Name(self.name.clone())
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IpFilterRule {
    pub start_ip: Ipv4Addr,
    pub end_ip: Ipv4Addr,
    pub level: u32,
    pub description: String,
}

impl IpFilterRule {
    pub fn contains(&self, ip: Ipv4Addr) -> bool {
        let v = u32::from(ip);
        v >= u32::from(self.start_ip) && v <= u32::from(self.end_ip)
    }
}

/// Returns true if `ip` matches any IPFilter rule with `rule.level < filter_level`
/// (standard eMule / aMule `ipfilter.dat` semantics: default `FilterLevel=127` blocks levels 0..126).
pub fn is_ip_blocked(rules: &[IpFilterRule], ip: Ipv4Addr, filter_level: u32) -> bool {
    let v = u32::from(ip);
    rules
        .iter()
        .any(|r| r.level < filter_level && v >= u32::from(r.start_ip) && v <= u32::from(r.end_ip))
}

/// Sorts and deduplicates IPFilter rules by `(start_ip, end_ip, level)`.
pub fn dedup_ip_filter_rules(rules: &mut Vec<IpFilterRule>) {
    rules.sort_by_key(|r| (u32::from(r.start_ip), u32::from(r.end_ip), r.level));
    rules.dedup_by(|a, b| a.start_ip == b.start_ip && a.end_ip == b.end_ip && a.level == b.level);
}

/// Peer credit record imported from aMule/eMule `clients.met`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClientCredit {
    pub user_hash: [u8; 16],
    pub uploaded_bytes: u64,
    pub downloaded_bytes: u64,
    pub last_seen: u32,
    pub has_public_key: bool,
    pub pub_key_len: u8,
}

impl ClientCredit {
    pub fn hash_hex(&self) -> String {
        encode_hex_upper(&self.user_hash)
    }

    /// Standard eMule / aMule credit multiplier (`1.0x ..= 10.0x`).
    pub fn score_ratio(&self) -> f32 {
        if self.downloaded_bytes < 1_000_000 {
            return 1.0;
        }
        let ratio1 = if self.uploaded_bytes == 0 {
            10.0
        } else {
            (2.0 * self.downloaded_bytes as f64) / (self.uploaded_bytes as f64)
        };
        let dl_mb = self.downloaded_bytes as f64 / (1024.0 * 1024.0);
        let ratio2 = (dl_mb + 2.0).sqrt();
        ratio1.min(ratio2).clamp(1.0, 10.0) as f32
    }
}

/// AICH hashset entry imported from aMule/eMule `known2_64.met`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AichHashSetEntry {
    pub master_hash_sha1: [u8; 20],
    pub master_hash_base32: String,
    pub part_hash_count: u16,
}

/// Permanent eD2K user identity imported from `preferences.dat` + `cryptkey.dat`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClientIdentity {
    pub user_hash: [u8; 16],
    pub has_rsa_private_key: bool,
    pub rsa_key_bytes: usize,
    pub rsa_key_fingerprint: Option<String>,
}

impl ClientIdentity {
    pub fn hash_hex(&self) -> String {
        encode_hex_upper(&self.user_hash)
    }
}

/// Download category parsed from `amule.conf` `[Cat1]..[CatN]` sections.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DownloadCategory {
    pub id: u32,
    pub title: String,
    pub incoming_dir: String,
    pub comment: String,
    pub priority: Priority,
}

fn default_true() -> bool {
    true
}
fn default_min_free_disk_mb() -> u64 {
    512
}
fn default_slot_allocation_kbps() -> u32 {
    2
}
fn default_max_new_conns_per_5s() -> u32 {
    20
}
fn default_dead_server_retries() -> u32 {
    3
}
fn default_see_share_mode() -> String {
    "Everybody".to_string()
}
fn default_proxy_type() -> String {
    "SOCKS5".to_string()
}
fn default_proxy_port() -> u16 {
    1080
}
fn default_stats_graph_interval() -> u32 {
    1
}
fn default_stats_tree_interval() -> u32 {
    5
}
fn default_max_concurrent_peers() -> u32 {
    4
}
fn default_rmdf_flush_secs() -> u64 {
    15
}
fn default_rmdf_coalesce_kb() -> u32 {
    1024
}
fn default_upload_queue_size() -> u32 {
    2000
}

/// Core configuration for rMule (`rmule.toml`), aligned with aMule's `PrefsUnifiedDlg` categories.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct RMuleConfig {
    // General
    pub nick: String,
    #[serde(default)]
    pub start_minimized: bool,
    #[serde(default = "default_true")]
    pub confirm_on_exit: bool,
    #[serde(default)]
    pub video_player: String,

    // Connection & Bandwidth
    pub tcp_port: u16,
    pub udp_port: u16,
    #[serde(default)]
    pub udp_disabled: bool,
    #[serde(default)]
    pub upnp_enabled: bool,
    pub max_upload_kbps: u32,
    pub max_download_kbps: u32,
    #[serde(default = "default_slot_allocation_kbps")]
    pub slot_allocation_kbps: u32,
    pub max_connections: u32,
    pub max_sources_per_file: u32,
    #[serde(default = "default_max_new_conns_per_5s")]
    pub max_new_conns_per_5s: u32,
    pub connect_ed2k: bool,
    pub connect_kad: bool,
    pub auto_connect: bool,
    pub reconnect: bool,

    // Directories & Disk Space Protection
    pub incoming_dir: String,
    pub temp_dir: String,
    #[serde(default = "default_true")]
    pub check_disk_space: bool,
    #[serde(default = "default_min_free_disk_mb")]
    pub min_free_disk_mb: u64,

    // Servers
    #[serde(default = "default_dead_server_retries")]
    pub dead_server_retries: u32,
    #[serde(default)]
    pub auto_update_server_list: bool,
    #[serde(default = "default_true")]
    pub smart_low_id_check: bool,
    #[serde(default = "default_true")]
    pub safe_server_connect: bool,
    #[serde(default)]
    pub auto_connect_static_only: bool,

    // Files & Download Policy
    #[serde(default = "default_true")]
    pub ich_aich_enabled: bool,
    #[serde(default)]
    pub add_downloads_paused: bool,
    #[serde(default = "default_true")]
    pub new_downloads_auto_priority: bool,
    #[serde(default = "default_true")]
    pub new_shared_auto_priority: bool,
    #[serde(default)]
    pub allocate_full_file: bool,

    // Security & Protocol Obfuscation
    #[serde(default = "default_see_share_mode")]
    pub see_share_mode: String,
    pub ip_filter_enabled: bool,
    #[serde(default = "default_true")]
    pub ip_filter_servers: bool,
    pub ip_filter_level: u32,
    #[serde(default)]
    pub ip_filter_auto_update_url: String,
    #[serde(default = "default_true")]
    pub obfuscation_supported: bool,
    #[serde(default = "default_true")]
    pub obfuscation_requested: bool,
    #[serde(default)]
    pub obfuscation_required: bool,
    #[serde(default = "default_true")]
    pub secure_ident_enabled: bool,

    // Message Filter
    #[serde(default)]
    pub filter_all_messages: bool,
    #[serde(default)]
    pub filter_non_friend_messages: bool,
    #[serde(default)]
    pub filter_keywords: String,

    // Remote Controls (ExternalConnect & WebServer)
    pub external_connections: bool,
    pub ec_port: u16,
    #[serde(default)]
    pub ec_password: String,
    pub web_server_enabled: bool,
    pub web_server_port: u16,
    #[serde(default)]
    pub web_server_password: String,

    // Proxy
    #[serde(default)]
    pub proxy_enabled: bool,
    #[serde(default = "default_proxy_type")]
    pub proxy_type: String,
    #[serde(default)]
    pub proxy_host: String,
    #[serde(default = "default_proxy_port")]
    pub proxy_port: u16,
    #[serde(default)]
    pub proxy_auth: bool,
    #[serde(default)]
    pub proxy_user: String,
    #[serde(default)]
    pub proxy_password: String,

    // Statistics
    #[serde(default = "default_stats_graph_interval")]
    pub stats_graph_interval_secs: u32,
    #[serde(default = "default_stats_tree_interval")]
    pub stats_tree_interval_secs: u32,

    // Core Tweaks (rMule RMDF + P2P Engine)
    #[serde(default = "default_max_concurrent_peers")]
    pub max_concurrent_peers_per_file: u32,
    #[serde(default = "default_rmdf_flush_secs")]
    pub rmdf_flush_interval_secs: u64,
    #[serde(default = "default_rmdf_coalesce_kb")]
    pub rmdf_coalesce_kb: u32,
    #[serde(default = "default_upload_queue_size")]
    pub upload_queue_size: u32,

    #[serde(default)]
    pub extra_sections: BTreeMap<String, BTreeMap<String, String>>,
    #[serde(skip)]
    pub download_categories: Vec<DownloadCategory>,
}

pub fn generate_default_nick() -> String {
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};
    static COUNTER: AtomicU64 = AtomicU64::new(1);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0x5EED_CAFE);
    let pid = u64::from(std::process::id());
    let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
    // SplitMix64 finalizer for uniform random 16-bit ID
    let mut x = nanos ^ pid.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ seq.wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    x ^= x >> 31;
    format!("rMule-{:04X}", (x as u16))
}

impl Default for RMuleConfig {
    fn default() -> Self {
        let dl_root = crate::rmule::storage::platform::default_downloads_root();
        Self {
            nick: generate_default_nick(),
            start_minimized: false,
            confirm_on_exit: true,
            video_player: String::new(),
            tcp_port: 4662,
            udp_port: 4672,
            udp_disabled: false,
            upnp_enabled: false,
            max_upload_kbps: 0,
            max_download_kbps: 0,
            slot_allocation_kbps: default_slot_allocation_kbps(),
            max_connections: 500,
            max_sources_per_file: 300,
            max_new_conns_per_5s: default_max_new_conns_per_5s(),
            connect_ed2k: true,
            connect_kad: true,
            auto_connect: false,
            reconnect: true,
            incoming_dir: dl_root.join("Incoming").display().to_string(),
            temp_dir: dl_root.join("Temp").display().to_string(),
            check_disk_space: true,
            min_free_disk_mb: default_min_free_disk_mb(),
            dead_server_retries: default_dead_server_retries(),
            auto_update_server_list: false,
            smart_low_id_check: true,
            safe_server_connect: true,
            auto_connect_static_only: false,
            ich_aich_enabled: true,
            add_downloads_paused: false,
            new_downloads_auto_priority: true,
            new_shared_auto_priority: true,
            allocate_full_file: false,
            see_share_mode: default_see_share_mode(),
            ip_filter_enabled: true,
            ip_filter_servers: true,
            ip_filter_level: 127,
            ip_filter_auto_update_url: String::new(),
            obfuscation_supported: true,
            obfuscation_requested: true,
            obfuscation_required: false,
            secure_ident_enabled: true,
            filter_all_messages: false,
            filter_non_friend_messages: false,
            filter_keywords: String::new(),
            external_connections: false,
            ec_port: 4712,
            ec_password: String::new(),
            web_server_enabled: false,
            web_server_port: 4711,
            web_server_password: String::new(),
            proxy_enabled: false,
            proxy_type: default_proxy_type(),
            proxy_host: String::new(),
            proxy_port: default_proxy_port(),
            proxy_auth: false,
            proxy_user: String::new(),
            proxy_password: String::new(),
            stats_graph_interval_secs: default_stats_graph_interval(),
            stats_tree_interval_secs: default_stats_tree_interval(),
            max_concurrent_peers_per_file: default_max_concurrent_peers(),
            rmdf_flush_interval_secs: default_rmdf_flush_secs(),
            rmdf_coalesce_kb: default_rmdf_coalesce_kb(),
            upload_queue_size: default_upload_queue_size(),
            extra_sections: BTreeMap::new(),
            download_categories: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ImportReport {
    pub source_path: String,
    pub config_loaded: bool,
    pub servers_imported: usize,
    pub downloads_imported: usize,
    pub known_files_imported: usize,
    pub kad_nodes_imported: usize,
    pub friends_imported: usize,
    pub shared_dirs_imported: usize,
    pub server_urls_imported: usize,
    pub ip_filter_rules_imported: usize,
    pub ed2k_links_imported: usize,
    pub static_servers_imported: usize,
    pub credits_imported: usize,
    pub aich_sets_imported: usize,
    pub cancelled_imported: usize,
    pub categories_imported: usize,
    pub identity_loaded: bool,
    pub files_processed: Vec<String>,
    pub warnings: Vec<String>,
}

impl ImportReport {
    pub fn total_items(&self) -> usize {
        self.servers_imported
            + self.static_servers_imported
            + self.downloads_imported
            + self.known_files_imported
            + self.kad_nodes_imported
            + self.friends_imported
            + self.credits_imported
            + self.aich_sets_imported
            + self.cancelled_imported
            + self.categories_imported
            + self.shared_dirs_imported
            + self.server_urls_imported
            + self.ip_filter_rules_imported
            + self.ed2k_links_imported
            + usize::from(self.config_loaded)
            + usize::from(self.identity_loaded)
    }

    pub fn summary_line(&self) -> String {
        format!(
            "Imported {} servers ({} static), {} downloads, {} known, {} AICH, {} Kad, {} credits, {} cancelled, {} friends, {} categories, {} IP rules (config: {}, id: {})",
            self.servers_imported,
            self.static_servers_imported,
            self.downloads_imported,
            self.known_files_imported,
            self.aich_sets_imported,
            self.kad_nodes_imported,
            self.credits_imported,
            self.cancelled_imported,
            self.friends_imported,
            self.categories_imported,
            self.ip_filter_rules_imported,
            if self.config_loaded { "yes" } else { "no" },
            if self.identity_loaded { "yes" } else { "no" },
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SearchScope {
    /// Connected eD2K server TCP search (`OP_SEARCHREQUEST` 0x16 -> `OP_SEARCHRESULT` 0x33).
    LocalServer,
    /// Multi-server eD2K UDP global search (`OP_GLOBSEARCHREQ` 0x98 -> `OP_GLOBSEARCHRES` 0x99).
    GlobalServers,
    /// Kademlia distributed keyword search (uses Kad routing table + global fallback).
    Kad,
    /// Instant local search across Shared Files & Transfers queue.
    LocalLibrary,
}

impl SearchScope {
    pub fn label(self) -> &'static str {
        match self {
            Self::LocalServer => "Local Server",
            Self::GlobalServers => "Global Servers",
            Self::Kad => "Kad",
            Self::LocalLibrary => "Local Files",
        }
    }

    pub fn short_label(self) -> &'static str {
        match self {
            Self::LocalServer => "Server",
            Self::GlobalServers => "Global",
            Self::Kad => "Kad",
            Self::LocalLibrary => "Local",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SearchSession {
    pub id: u64,
    pub query: String,
    pub scope: SearchScope,
    pub file_type: String,
    pub progress: u8,
    pub in_progress: bool,
    pub status_text: String,
    pub results: Vec<SearchResult>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SearchResult {
    pub file_name: String,
    pub file_size: u64,
    pub file_hash: [u8; 16],
    pub file_type: String,
    pub sources: u32,
    pub complete_sources: u32,
    pub origin: String,
}

impl SearchResult {
    pub fn hash_hex(&self) -> String {
        encode_hex_upper(&self.file_hash)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum LogLevel {
    Info,
    Success,
    Warning,
    Error,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogEntry {
    pub timestamp: String,
    pub level: LogLevel,
    pub category: String,
    pub message: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ConnectionState {
    Disconnected,
    Connecting,
    Connected,
}

impl ConnectionState {
    pub fn label(self) -> &'static str {
        match self {
            ConnectionState::Disconnected => "Disconnected",
            ConnectionState::Connecting => "Connecting...",
            ConnectionState::Connected => "Connected",
        }
    }
}

pub fn encode_hex_upper(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut s, "{b:02X}");
    }
    s
}

pub fn decode_hex_16(hex: &str) -> Option<[u8; 16]> {
    let hex = hex.trim();
    if hex.len() != 32 || !hex.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = [0u8; 16];
    for i in 0..16 {
        out[i] = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}

pub fn format_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    if bytes < 1024 {
        return format!("{bytes} B");
    }
    let mut val = bytes as f64;
    let mut unit_idx = 0;
    while val >= 1024.0 && unit_idx < UNITS.len() - 1 {
        val /= 1024.0;
        unit_idx += 1;
    }
    format!("{val:.2} {}", UNITS[unit_idx])
}

pub fn format_speed(bps: u64) -> String {
    if bps == 0 {
        return "0 B/s".to_string();
    }
    format!("{}/s", format_bytes(bps))
}

pub fn infer_file_type(file_name: &str) -> String {
    let ext = file_name
        .rsplit('.')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    match ext.as_str() {
        "mp3" | "flac" | "ogg" | "wav" | "aac" | "m4a" | "opus" | "wma" | "ape" | "mid" => "Audio",
        "mp4" | "mkv" | "avi" | "mov" | "wmv" | "webm" | "mpg" | "mpeg" | "flv" | "m4v"
        | "ts" | "rmvb" | "vob" => "Video",
        "zip" | "rar" | "7z" | "tar" | "gz" | "bz2" | "xz" | "zst" | "ace" | "cab" => "Arc",
        "iso" | "img" | "bin" | "cue" | "dmg" | "nrg" | "mdf" | "mds" => "Iso",
        "jpg" | "jpeg" | "png" | "gif" | "bmp" | "webp" | "svg" | "tiff" | "tif" | "psd"
        | "ico" => "Image",
        "pdf" | "doc" | "docx" | "txt" | "md" | "epub" | "djvu" | "rtf" | "odt" | "chm"
        | "srt" | "ass" | "nfo" | "htm" | "html" => "Doc",
        "exe" | "msi" | "app" | "pkg" | "deb" | "rpm" | "apk" | "sh" | "bat" | "appimage" => "Pro",
        "emulecollection" => "emulecollection",
        _ => "Any",
    }
    .to_string()
}

/// Maps an eD2K protocol `FT_FILETYPE` wire string to aMule's human-readable label.
pub fn file_type_display_label(ft: &str) -> &'static str {
    match ft {
        "Arc" => "Archive",
        "Audio" => "Audio",
        "Iso" => "CD-Images",
        "Image" => "Pictures",
        "Pro" => "Programs",
        "Doc" => "Texts",
        "Video" => "Videos",
        "emulecollection" => "eMule Collection",
        _ => "Any",
    }
}

pub fn format_unix_timestamp(ts: u32) -> String {
    if ts == 0 {
        return "Never".to_string();
    }
    chrono::DateTime::from_timestamp(i64::from(ts), 0)
        .map(|dt| dt.format("%Y-%m-%d %H:%M").to_string())
        .unwrap_or_else(|| ts.to_string())
}
