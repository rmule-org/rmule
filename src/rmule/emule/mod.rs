//! Dedicated aMule/eMule compatibility and read-only import module for rMule.
//!
//! Only legacy aMule/eMule binary/text format parsing and migration live here;
//! core rMule models, config, MD4/eD2K hashing, networking, and UI live in `crate::rmule`.

pub mod cancelled_met;
pub mod clients_met;
pub mod friends_met;
pub mod identity;
pub mod known2_met;
pub mod known_met;
pub mod nodes_dat;
pub mod part_met;
pub mod server_met;
pub mod staticservers;
pub mod tag;

#[cfg(test)]
mod tests;

use crate::rmule::config;
use crate::rmule::ed2k;
use crate::rmule::model::{
    AichHashSetEntry, ClientCredit, ClientIdentity, DownloadCategory, DownloadItem,
    DownloadStatus, ED2K_CHUNK_SIZE, FriendEntry, GapRange, ImportReport, IpFilterRule, KadNode,
    Priority, RMuleConfig, ServerEntry, SharedFile, infer_file_type,
};
use std::fs;
use std::io;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};

#[derive(Debug, Default)]
pub struct ImportedEmuleData {
    pub config: Option<RMuleConfig>,
    pub identity: Option<ClientIdentity>,
    pub categories: Vec<DownloadCategory>,
    pub servers: Vec<ServerEntry>,
    pub downloads: Vec<DownloadItem>,
    pub known_files: Vec<SharedFile>,
    pub aich_hashsets: Vec<AichHashSetEntry>,
    pub kad_nodes: Vec<KadNode>,
    pub credits: Vec<ClientCredit>,
    pub cancelled_hashes: Vec<[u8; 16]>,
    pub friends: Vec<FriendEntry>,
    pub shared_dirs: Vec<String>,
    pub server_urls: Vec<String>,
    pub ip_filter_rules: Vec<IpFilterRule>,
    pub report: ImportReport,
}

/// Detects standard local aMule/eMule profile directories across macOS, Linux, and Windows.
pub fn detect_default_emule_dirs() -> Vec<PathBuf> {
    crate::rmule::storage::platform::candidate_emule_dirs()
        .into_iter()
        .filter(|p| p.exists())
        .collect()
}

/// Imports an entire aMule/eMule configuration/profile directory (read-only; never modifies source files).
pub fn import_emule_directory(dir: &Path, next_id: u64) -> ImportedEmuleData {
    let mut data = ImportedEmuleData::default();
    data.report.source_path = dir.display().to_string();
    let mut id_cursor = next_id;

    if !dir.exists() {
        data.report
            .warnings
            .push(format!("Directory does not exist: {}", dir.display()));
        return data;
    }

    // 1. server.met (with server.met.old fallback) & staticservers.dat
    let server_met_path = dir.join("server.met");
    let server_met_old = dir.join("server.met.old");
    let srv_src = if server_met_path.is_file() {
        Some(("server.met", server_met_path))
    } else if server_met_old.is_file() {
        Some(("server.met.old", server_met_old))
    } else {
        None
    };
    if let Some((label, path)) = srv_src {
        match fs::read(&path) {
            Ok(bytes) => match server_met::parse_server_met(&bytes, id_cursor) {
                Ok(servers) => {
                    id_cursor += servers.len() as u64;
                    data.report.servers_imported += servers.len();
                    data.servers.extend(servers);
                    data.report.files_processed.push(label.to_string());
                }
                Err(e) => data
                    .report
                    .warnings
                    .push(format!("Failed to parse {label}: {e}")),
            },
            Err(e) => data
                .report
                .warnings
                .push(format!("Failed to read {label}: {e}")),
        }
    }

    let static_srv_path = dir.join("staticservers.dat");
    if static_srv_path.is_file()
        && let Ok(content) = fs::read_to_string(&static_srv_path)
    {
        let statics = staticservers::parse_staticservers_dat(&content, id_cursor);
        id_cursor += statics.len() as u64;
        data.report.static_servers_imported += statics.len();
        data.report.servers_imported += statics.len();
        data.servers.extend(statics);
        data.report
            .files_processed
            .push("staticservers.dat".to_string());
    }

    // 3. known.met
    let known_met_path = dir.join("known.met");
    if known_met_path.is_file() {
        match fs::read(&known_met_path) {
            Ok(bytes) => match known_met::parse_known_met(&bytes, id_cursor) {
                Ok(files) => {
                    id_cursor += files.len() as u64;
                    data.report.known_files_imported += files.len();
                    data.known_files.extend(files);
                    data.report.files_processed.push("known.met".to_string());
                }
                Err(e) => data
                    .report
                    .warnings
                    .push(format!("Failed to parse known.met: {e}")),
            },
            Err(e) => data
                .report
                .warnings
                .push(format!("Failed to read known.met: {e}")),
        }
    }

    // 4. nodes.dat
    let nodes_path = dir.join("nodes.dat");
    if nodes_path.is_file() {
        match fs::read(&nodes_path) {
            Ok(bytes) => match nodes_dat::parse_nodes_dat(&bytes) {
                Ok((ver, nodes)) => {
                    data.report.kad_nodes_imported += nodes.len();
                    data.kad_nodes.extend(nodes);
                    data.report
                        .files_processed
                        .push(format!("nodes.dat (v{ver})"));
                }
                Err(e) => data
                    .report
                    .warnings
                    .push(format!("Failed to parse nodes.dat: {e}")),
            },
            Err(e) => data
                .report
                .warnings
                .push(format!("Failed to read nodes.dat: {e}")),
        }
    }

    // 5. emfriends.met
    let friends_path = dir.join("emfriends.met");
    if friends_path.is_file() {
        match fs::read(&friends_path) {
            Ok(bytes) => match friends_met::parse_friends_met(&bytes, id_cursor) {
                Ok(friends) => {
                    id_cursor += friends.len() as u64;
                    data.report.friends_imported += friends.len();
                    data.friends.extend(friends);
                    data.report
                        .files_processed
                        .push("emfriends.met".to_string());
                }
                Err(e) => data
                    .report
                    .warnings
                    .push(format!("Failed to parse emfriends.met: {e}")),
            },
            Err(e) => data
                .report
                .warnings
                .push(format!("Failed to read emfriends.met: {e}")),
        }
    }

    // 6. shareddir.dat
    let shared_dir_path = dir.join("shareddir.dat");
    if shared_dir_path.is_file()
        && let Ok(content) = fs::read_to_string(&shared_dir_path)
    {
        let dirs = config::parse_line_list(&content);
        data.report.shared_dirs_imported += dirs.len();
        data.shared_dirs.extend(dirs);
        data.report
            .files_processed
            .push("shareddir.dat".to_string());
    }

    // 7. addresses.dat
    let addr_path = dir.join("addresses.dat");
    if addr_path.is_file()
        && let Ok(content) = fs::read_to_string(&addr_path)
    {
        let urls = config::parse_line_list(&content);
        data.report.server_urls_imported += urls.len();
        data.server_urls.extend(urls);
        data.report
            .files_processed
            .push("addresses.dat".to_string());
    }

    for name in ["ipfilter.dat", "ipfilter_static.dat"] {
        let path = dir.join(name);
        if path.is_file() {
            import_ipfilter(&path, name, &mut data);
        }
    }

    // 8b. clients.met (peer credit system)
    let clients_path = dir.join("clients.met");
    if clients_path.is_file() {
        match fs::read(&clients_path) {
            Ok(bytes) => match clients_met::parse_clients_met(&bytes) {
                Ok(credits) => {
                    data.report.credits_imported += credits.len();
                    data.credits.extend(credits);
                    data.report.files_processed.push("clients.met".to_string());
                }
                Err(e) => data
                    .report
                    .warnings
                    .push(format!("Failed to parse clients.met: {e}")),
            },
            Err(e) => data
                .report
                .warnings
                .push(format!("Failed to read clients.met: {e}")),
        }
    }

    // 8c. known2_64.met (AICH SHA-1 hashsets)
    for fname in ["known2_64.met", "known2.met"] {
        let p = dir.join(fname);
        if p.is_file() {
            match fs::read(&p) {
                Ok(bytes) => match known2_met::parse_known2_met(&bytes) {
                    Ok(sets) => {
                        data.report.aich_sets_imported += sets.len();
                        data.aich_hashsets.extend(sets);
                        data.report.files_processed.push(fname.to_string());
                    }
                    Err(e) => data
                        .report
                        .warnings
                        .push(format!("Failed to parse {fname}: {e}")),
                },
                Err(e) => data
                    .report
                    .warnings
                    .push(format!("Failed to read {fname}: {e}")),
            }
        }
    }

    for name in ["canceled.met", "cancelled.met"] {
        let path = dir.join(name);
        if path.is_file() && import_cancelled_hashes(&path, name, &mut data) {
            break;
        }
    }

    // 8e. preferences.dat + cryptkey.dat (permanent UserHash & RSA Secure Ident key)
    let prefs_bytes = fs::read(dir.join("preferences.dat")).ok();
    let cryptkey_bytes = fs::read(dir.join("cryptkey.dat")).ok();
    match identity::parse_identity(prefs_bytes.as_deref(), cryptkey_bytes.as_deref()) {
        Ok(Some(ident)) => {
            data.identity = Some(ident);
            data.report.identity_loaded = true;
            if prefs_bytes.is_some() {
                data.report
                    .files_processed
                    .push("preferences.dat".to_string());
            }
            if cryptkey_bytes.is_some() {
                data.report
                    .files_processed
                    .push("cryptkey.dat".to_string());
            }
        }
        Ok(None) => {}
        Err(e) => data
            .report
            .warnings
            .push(format!("Failed to parse preferences.dat/cryptkey.dat: {e}")),
    }

    // 9. Temp/*.part.met (with .part.met.bak fallback)
    let mut temp_dirs = vec![dir.join("Temp"), dir.to_path_buf()];
    if let Some(configured_temp) = legacy_temp_dir(dir)
        && !temp_dirs.contains(&configured_temp)
    {
        temp_dirs.push(configured_temp);
    }

    let mut seen_hashes = std::collections::HashSet::new();
    for tdir in temp_dirs {
        if !tdir.is_dir() {
            continue;
        }
        let Ok(entries) = fs::read_dir(&tdir) else {
            continue;
        };
        let mut met_paths: Vec<PathBuf> = entries
            .flatten()
            .map(|e| e.path())
            .filter(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .map(|n| n.ends_with(".part.met"))
                    .unwrap_or(false)
            })
            .collect();
        met_paths.sort();

        for met_path in met_paths {
            let label = met_path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| "part.met".to_string());
            let parsed = fs::read(&met_path)
                .map_err(tag::MetError::from)
                .and_then(|bytes| {
                    part_met::parse_part_met(&bytes, id_cursor, Some(met_path.clone()))
                })
                .or_else(|primary_err| {
                    let bak_path = PathBuf::from(format!("{}.bak", met_path.display()));
                    if bak_path.is_file() {
                        fs::read(&bak_path)
                            .map_err(tag::MetError::from)
                            .and_then(|bytes| {
                                part_met::parse_part_met(&bytes, id_cursor, Some(bak_path))
                            })
                    } else {
                        Err(primary_err)
                    }
                });

            match parsed {
                Ok(dl) => {
                    if seen_hashes.insert(dl.file_hash) {
                        id_cursor += 1;
                        data.report.downloads_imported += 1;
                        data.downloads.push(dl);
                        data.report.files_processed.push(label);
                    }
                }
                Err(e) => data
                    .report
                    .warnings
                    .push(format!("Failed to parse {label}: {e}")),
            }
        }
    }

    data
}

fn legacy_temp_dir(profile: &Path) -> Option<PathBuf> {
    let text = fs::read_to_string(profile.join("amule.conf")).ok()?;
    let mut emule_section = false;
    let mut temp_dir = None;
    for line in text.trim_start_matches('\u{feff}').lines().map(str::trim) {
        if let Some(section) = line.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            emule_section = section == "eMule";
        } else if emule_section
            && let Some((key, value)) = line.split_once('=')
            && key.trim() == "TempDir"
        {
            let value = value.trim();
            temp_dir = (!value.is_empty()).then(|| profile.join(value));
        }
    }
    temp_dir
}

fn import_cancelled_hashes(path: &Path, name: &str, data: &mut ImportedEmuleData) -> bool {
    let result = fs::read(path)
        .map_err(tag::MetError::from)
        .and_then(|bytes| cancelled_met::parse_cancelled_met(&bytes, name == "cancelled.met"));
    match result {
        Ok(hashes) => {
            data.report.cancelled_imported += hashes.len();
            data.cancelled_hashes.extend(hashes);
            data.report.files_processed.push(name.to_owned());
            true
        }
        Err(e) => {
            data.report.warnings.push(format!("Failed to import {name}: {e}"));
            false
        }
    }
}

fn import_ipfilter(path: &Path, name: &str, data: &mut ImportedEmuleData) {
    let bytes = match fs::read(path) {
        Ok(bytes) => bytes,
        Err(e) => {
            data.report.warnings.push(format!("Failed to read {name}: {e}"));
            return;
        }
    };
    let text = match bytes.as_slice() {
        [0xFF, 0xFE, rest @ ..] => String::from_utf16_lossy(
            &rest.chunks_exact(2).map(|pair| u16::from_le_bytes([pair[0], pair[1]])).collect::<Vec<_>>(),
        ),
        [0xFE, 0xFF, rest @ ..] => String::from_utf16_lossy(
            &rest.chunks_exact(2).map(|pair| u16::from_be_bytes([pair[0], pair[1]])).collect::<Vec<_>>(),
        ),
        _ => String::from_utf8(bytes)
            .unwrap_or_else(|err| err.into_bytes().into_iter().map(char::from).collect()),
    };
    let rules = config::parse_ipfilter_dat(text.trim_start_matches('\u{feff}'));
    data.report.ip_filter_rules_imported += rules.len();
    data.ip_filter_rules.extend(rules);
    data.report.files_processed.push(name.to_owned());
}

/// Imports a single aMule/eMule file (`server.met`, `known.met`, `*.part.met`,
/// `nodes.dat`, `emfriends.met`, `shareddir.dat`, `addresses.dat`, `ipfilter.dat`, or `ed2k://` list).
pub fn import_single_file(path: &Path, next_id: u64) -> ImportedEmuleData {
    if path.is_dir() {
        return import_emule_directory(path, next_id);
    }

    let mut data = ImportedEmuleData::default();
    data.report.source_path = path.display().to_string();
    let fname = path
        .file_name()
        .map(|n| n.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();

    if fname.ends_with(".conf") {
        data.report.warnings.push(
            "rMule uses rmule.toml. Edit settings in Preferences."
                .to_string(),
        );
        return data;
    }

    if fname == "clients.met" {
        match fs::read(path) {
            Ok(bytes) => match clients_met::parse_clients_met(&bytes) {
                Ok(credits) => {
                    data.report.credits_imported = credits.len();
                    data.credits = credits;
                    data.report.files_processed.push(fname);
                }
                Err(e) => data.report.warnings.push(format!("Failed to parse {fname}: {e}")),
            },
            Err(e) => data.report.warnings.push(format!("Read error: {e}")),
        }
        return data;
    }

    if fname == "known2_64.met" || fname == "known2.met" {
        match fs::read(path) {
            Ok(bytes) => match known2_met::parse_known2_met(&bytes) {
                Ok(sets) => {
                    data.report.aich_sets_imported = sets.len();
                    data.aich_hashsets = sets;
                    data.report.files_processed.push(fname);
                }
                Err(e) => data.report.warnings.push(format!("Failed to parse {fname}: {e}")),
            },
            Err(e) => data.report.warnings.push(format!("Read error: {e}")),
        }
        return data;
    }

    if matches!(fname.as_str(), "canceled.met" | "cancelled.met") {
        import_cancelled_hashes(path, &fname, &mut data);
        return data;
    }

    if fname == "preferences.dat" || fname == "cryptkey.dat" {
        let bytes = fs::read(path).ok();
        let res = if fname == "preferences.dat" {
            identity::parse_identity(bytes.as_deref(), None)
        } else {
            identity::parse_identity(None, bytes.as_deref())
        };
        match res {
            Ok(Some(id)) => {
                data.identity = Some(id);
                data.report.identity_loaded = true;
                data.report.files_processed.push(fname);
            }
            Ok(None) => {}
            Err(e) => data.report.warnings.push(format!("Failed to parse {fname}: {e}")),
        }
        return data;
    }

    if fname == "staticservers.dat" {
        if let Ok(text) = fs::read_to_string(path) {
            let statics = staticservers::parse_staticservers_dat(&text, next_id);
            data.report.static_servers_imported = statics.len();
            data.report.servers_imported = statics.len();
            data.servers = statics;
            data.report.files_processed.push(fname);
        }
        return data;
    }

    if fname.ends_with(".rmdl") {
        match crate::rmule::storage::rmdf::load_rmdl(path) {
            Ok(snap) => {
                data.downloads
                    .push(snap.to_download_item(next_id, Some(path.to_path_buf())));
                data.report.downloads_imported = 1;
                data.report.files_processed.push(fname);
            }
            Err(e) => data
                .report
                .warnings
                .push(format!("Failed to parse {fname}: {e}")),
        }
        return data;
    }

    if fname.ends_with(".part.met") || fname.ends_with(".part.met.bak") {
        match fs::read(path) {
            Ok(bytes) => {
                match part_met::parse_part_met(&bytes, next_id, Some(path.to_path_buf())) {
                    Ok(dl) => {
                        data.downloads.push(dl);
                        data.report.downloads_imported = 1;
                        data.report.files_processed.push(fname);
                    }
                    Err(e) => data
                        .report
                        .warnings
                        .push(format!("Failed to parse {fname}: {e}")),
                }
            }
            Err(e) => data.report.warnings.push(format!("Read error: {e}")),
        }
        return data;
    }

    if fname == "server.met" || (fname.contains("server") && fname.ends_with(".met")) {
        match fs::read(path) {
            Ok(bytes) => match server_met::parse_server_met(&bytes, next_id) {
                Ok(servers) => {
                    data.report.servers_imported = servers.len();
                    data.servers = servers;
                    data.report.files_processed.push(fname);
                }
                Err(e) => data
                    .report
                    .warnings
                    .push(format!("Failed to parse {fname}: {e}")),
            },
            Err(e) => data.report.warnings.push(format!("Read error: {e}")),
        }
        return data;
    }

    if fname == "known.met" || (fname.contains("known") && fname.ends_with(".met")) {
        match fs::read(path) {
            Ok(bytes) => match known_met::parse_known_met(&bytes, next_id) {
                Ok(files) => {
                    data.report.known_files_imported = files.len();
                    data.known_files = files;
                    data.report.files_processed.push(fname);
                }
                Err(e) => data
                    .report
                    .warnings
                    .push(format!("Failed to parse {fname}: {e}")),
            },
            Err(e) => data.report.warnings.push(format!("Read error: {e}")),
        }
        return data;
    }

    if fname == "emfriends.met" || (fname.contains("friend") && fname.ends_with(".met")) {
        match fs::read(path) {
            Ok(bytes) => match friends_met::parse_friends_met(&bytes, next_id) {
                Ok(friends) => {
                    data.report.friends_imported = friends.len();
                    data.friends = friends;
                    data.report.files_processed.push(fname);
                }
                Err(e) => data
                    .report
                    .warnings
                    .push(format!("Failed to parse {fname}: {e}")),
            },
            Err(e) => data.report.warnings.push(format!("Read error: {e}")),
        }
        return data;
    }

    if fname == "nodes.dat" || (fname.contains("nodes") && fname.ends_with(".dat")) {
        match fs::read(path) {
            Ok(bytes) => match nodes_dat::parse_nodes_dat(&bytes) {
                Ok((ver, nodes)) => {
                    data.report.kad_nodes_imported = nodes.len();
                    data.kad_nodes = nodes;
                    data.report
                        .files_processed
                        .push(format!("{fname} (v{ver})"));
                }
                Err(e) => data
                    .report
                    .warnings
                    .push(format!("Failed to parse {fname}: {e}")),
            },
            Err(e) => data.report.warnings.push(format!("Read error: {e}")),
        }
        return data;
    }

    if fname == "shareddir.dat" {
        if let Ok(text) = fs::read_to_string(path) {
            let dirs = config::parse_line_list(&text);
            data.report.shared_dirs_imported = dirs.len();
            data.shared_dirs = dirs;
            data.report.files_processed.push(fname);
        }
        return data;
    }

    if fname == "addresses.dat" {
        if let Ok(text) = fs::read_to_string(path) {
            let urls = config::parse_line_list(&text);
            data.report.server_urls_imported = urls.len();
            data.server_urls = urls;
            data.report.files_processed.push(fname);
        }
        return data;
    }

    if fname.contains("ipfilter") {
        import_ipfilter(path, &fname, &mut data);
        return data;
    }

    // Fallback: eD2K link text file
    if let Ok(text) = fs::read_to_string(path) {
        let links = ed2k::parse_ed2k_links_from_text(&text);
        if !links.is_empty() {
            let mut id_cursor = next_id;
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
                        let gaps = if size > 0 {
                            vec![GapRange {
                                start: 0,
                                end: size.saturating_sub(1),
                            }]
                        } else {
                            Vec::new()
                        };
                        let file_type = infer_file_type(&name);
                        data.downloads.push(DownloadItem {
                            id: id_cursor,
                            file_name: name,
                            part_file_name: None,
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
                        id_cursor += 1;
                        data.report.ed2k_links_imported += 1;
                    }
                    ed2k::Ed2kLink::Server { ip, port } => {
                        if let Ok(ipv4) = ip.parse::<Ipv4Addr>() {
                            data.servers.push(ServerEntry {
                                id: id_cursor,
                                name: format!("Server {ipv4}:{port}"),
                                description: "Imported from ed2k:// link".to_string(),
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
                            id_cursor += 1;
                            data.report.servers_imported += 1;
                        }
                    }
                    ed2k::Ed2kLink::ServerList { url } | ed2k::Ed2kLink::NodesList { url } => {
                        data.server_urls.push(url);
                        data.report.server_urls_imported += 1;
                    }
                }
            }
            data.report.files_processed.push(fname);
            return data;
        }
    }

    data.report.warnings.push(format!(
        "Unrecognized aMule/eMule file format: {}",
        path.display()
    ));
    data
}

/// Generates a realistic binary aMule/eMule profile directory for testing import into rMule.
pub fn generate_sample_emule_dir(dir: &Path) -> io::Result<()> {
    let temp_dir = dir.join("Temp");
    let incoming_dir = dir.join("Incoming");
    fs::create_dir_all(&temp_dir)?;
    fs::create_dir_all(&incoming_dir)?;

    let mut extra_sections = std::collections::BTreeMap::new();
    let mut cat1 = std::collections::BTreeMap::new();
    cat1.insert("Title".to_string(), "ISO & Distros".to_string());
    cat1.insert("Incoming".to_string(), incoming_dir.display().to_string());
    cat1.insert("Comment".to_string(), "Linux images & archives".to_string());
    cat1.insert("Priority".to_string(), "2".to_string());
    extra_sections.insert("Cat1".to_string(), cat1);

    let mut cat2 = std::collections::BTreeMap::new();
    cat2.insert("Title".to_string(), "Lossless Audio".to_string());
    cat2.insert("Incoming".to_string(), incoming_dir.display().to_string());
    cat2.insert("Comment".to_string(), "FLAC / Studio Masters".to_string());
    cat2.insert("Priority".to_string(), "1".to_string());
    extra_sections.insert("Cat2".to_string(), cat2);

    let cfg = RMuleConfig {
        nick: "[rMule] eD2K Pioneer".to_string(),
        tcp_port: 4662,
        udp_port: 4672,
        max_upload_kbps: 256,
        max_download_kbps: 0,
        max_connections: 600,
        max_sources_per_file: 400,
        min_free_disk_mb: 512,
        incoming_dir: incoming_dir.display().to_string(),
        temp_dir: temp_dir.display().to_string(),
        connect_ed2k: true,
        connect_kad: true,
        auto_connect: true,
        reconnect: true,
        ip_filter_enabled: true,
        ip_filter_level: 127,
        external_connections: true,
        ec_port: 4712,
        ec_password: String::new(),
        web_server_enabled: false,
        web_server_port: 4711,
        extra_sections,
        ..RMuleConfig::default()
    };
    fs::write(
        dir.join("amule.conf"),
        config::format_ini_with_section(&cfg, "eMule"),
    )?;

    let sample_servers = vec![
        ServerEntry {
            id: 1,
            name: "eMule Security".to_string(),
            description: "High-capacity verified eD2K server (Static)".to_string(),
            ip: Ipv4Addr::new(5, 45, 85, 226),
            port: 6584,
            dyn_ip: Some("s1.emule-security.org".to_string()),
            users: 142_850,
            max_users: 250_000,
            low_id_users: 28_410,
            files: 21_450_320,
            soft_files: 25_000_000,
            hard_files: 30_000_000,
            ping_ms: Some(42),
            fail_count: 0,
            priority: Priority::High,
            version: "17.15".to_string(),
            is_static: true,
            connected: false,
            udp_flags: 0x0F,
            aux_ports: Some("4661".to_string()),
        },
        ServerEntry {
            id: 2,
            name: "!! Sharing-Devils No.1 !!".to_string(),
            description: "European Lugdunum cluster".to_string(),
            ip: Ipv4Addr::new(91, 208, 184, 143),
            port: 4232,
            dyn_ip: None,
            users: 84_210,
            max_users: 150_000,
            low_id_users: 14_920,
            files: 12_890_100,
            soft_files: 18_000_000,
            hard_files: 22_000_000,
            ping_ms: Some(68),
            fail_count: 0,
            priority: Priority::Normal,
            version: "17.15".to_string(),
            is_static: true,
            connected: false,
            udp_flags: 0x0F,
            aux_ports: None,
        },
        ServerEntry {
            id: 3,
            name: "GrupoTS Server".to_string(),
            description: "Community archives & lossless audio".to_string(),
            ip: Ipv4Addr::new(145, 239, 2, 134),
            port: 4661,
            dyn_ip: Some("ed2k.grupots.net".to_string()),
            users: 46_120,
            max_users: 100_000,
            low_id_users: 8_105,
            files: 6_412_900,
            soft_files: 10_000_000,
            hard_files: 12_000_000,
            ping_ms: Some(95),
            fail_count: 1,
            priority: Priority::Normal,
            version: "17.14".to_string(),
            is_static: false,
            connected: false,
            udp_flags: 0x07,
            aux_ports: None,
        },
        ServerEntry {
            id: 4,
            name: "rMule Local Test Target".to_string(),
            description: "Local development probe target".to_string(),
            ip: Ipv4Addr::new(127, 0, 0, 1),
            port: 4661,
            dyn_ip: None,
            users: 12,
            max_users: 1_000,
            low_id_users: 2,
            files: 340,
            soft_files: 5_000,
            hard_files: 10_000,
            ping_ms: Some(1),
            fail_count: 0,
            priority: Priority::Low,
            version: "rMule-dev".to_string(),
            is_static: false,
            connected: false,
            udp_flags: 0x01,
            aux_ports: None,
        },
    ];
    let server_bytes = server_met::write_server_met(&sample_servers)
        .map_err(|e| io::Error::other(e.to_string()))?;
    fs::write(dir.join("server.met"), server_bytes)?;

    let now = chrono::Utc::now().timestamp() as u32;
    let dl1_size = ED2K_CHUNK_SIZE * 14 + 3_200_000;
    let mut dl1 = DownloadItem {
        id: 1,
        file_name: "Ubuntu-24.04-Desktop-Minimal-Archive.iso".to_string(),
        part_file_name: Some("001.part".to_string()),
        source_met_path: None,
        file_hash: ed2k::md4_digest(b"Ubuntu-24.04-Desktop-Minimal-Archive.iso"),
        part_hashes: (0..15u8).map(|i| ed2k::md4_digest(&[b'u', i])).collect(),
        aich_hash: Some("K7J2V4M9P6Q8W3R5T1Y7U9I2O4A6S8D2".to_string()),
        file_size: dl1_size,
        transferred: ED2K_CHUNK_SIZE * 9 + 1_100_000,
        completed_bytes: 0,
        gaps: vec![
            GapRange {
                start: ED2K_CHUNK_SIZE * 3,
                end: ED2K_CHUNK_SIZE * 4 - 1,
            },
            GapRange {
                start: ED2K_CHUNK_SIZE * 8 + 4_000_000,
                end: ED2K_CHUNK_SIZE * 10 - 1,
            },
            GapRange {
                start: ED2K_CHUNK_SIZE * 12,
                end: dl1_size - 1,
            },
        ],
        status: DownloadStatus::Waiting,
        priority: Priority::High,
        category: 1,
        file_type: "Iso".to_string(),
        speed_bps: 0,
        sources_total: 42,
        sources_active: 11,
        active_peers: Vec::new(),
        last_seen_complete: Some(now - 120),
        added_timestamp: now - 86_400,
        raw_tags: Vec::new(),
        bitmap: None,
        is_native_rmdl: false,
    };
    dl1.recompute_completed_from_gaps();
    fs::write(
        temp_dir.join("001.part.met"),
        part_met::write_part_met(&dl1).map_err(|e| io::Error::other(e.to_string()))?,
    )?;

    let dl2_size = ED2K_CHUNK_SIZE * 8 + 1_500_000;
    let mut dl2 = DownloadItem {
        id: 2,
        file_name: "Bach_Goldberg_Variations_FLAC_24bit.tar.gz".to_string(),
        part_file_name: Some("002.part".to_string()),
        source_met_path: None,
        file_hash: ed2k::md4_digest(b"Bach_Goldberg_Variations_FLAC_24bit.tar.gz"),
        part_hashes: (0..9u8).map(|i| ed2k::md4_digest(&[b'b', i])).collect(),
        aich_hash: Some("M9N8B7V6C5X4Z3L2K1J9H8G7F6D5S4A3".to_string()),
        file_size: dl2_size,
        transferred: ED2K_CHUNK_SIZE * 6 + 500_000,
        completed_bytes: 0,
        gaps: vec![GapRange {
            start: ED2K_CHUNK_SIZE * 5,
            end: ED2K_CHUNK_SIZE * 6 + 2_000_000,
        }],
        status: DownloadStatus::Waiting,
        priority: Priority::Normal,
        category: 2,
        file_type: "Arc".to_string(),
        speed_bps: 0,
        sources_total: 18,
        sources_active: 4,
        active_peers: Vec::new(),
        last_seen_complete: Some(now - 3600),
        added_timestamp: now - 172_800,
        raw_tags: Vec::new(),
        bitmap: None,
        is_native_rmdl: false,
    };
    dl2.recompute_completed_from_gaps();
    fs::write(
        temp_dir.join("002.part.met"),
        part_met::write_part_met(&dl2).map_err(|e| io::Error::other(e.to_string()))?,
    )?;

    let dl3_size = ED2K_CHUNK_SIZE * 24 + 512_000;
    let mut dl3 = DownloadItem {
        id: 3,
        file_name: "Big_Buck_Bunny_4K_OpenMovie_60fps.mkv".to_string(),
        part_file_name: Some("003.part".to_string()),
        source_met_path: None,
        file_hash: ed2k::md4_digest(b"Big_Buck_Bunny_4K_OpenMovie_60fps.mkv"),
        part_hashes: (0..25u8).map(|i| ed2k::md4_digest(&[b'v', i])).collect(),
        aich_hash: None,
        file_size: dl3_size,
        transferred: ED2K_CHUNK_SIZE * 4,
        completed_bytes: 0,
        gaps: vec![
            GapRange {
                start: ED2K_CHUNK_SIZE * 2,
                end: ED2K_CHUNK_SIZE * 14 - 1,
            },
            GapRange {
                start: ED2K_CHUNK_SIZE * 16,
                end: dl3_size - 1,
            },
        ],
        status: DownloadStatus::Paused,
        priority: Priority::Low,
        category: 0,
        file_type: "Video".to_string(),
        speed_bps: 0,
        sources_total: 9,
        sources_active: 0,
        active_peers: Vec::new(),
        last_seen_complete: Some(now - 9000),
        added_timestamp: now - 400_000,
        raw_tags: Vec::new(),
        bitmap: None,
        is_native_rmdl: false,
    };
    dl3.recompute_completed_from_gaps();
    fs::write(
        temp_dir.join("003.part.met"),
        part_met::write_part_met(&dl3).map_err(|e| io::Error::other(e.to_string()))?,
    )?;

    let sample_known = vec![
        SharedFile {
            id: 1,
            file_name: "rMule-Reference-Archive.tar.xz".to_string(),
            file_path: Some(incoming_dir.join("rMule-Reference-Archive.tar.xz")),
            file_hash: ed2k::md4_digest(b"rMule-Reference-Archive.tar.xz"),
            part_hashes: vec![ed2k::md4_digest(b"rmule-p0"), ed2k::md4_digest(b"rmule-p1")],
            aich_hash: Some("A1B2C3D4E5F6G7H2J3K4L5M6N7P2Q3R4".to_string()),
            file_size: 14_680_064,
            file_type: "Arc".to_string(),
            priority: Priority::Release,
            requests: 312,
            accepted_requests: 289,
            transferred_total: 1_845_000_000,
            last_modified: now - 600_000,
        },
        SharedFile {
            id: 2,
            file_name: "Rust_Programming_Language_Edition2024.pdf".to_string(),
            file_path: Some(incoming_dir.join("Rust_Programming_Language_Edition2024.pdf")),
            file_hash: ed2k::md4_digest(b"Rust_Programming_Language_Edition2024.pdf"),
            part_hashes: Vec::new(),
            aich_hash: None,
            file_size: 8_421_376,
            file_type: "Doc".to_string(),
            priority: Priority::High,
            requests: 94,
            accepted_requests: 88,
            transferred_total: 612_400_000,
            last_modified: now - 250_000,
        },
        SharedFile {
            id: 3,
            file_name: "Sintel_2010_1080p_CC-BY.mp4".to_string(),
            file_path: Some(incoming_dir.join("Sintel_2010_1080p_CC-BY.mp4")),
            file_hash: ed2k::md4_digest(b"Sintel_2010_1080p_CC-BY.mp4"),
            part_hashes: (0..12u8).map(|i| ed2k::md4_digest(&[b's', i])).collect(),
            aich_hash: Some("Z9Y8X7W6V5U4T3S2R1Q9P8N7M6L5K4J3".to_string()),
            file_size: 112_840_192,
            file_type: "Video".to_string(),
            priority: Priority::Auto,
            requests: 175,
            accepted_requests: 142,
            transferred_total: 4_190_000_000,
            last_modified: now - 90_000,
        },
    ];
    let known_bytes = known_met::write_known_met(&sample_known)
        .map_err(|e| io::Error::other(e.to_string()))?;
    fs::write(dir.join("known.met"), known_bytes)?;

    let sample_nodes: Vec<KadNode> = (0..12u8)
        .map(|i| KadNode {
            kad_id: ed2k::md4_digest(&[b'k', b'a', b'd', i]),
            ip: Ipv4Addr::new(82 + i, 120 + i * 3, 45 + i * 5, 10 + i * 7),
            udp_port: 4672 + u16::from(i) * 10,
            tcp_port: 4662 + u16::from(i) * 10,
            kad_version: if i % 3 == 0 { 9 } else { 8 },
            udp_key: 0xA1B2_0000 + u32::from(i) * 0x1337,
            udp_key_ip: Ipv4Addr::new(192, 168, 1, 10),
            verified: i % 4 != 3,
        })
        .collect();
    let nodes_bytes = nodes_dat::write_nodes_dat_v2(&sample_nodes)
        .map_err(|e| io::Error::other(e.to_string()))?;
    fs::write(dir.join("nodes.dat"), nodes_bytes)?;

    let sample_friends = vec![
        FriendEntry {
            id: 1,
            name: "Alice [rMule Peer]".to_string(),
            user_hash: ed2k::md4_digest(b"alice-rmule-user"),
            last_ip: Some(Ipv4Addr::new(84, 15, 201, 44)),
            last_port: 4662,
            last_seen: now - 1800,
            last_chatted: now - 3600,
            has_friend_slot: true,
            messages: Vec::new(),
        },
        FriendEntry {
            id: 2,
            name: "Bob (Kad Relay)".to_string(),
            user_hash: ed2k::md4_digest(b"bob-kad-relay"),
            last_ip: Some(Ipv4Addr::new(195, 22, 88, 19)),
            last_port: 5000,
            last_seen: now - 43_200,
            last_chatted: 0,
            has_friend_slot: false,
            messages: Vec::new(),
        },
    ];
    let friends_bytes = friends_met::write_friends_met(&sample_friends)
        .map_err(|e| io::Error::other(e.to_string()))?;
    fs::write(dir.join("emfriends.met"), friends_bytes)?;

    fs::write(
        dir.join("shareddir.dat"),
        format!("{}\n/Users/Shared/eD2K-Archive\n", incoming_dir.display()),
    )?;
    fs::write(
        dir.join("addresses.dat"),
        "http://upd.emule-security.org/server.met\nhttp://www.gruk.org/server.met\n",
    )?;
    fs::write(
        dir.join("ipfilter.dat"),
        "000.000.000.000 - 000.255.255.255 , 000 , Bogon / Reserved\n\
         192.000.002.000 - 192.000.002.255 , 000 , TEST-NET-1 Documentation\n\
         198.051.100.000 - 198.051.100.255 , 000 , TEST-NET-2 Documentation\n\
         203.000.113.000 - 203.000.113.255 , 064 , TEST-NET-3 Bogon Range\n",
    )?;

    // staticservers.dat
    fs::write(
        dir.join("staticservers.dat"),
        "176.123.5.89:4725,1,eMule Sunrise\n85.17.116.222:6082,0,ed2k-rust\n",
    )?;

    // clients.met (peer credit database)
    let sample_credits = vec![
        ClientCredit {
            user_hash: ed2k::md4_digest(b"peer-credit-1"),
            uploaded_bytes: 1_200_000_000,
            downloaded_bytes: 4_850_000_000,
            last_seen: now - 600,
            has_public_key: true,
            pub_key_len: 76,
        },
        ClientCredit {
            user_hash: ed2k::md4_digest(b"peer-credit-2"),
            uploaded_bytes: 512_000_000,
            downloaded_bytes: 1_650_000_000,
            last_seen: now - 7200,
            has_public_key: true,
            pub_key_len: 76,
        },
        ClientCredit {
            user_hash: ed2k::md4_digest(b"peer-credit-3"),
            uploaded_bytes: 80_000_000,
            downloaded_bytes: 25_000_000,
            last_seen: now - 86_400,
            has_public_key: false,
            pub_key_len: 0,
        },
    ];
    fs::write(
        dir.join("clients.met"),
        clients_met::write_clients_met(&sample_credits)
            .map_err(|e| io::Error::other(e.to_string()))?,
    )?;

    // known2_64.met (AICH hashsets)
    let sample_aich = vec![
        AichHashSetEntry {
            master_hash_sha1: [0x53u8; 20],
            master_hash_base32: known2_met::encode_base32(&[0x53u8; 20]),
            part_hash_count: 15,
        },
        AichHashSetEntry {
            master_hash_sha1: [0xA7u8; 20],
            master_hash_base32: known2_met::encode_base32(&[0xA7u8; 20]),
            part_hash_count: 12,
        },
    ];
    fs::write(
        dir.join("known2_64.met"),
        known2_met::write_known2_met(&sample_aich)
            .map_err(|e| io::Error::other(e.to_string()))?,
    )?;

    // canceled.met (previously cancelled hashes)
    let sample_cancelled = vec![
        ed2k::md4_digest(b"old-corrupt-release-2024.iso"),
        ed2k::md4_digest(b"duplicate-archive.rar"),
    ];
    fs::write(
        dir.join("canceled.met"),
        cancelled_met::write_cancelled_met(&sample_cancelled)
            .map_err(|e| io::Error::other(e.to_string()))?,
    )?;

    // preferences.dat + cryptkey.dat (permanent client UserHash & Secure Ident key)
    let mut client_hash = ed2k::md4_digest(b"rmule-demo-identity");
    client_hash[5] = 0x0E;
    client_hash[14] = 0x6F;
    fs::write(
        dir.join("preferences.dat"),
        identity::write_preferences_dat(&client_hash)
            .map_err(|e| io::Error::other(e.to_string()))?,
    )?;
    fs::write(dir.join("cryptkey.dat"), [0x30u8; 256])?;

    Ok(())
}
