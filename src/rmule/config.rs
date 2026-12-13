use crate::rmule::model::{DownloadCategory, IpFilterRule, Priority, RMuleConfig};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};

/// Returns rMule's OS-standard configuration directory across macOS, Linux, and Windows.
pub fn default_rmule_dir() -> PathBuf {
    crate::rmule::storage::platform::default_rmule_config_dir()
}

#[derive(Deserialize)]
struct TomlConfig {
    #[serde(flatten)]
    config: RMuleConfig,
    #[serde(default)]
    categories: Vec<DownloadCategory>,
}

#[derive(Serialize)]
struct TomlConfigRef<'a> {
    #[serde(flatten)]
    config: &'a RMuleConfig,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    categories: &'a Vec<DownloadCategory>,
}

/// Parses native rMule TOML configuration (`rmule.toml`).
pub fn parse_rmule_toml(text: &str) -> Result<RMuleConfig, toml::de::Error> {
    let TomlConfig {
        mut config,
        categories,
    } = toml::from_str(text)?;
    config.download_categories = categories;
    Ok(config)
}

/// Serializes `RMuleConfig` into human-readable native TOML (`rmule.toml`).
pub fn format_rmule_toml(cfg: &RMuleConfig) -> String {
    toml::to_string_pretty(&TomlConfigRef {
        config: cfg,
        categories: &cfg.download_categories,
    })
    .unwrap_or_default()
}

/// Persists `rmule.toml` atomically with owner-only (`0600` on Unix) permissions.
pub fn save_rmule_toml_atomic(path: &Path, cfg: &RMuleConfig) -> std::io::Result<()> {
    let text = format_rmule_toml(cfg);
    crate::rmule::storage::platform::write_private_file_atomic(path, text.as_bytes())
}

/// Loads `rmule.toml` from `config_dir`.
pub fn load_rmule_config(config_dir: &Path) -> std::io::Result<(RMuleConfig, Option<PathBuf>)> {
    let toml_path = config_dir.join("rmule.toml");
    let text = match std::fs::read_to_string(&toml_path) {
        Ok(text) => text,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Ok((RMuleConfig::default(), None));
        }
        Err(err) => return Err(err),
    };
    let cfg = parse_rmule_toml(&text)
        .map_err(|err| std::io::Error::new(std::io::ErrorKind::InvalidData, err))?;
    Ok((cfg, Some(toml_path)))
}

/// Parses an INI-style rMule / eD2K configuration file (`rmule.conf` or `amule.conf`).
pub fn parse_ini_conf(text: &str) -> RMuleConfig {
    let mut cfg = RMuleConfig::default();
    let mut section = String::from("rMule");

    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            section = line[1..line.len() - 1].trim().to_string();
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            let key = k.trim();
            let val = v.trim();
            match (section.as_str(), key) {
                ("rMule" | "eMule", "Nick") => cfg.nick = val.to_string(),
                ("rMule" | "eMule", "Port") => {
                    if let Ok(p) = val.parse() {
                        cfg.tcp_port = p;
                    }
                }
                ("rMule" | "eMule", "UDPPort") => {
                    if let Ok(p) = val.parse() {
                        cfg.udp_port = p;
                    }
                }
                ("rMule" | "eMule", "MaxUpload") => {
                    if let Ok(v) = val.parse() {
                        cfg.max_upload_kbps = v;
                    }
                }
                ("rMule" | "eMule", "MaxDownload") => {
                    if let Ok(v) = val.parse() {
                        cfg.max_download_kbps = v;
                    }
                }
                ("rMule" | "eMule", "MaxConnections") => {
                    if let Ok(v) = val.parse() {
                        cfg.max_connections = v;
                    }
                }
                ("rMule" | "eMule", "MaxSourcesPerFile") => {
                    if let Ok(v) = val.parse() {
                        cfg.max_sources_per_file = v;
                    }
                }
                ("rMule" | "eMule", "MinFreeDiskSpaceMB" | "MinFreeDiskSpace") => {
                    if let Ok(v) = val.parse::<u64>() {
                        cfg.min_free_disk_mb = if v > 1_048_576 { v / 1_048_576 } else { v };
                    }
                }
                ("rMule" | "eMule", "CheckDiskspace") => cfg.check_disk_space = parse_bool(val),
                ("rMule" | "eMule", "UDPDisable") => cfg.udp_disabled = parse_bool(val),
                ("rMule" | "eMule", "UPnPEnabled") => cfg.upnp_enabled = parse_bool(val),
                ("rMule" | "eMule", "SlotAllocation") => {
                    if let Ok(v) = val.parse() {
                        cfg.slot_allocation_kbps = v;
                    }
                }
                ("rMule" | "eMule", "MaxConnectionsPerFiveSeconds") => {
                    if let Ok(v) = val.parse() {
                        cfg.max_new_conns_per_5s = v;
                    }
                }
                ("rMule" | "eMule", "DeadServerRetries") => {
                    if let Ok(v) = val.parse() {
                        cfg.dead_server_retries = v;
                    }
                }
                ("rMule" | "eMule", "AutoUpdateServerList") => {
                    cfg.auto_update_server_list = parse_bool(val);
                }
                ("rMule" | "eMule", "SmartIdCheck") => cfg.smart_low_id_check = parse_bool(val),
                ("rMule" | "eMule", "SafeServerConnect") => {
                    cfg.safe_server_connect = parse_bool(val);
                }
                ("rMule" | "eMule", "AutoConnectStaticOnly") => {
                    cfg.auto_connect_static_only = parse_bool(val);
                }
                ("rMule" | "eMule", "ICH") => cfg.ich_aich_enabled = parse_bool(val),
                ("rMule" | "eMule", "AddFilesPaused") => {
                    cfg.add_downloads_paused = parse_bool(val);
                }
                ("rMule" | "eMule", "NewAutoDown") => {
                    cfg.new_downloads_auto_priority = parse_bool(val);
                }
                ("rMule" | "eMule", "NewAutoUp") => {
                    cfg.new_shared_auto_priority = parse_bool(val);
                }
                ("rMule" | "eMule", "AllocateFullFile") => {
                    cfg.allocate_full_file = parse_bool(val);
                }
                ("rMule" | "eMule", "IPFilterServers") => {
                    cfg.ip_filter_servers = parse_bool(val);
                }
                ("rMule" | "eMule", "IPFilterURL") => {
                    cfg.ip_filter_auto_update_url = val.to_string();
                }
                ("rMule" | "eMule", "IsClientCryptLayerSupported") => {
                    cfg.obfuscation_supported = parse_bool(val);
                }
                ("rMule" | "eMule", "IsClientCryptLayerRequested") => {
                    cfg.obfuscation_requested = parse_bool(val);
                }
                ("rMule" | "eMule", "IsClientCryptLayerRequired") => {
                    cfg.obfuscation_required = parse_bool(val);
                }
                ("rMule" | "eMule", "SecureIdent") => {
                    cfg.secure_ident_enabled = parse_bool(val);
                }
                ("rMule" | "eMule", "FilterAllMessages") => {
                    cfg.filter_all_messages = parse_bool(val);
                }
                ("rMule" | "eMule", "FilterMessages") => {
                    cfg.filter_non_friend_messages = parse_bool(val);
                }
                ("rMule" | "eMule", "FilterSomeMessages") => {
                    cfg.filter_keywords = val.to_string();
                }
                ("rMule" | "eMule", "VideoPlayer") => cfg.video_player = val.to_string(),
                ("rMule" | "eMule", "StartMinimized") => cfg.start_minimized = parse_bool(val),
                ("rMule" | "eMule", "ConfirmExit") => cfg.confirm_on_exit = parse_bool(val),
                ("rMule" | "eMule", "QueueSizePref") => {
                    if let Ok(v) = val.parse() {
                        cfg.upload_queue_size = v;
                    }
                }
                ("Proxy", "ProxyEnableProxy") => cfg.proxy_enabled = parse_bool(val),
                ("Proxy", "ProxyHost") => cfg.proxy_host = val.to_string(),
                ("Proxy", "ProxyPort") => {
                    if let Ok(p) = val.parse() {
                        cfg.proxy_port = p;
                    }
                }
                ("Proxy", "ProxyEnablePassword") => cfg.proxy_auth = parse_bool(val),
                ("Proxy", "ProxyUser") => cfg.proxy_user = val.to_string(),
                ("Proxy", "ProxyPassword") => cfg.proxy_password = val.to_string(),
                ("rMule" | "eMule", "IncomingDir") => cfg.incoming_dir = val.to_string(),
                ("rMule" | "eMule", "TempDir") => cfg.temp_dir = val.to_string(),
                ("rMule" | "eMule", "ConnectToED2K") => cfg.connect_ed2k = parse_bool(val),
                ("rMule" | "eMule", "ConnectToKad") => cfg.connect_kad = parse_bool(val),
                ("rMule" | "eMule", "Autoconnect") => cfg.auto_connect = parse_bool(val),
                ("rMule" | "eMule", "Reconnect") => cfg.reconnect = parse_bool(val),
                ("rMule" | "eMule", "IPFilterClients") => cfg.ip_filter_enabled = parse_bool(val),
                ("rMule" | "eMule", "FilterLevel") => {
                    if let Ok(v) = val.parse() {
                        cfg.ip_filter_level = v;
                    }
                }
                ("ExternalConnect", "AcceptExternalConnections") => {
                    cfg.external_connections = parse_bool(val);
                }
                ("ExternalConnect", "ECPort") => {
                    if let Ok(p) = val.parse() {
                        cfg.ec_port = p;
                    }
                }
                ("ExternalConnect", "ECPassword") => {
                    cfg.ec_password = val.to_string();
                }
                ("WebServer", "Enabled") => cfg.web_server_enabled = parse_bool(val),
                ("WebServer", "Port") => {
                    if let Ok(p) = val.parse() {
                        cfg.web_server_port = p;
                    }
                }
                _ => {
                    cfg.extra_sections
                        .entry(section.clone())
                        .or_default()
                        .insert(key.to_string(), val.to_string());
                }
            }
        }
    }

    cfg
}

/// Serializes `RMuleConfig` into rMule's native `rmule.conf` INI format.
pub fn format_rmule_conf(cfg: &RMuleConfig) -> String {
    format_ini_with_section(cfg, "rMule")
}

/// Serializes `RMuleConfig` with a custom main section header (e.g. `rMule` or `eMule`).
pub fn format_ini_with_section(cfg: &RMuleConfig, main_section: &str) -> String {
    let mut out = String::new();
    out.push_str(&format!("[{main_section}]\n"));
    out.push_str(&format!("Nick={}\n", cfg.nick));
    out.push_str(&format!("Port={}\n", cfg.tcp_port));
    out.push_str(&format!("UDPPort={}\n", cfg.udp_port));
    out.push_str(&format!("MaxUpload={}\n", cfg.max_upload_kbps));
    out.push_str(&format!("MaxDownload={}\n", cfg.max_download_kbps));
    out.push_str(&format!("MaxConnections={}\n", cfg.max_connections));
    out.push_str(&format!("MaxSourcesPerFile={}\n", cfg.max_sources_per_file));
    out.push_str(&format!("MinFreeDiskSpaceMB={}\n", cfg.min_free_disk_mb));
    out.push_str(&format!("IncomingDir={}\n", cfg.incoming_dir));
    out.push_str(&format!("TempDir={}\n", cfg.temp_dir));
    out.push_str(&format!("ConnectToED2K={}\n", u8::from(cfg.connect_ed2k)));
    out.push_str(&format!("ConnectToKad={}\n", u8::from(cfg.connect_kad)));
    out.push_str(&format!("Autoconnect={}\n", u8::from(cfg.auto_connect)));
    out.push_str(&format!("Reconnect={}\n", u8::from(cfg.reconnect)));
    out.push_str(&format!(
        "IPFilterClients={}\n",
        u8::from(cfg.ip_filter_enabled)
    ));
    out.push_str(&format!("FilterLevel={}\n", cfg.ip_filter_level));

    if let Some(extra_main) = cfg.extra_sections.get(main_section) {
        for (k, v) in extra_main {
            out.push_str(&format!("{k}={v}\n"));
        }
    }

    out.push_str("\n[ExternalConnect]\n");
    out.push_str(&format!(
        "AcceptExternalConnections={}\n",
        u8::from(cfg.external_connections)
    ));
    out.push_str(&format!("ECPort={}\n", cfg.ec_port));
    if !cfg.ec_password.is_empty() {
        out.push_str(&format!("ECPassword={}\n", cfg.ec_password));
    }

    out.push_str("\n[WebServer]\n");
    out.push_str(&format!("Enabled={}\n", u8::from(cfg.web_server_enabled)));
    out.push_str(&format!("Port={}\n", cfg.web_server_port));

    let extra: BTreeMap<_, _> = cfg
        .extra_sections
        .iter()
        .filter(|(sec, _)| {
            sec.as_str() != main_section
                && sec.as_str() != "rMule"
                && sec.as_str() != "eMule"
                && sec.as_str() != "ExternalConnect"
                && sec.as_str() != "WebServer"
        })
        .collect();
    for (sec, kvs) in extra {
        out.push_str(&format!("\n[{sec}]\n"));
        for (k, v) in kvs {
            out.push_str(&format!("{k}={v}\n"));
        }
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_rmule_toml_roundtrip() {
        let cfg = RMuleConfig {
            nick: "rMule TOML User".to_string(),
            tcp_port: 5662,
            min_free_disk_mb: 1024,
            external_connections: true,
            ec_port: 4712,
            ec_password: "secret".to_string(),
            ..Default::default()
        };

        let encoded = format_rmule_toml(&cfg);
        assert!(encoded.contains("nick = \"rMule TOML User\""));
        assert!(encoded.contains("min_free_disk_mb = 1024"));

        let decoded = parse_rmule_toml(&encoded).expect("parse rmule.toml");
        assert_eq!(decoded.nick, cfg.nick);
        assert_eq!(decoded.tcp_port, 5662);
        assert_eq!(decoded.min_free_disk_mb, 1024);
        assert!(decoded.external_connections);
        assert_eq!(decoded.ec_password, "secret");
    }
}

pub fn parse_line_list(text: &str) -> Vec<String> {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(ToString::to_string)
        .collect()
}

/// Parses PeerGuardian / eD2K `ipfilter.dat` (`start_ip - end_ip , level , description`).
pub fn parse_ipfilter_dat(text: &str) -> Vec<IpFilterRule> {
    let mut rules = Vec::new();
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with("//") {
            continue;
        }
        let parts: Vec<&str> = line.splitn(3, ',').collect();
        if parts.len() < 2 {
            continue;
        }
        let range_part = parts[0].trim();
        let Some((s_ip, e_ip)) = range_part.split_once('-') else {
            continue;
        };
        let Ok(start_ip) = parse_padded_ipv4(s_ip.trim()) else {
            continue;
        };
        let Ok(end_ip) = parse_padded_ipv4(e_ip.trim()) else {
            continue;
        };
        let level = parts[1].trim().parse::<u32>().unwrap_or(0);
        let description = parts
            .get(2)
            .map(|s| s.trim().to_string())
            .unwrap_or_default();
        rules.push(IpFilterRule {
            start_ip,
            end_ip,
            level,
            description,
        });
    }
    rules
}

fn parse_padded_ipv4(s: &str) -> Result<Ipv4Addr, ()> {
    let octets: Vec<u8> = s
        .split('.')
        .map(|part| part.trim().parse::<u8>())
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| ())?;
    if octets.len() != 4 {
        return Err(());
    }
    Ok(Ipv4Addr::new(octets[0], octets[1], octets[2], octets[3]))
}

/// Extracts `[Cat1]..[CatN]` download categories from an `amule.conf` / `rmule.conf` config.
pub fn extract_categories(cfg: &RMuleConfig) -> Vec<DownloadCategory> {
    let mut cats = cfg.download_categories.clone();
    cats.retain(|cat| cat.id != 0);
    for (section, kvs) in &cfg.extra_sections {
        if let Some(num_s) = section.strip_prefix("Cat")
            && let Ok(id) = num_s.parse::<u32>()
            && id > 0
            && !cats.iter().any(|cat| cat.id == id)
        {
            let title = kvs
                .get("Title")
                .cloned()
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| format!("Category {id}"));
            let incoming_dir = kvs.get("Incoming").cloned().unwrap_or_default();
            let comment = kvs.get("Comment").cloned().unwrap_or_default();
            let prio = kvs
                .get("Priority")
                .and_then(|s| s.parse::<u32>().ok())
                .map(Priority::from_ed2k_dl)
                .unwrap_or(Priority::Normal);
            cats.push(DownloadCategory {
                id,
                title,
                incoming_dir,
                comment,
                priority: prio,
            });
        }
    }
    cats.sort_by_key(|c| c.id);
    cats.dedup_by_key(|c| c.id);
    cats
}

fn parse_bool(val: &str) -> bool {
    matches!(
        val.trim().to_ascii_lowercase().as_str(),
        "1" | "true" | "yes" | "on"
    )
}

#[cfg(test)]
mod atomic_config_tests {
    use super::*;

    #[test]
    fn test_native_categories_round_trip_without_changing_config_rpc() {
        let text = r#"
            [[categories]]
            id = 1
            title = "Movies"
            incoming_dir = "movies"
            comment = ""
            priority = "Normal"
        "#;
        let cfg = parse_rmule_toml(text).expect("read native categories");
        let categories = extract_categories(&cfg);
        assert_eq!(categories.len(), 1);
        assert_eq!(categories[0].title, "Movies");

        let encoded = format_rmule_toml(&cfg);
        assert!(encoded.contains("[[categories]]"));
        let decoded = parse_rmule_toml(&encoded).expect("read written native categories");
        assert_eq!(extract_categories(&decoded)[0].incoming_dir, "movies");

        let rpc = serde_json::to_value(&cfg).expect("serialize config for RPC");
        assert!(rpc.get("categories").is_none());
        assert!(rpc.get("download_categories").is_none());
    }

    #[test]
    fn test_save_rmule_toml_atomic_permissions_and_roundtrip() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let path = tmp.path().join("rmule.toml");
        let cfg = RMuleConfig {
            ec_password: "super-secret-ec-pass".to_string(),
            proxy_password: "proxy-secret".to_string(),
            ..Default::default()
        };

        save_rmule_toml_atomic(&path, &cfg).expect("atomic save");
        assert!(path.is_file());
        assert!(!path.with_extension("tmp").exists());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "rmule.toml must be owner-only 0600");
        }

        let (loaded, loaded_path) = load_rmule_config(tmp.path()).expect("load config");
        assert_eq!(loaded_path.as_deref(), Some(path.as_path()));
        assert_eq!(loaded.ec_password, "super-secret-ec-pass");
        assert_eq!(loaded.proxy_password, "proxy-secret");

        // Partial rmule.toml (missing most fields) must preserve set fields via #[serde(default)]
        let partial = parse_rmule_toml("nick = \"PartialUser\"\ntcp_port = 5555\n")
            .expect("partial rmule.toml must parse with defaults");
        assert_eq!(partial.nick, "PartialUser");
        assert_eq!(partial.tcp_port, 5555);
        assert_eq!(partial.udp_port, RMuleConfig::default().udp_port);
    }
}
