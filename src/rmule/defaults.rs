//! Curated built-in default eD2K servers and official update URLs for fresh rMule startups.

use crate::rmule::model::{KadNode, Priority, ServerEntry};
use std::net::Ipv4Addr;

pub const DEFAULT_SERVER_MET_URL: &str = "http://upd.emule-security.org/server.met";
pub const DEFAULT_NODES_DAT_URL: &str = "http://upd.emule-security.org/nodes.dat";

const EMBEDDED_NODES_DAT: &[u8] = include_bytes!("../../assets/nodes.dat");

/// Returns the built-in Kademlia2 bootstrap routing table parsed from the embedded `nodes.dat`.
pub fn default_kad_nodes() -> Vec<KadNode> {
    crate::rmule::emule::nodes_dat::parse_nodes_dat(EMBEDDED_NODES_DAT)
        .map(|(_, nodes)| nodes)
        .unwrap_or_default()
}

pub fn default_server_urls() -> Vec<String> {
    vec![
        DEFAULT_SERVER_MET_URL.to_string(),
        "http://peerates.net/servers.met".to_string(),
        DEFAULT_NODES_DAT_URL.to_string(),
    ]
}

/// Returns a curated built-in list of well-known public eD2K servers so rMule
/// works out of the box even before importing an aMule/eMule profile.
pub fn default_servers(start_id: u64) -> Vec<ServerEntry> {
    type DefaultServer = (&'static str, &'static str, [u8; 4], u16, Option<&'static str>, Priority, bool);
    let raw: &[DefaultServer] = &[
        (
            "eMule Sunrise",
            "High-availability public eD2K server",
            [176, 123, 5, 89],
            4725,
            None,
            Priority::High,
            true,
        ),
        (
            "emule-qt.org - eNode",
            "Open eNode eD2K server (Over 60M files)",
            [176, 125, 242, 230],
            5555,
            None,
            Priority::High,
            true,
        ),
        (
            "ed2k-rust",
            "Rust-powered public eD2K server",
            [85, 17, 116, 222],
            6082,
            None,
            Priority::High,
            true,
        ),
        (
            "emule-qt.org - BiG BanG eNode",
            "High-capacity eNode server",
            [176, 116, 0, 51],
            6555,
            None,
            Priority::Normal,
            false,
        ),
        (
            "!! Sharing-Devils No.4 !!",
            "https://sharing-devils.to",
            [91, 208, 162, 87],
            4232,
            None,
            Priority::Normal,
            false,
        ),
        (
            "!! Sharing-Devils No.2 !!",
            "https://sharing-devils.to",
            [85, 121, 5, 137],
            4232,
            None,
            Priority::Normal,
            false,
        ),
        (
            "MO-Server",
            "!NFO-Server v18.1",
            [91, 208, 162, 182],
            4232,
            None,
            Priority::Normal,
            false,
        ),
        (
            "Nordic-Server",
            "!NFO-Server v18.1",
            [77, 42, 68, 79],
            4232,
            None,
            Priority::Normal,
            false,
        ),
        (
            "Razorback 4",
            "High-file-count eD2K server",
            [176, 116, 0, 62],
            7555,
            None,
            Priority::Normal,
            false,
        ),
        (
            "!! Sharing-Devils No.1 !!",
            "https://sharing-devils.to",
            [146, 19, 248, 158],
            4325,
            None,
            Priority::Normal,
            false,
        ),
    ];

    raw.iter()
        .enumerate()
        .map(|(i, &(name, desc, ip, port, dyn_ip, priority, is_static))| ServerEntry {
            id: start_id + i as u64,
            name: name.to_string(),
            description: desc.to_string(),
            ip: Ipv4Addr::from(ip),
            port,
            dyn_ip: dyn_ip.map(ToString::to_string),
            users: 0,
            max_users: 0,
            low_id_users: 0,
            files: 0,
            soft_files: 0,
            hard_files: 0,
            ping_ms: None,
            fail_count: 0,
            priority,
            version: String::new(),
            is_static,
            connected: false,
            udp_flags: 0,
            aux_ports: None,
        })
        .collect()
}
