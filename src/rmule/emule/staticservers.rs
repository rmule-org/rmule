//! Parser for aMule/eMule `staticservers.dat` (`ip:port,priority,Server Name`).

use crate::rmule::model::{Priority, ServerEntry};
use std::net::Ipv4Addr;

pub fn parse_staticservers_dat(text: &str, start_id: u64) -> Vec<ServerEntry> {
    let mut servers = Vec::new();
    let mut next_id = start_id;

    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with("//") {
            continue;
        }
        let parts: Vec<&str> = line.splitn(3, ',').collect();
        let addr_part = parts[0].trim();
        let Some((host, port_s)) = addr_part.rsplit_once(':') else {
            continue;
        };
        let Ok(port) = port_s.trim().parse::<u16>() else {
            continue;
        };
        let (ip, dyn_ip) = match host.trim().parse::<Ipv4Addr>() {
            Ok(ipv4) => (ipv4, None),
            Err(_) => (Ipv4Addr::UNSPECIFIED, Some(host.trim().to_string())),
        };
        let prio_num = parts
            .get(1)
            .and_then(|s| s.trim().parse::<u32>().ok())
            .unwrap_or(0);
        let name = parts
            .get(2)
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| addr_part.to_string());

        servers.push(ServerEntry {
            id: next_id,
            name,
            description: "Static server (staticservers.dat)".to_string(),
            ip,
            port,
            dyn_ip,
            users: 0,
            max_users: 0,
            low_id_users: 0,
            files: 0,
            soft_files: 0,
            hard_files: 0,
            ping_ms: None,
            fail_count: 0,
            priority: Priority::from_server_pref(prio_num),
            version: String::new(),
            is_static: true,
            connected: false,
            udp_flags: 0,
            aux_ports: None,
        });
        next_id += 1;
    }

    servers
}
