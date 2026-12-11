//! Real Kademlia2 (Kad2) UDP bootstrap, iterative XOR-distance node lookup,
//! and keyword search (`KADEMLIA2_BOOTSTRAP_REQ`, `KADEMLIA2_REQ`, `KADEMLIA2_SEARCH_KEY_REQ`).

use crate::rmule::amule::nodes_dat;
use crate::rmule::defaults::DEFAULT_NODES_DAT_URL;
use crate::rmule::ed2k::md4_digest;
use crate::rmule::model::{KadNode, SearchResult, infer_file_type};
use crate::rmule::network::fetch_http_bytes;
use std::collections::{HashMap, HashSet};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

const OP_KADEMLIAHEADER: u8 = 0xE4;
const KADEMLIA2_BOOTSTRAP_REQ: u8 = 0x01;
const KADEMLIA2_BOOTSTRAP_RES: u8 = 0x09;
const KADEMLIA2_REQ: u8 = 0x21;
const KADEMLIA2_RES: u8 = 0x29;
const KADEMLIA2_SEARCH_KEY_REQ: u8 = 0x33;
const KADEMLIA2_SEARCH_RES: u8 = 0x3B;

/// Converts a standard 16-byte MD4 digest into Kad2 `CUInt128` wire order
/// (four 32-bit big-endian words serialized as little-endian u32s).
pub fn kad_id_from_md4(md4: &[u8; 16]) -> [u8; 16] {
    let mut out = [0u8; 16];
    for i in 0..4 {
        let w = u32::from_be_bytes([
            md4[i * 4],
            md4[i * 4 + 1],
            md4[i * 4 + 2],
            md4[i * 4 + 3],
        ]);
        out[i * 4..i * 4 + 4].copy_from_slice(&w.to_le_bytes());
    }
    out
}

/// Computes the 128-bit Kademlia XOR distance between two Kad2 wire-format IDs.
pub fn kad_xor_distance(a: &[u8; 16], b: &[u8; 16]) -> u128 {
    let mut dist = 0u128;
    for i in 0..4 {
        let wa = u32::from_le_bytes([a[i * 4], a[i * 4 + 1], a[i * 4 + 2], a[i * 4 + 3]]);
        let wb = u32::from_le_bytes([b[i * 4], b[i * 4 + 1], b[i * 4 + 2], b[i * 4 + 3]]);
        dist = (dist << 32) | u128::from(wa ^ wb);
    }
    dist
}

fn ip_from_kad_u32(v: u32) -> Ipv4Addr {
    Ipv4Addr::new(
        ((v >> 24) & 0xFF) as u8,
        ((v >> 16) & 0xFF) as u8,
        ((v >> 8) & 0xFF) as u8,
        (v & 0xFF) as u8,
    )
}

fn parse_kad2_contacts(data: &[u8], count: usize) -> Vec<KadNode> {
    let mut pos = 0usize;
    let mut out = Vec::with_capacity(count.min(64));
    for _ in 0..count {
        if pos + 25 > data.len() {
            break;
        }
        let mut kad_id = [0u8; 16];
        kad_id.copy_from_slice(&data[pos..pos + 16]);
        let ip_u32 = u32::from_le_bytes([
            data[pos + 16],
            data[pos + 17],
            data[pos + 18],
            data[pos + 19],
        ]);
        let udp_port = u16::from_le_bytes([data[pos + 20], data[pos + 21]]);
        let tcp_port = u16::from_le_bytes([data[pos + 22], data[pos + 23]]);
        let version = data[pos + 24];
        pos += 25;

        let ip = ip_from_kad_u32(ip_u32);
        if udp_port > 0 && !ip.is_unspecified() && !ip.is_loopback() {
            out.push(KadNode {
                kad_id,
                ip,
                udp_port,
                tcp_port,
                kad_version: version,
                udp_key: 0,
                udp_key_ip: Ipv4Addr::UNSPECIFIED,
                verified: false,
            });
        }
    }
    out
}

#[derive(Debug, Clone)]
pub struct KadBootstrapResult {
    pub live_responders: usize,
    pub discovered_nodes: Vec<KadNode>,
    pub message: String,
}

/// Bootstraps Kademlia2 over UDP:
/// 1. If `seed_nodes` is empty, fetches `http://upd.emule-security.org/nodes.dat`.
/// 2. Sends `KADEMLIA2_BOOTSTRAP_REQ` (0xE4, 0x01) to up to 28 seed nodes.
/// 3. Collects real `KADEMLIA2_BOOTSTRAP_RES` (0xE4, 0x09) replies, marks responders as verified,
///    and returns all discovered live contacts.
pub fn bootstrap_kad2(seed_nodes: &[KadNode]) -> KadBootstrapResult {
    let mut seeds = seed_nodes.to_vec();
    if seeds.is_empty()
        && let Ok(bytes) = fetch_http_bytes(DEFAULT_NODES_DAT_URL)
        && let Ok((_ver, parsed)) = nodes_dat::parse_nodes_dat(&bytes)
    {
        seeds = parsed;
    }

    if seeds.is_empty() {
        return KadBootstrapResult {
            live_responders: 0,
            discovered_nodes: Vec::new(),
            message: "No Kad seed nodes available (failed fetching default nodes.dat).".to_string(),
        };
    }

    let Ok(sock) = UdpSocket::bind("0.0.0.0:0") else {
        return KadBootstrapResult {
            live_responders: 0,
            discovered_nodes: seeds,
            message: "Failed to bind local UDP socket for Kad2 bootstrap.".to_string(),
        };
    };
    let _ = sock.set_read_timeout(Some(Duration::from_millis(200)));
    let _ = sock.set_write_timeout(Some(Duration::from_millis(500)));

    let req = [OP_KADEMLIAHEADER, KADEMLIA2_BOOTSTRAP_REQ];
    for node in seeds.iter().take(28) {
        if node.udp_port > 0 {
            let target = SocketAddr::V4(SocketAddrV4::new(node.ip, node.udp_port));
            let _ = sock.send_to(&req, target);
        }
    }

    let mut by_id: HashMap<[u8; 16], KadNode> = HashMap::new();
    for n in seeds {
        by_id.insert(n.kad_id, n);
    }

    let mut responders: HashSet<Ipv4Addr> = HashSet::new();
    let mut buf = [0u8; 4096];
    let deadline = Instant::now() + Duration::from_millis(2400);
    while Instant::now() < deadline {
        match sock.recv_from(&mut buf) {
            Ok((n, SocketAddr::V4(src)))
                if n >= 23 && buf[0] == OP_KADEMLIAHEADER && buf[1] == KADEMLIA2_BOOTSTRAP_RES =>
            {
                responders.insert(*src.ip());
                let mut sender_id = [0u8; 16];
                sender_id.copy_from_slice(&buf[2..18]);
                let sender_tcp = u16::from_le_bytes([buf[18], buf[19]]);
                let sender_ver = buf[20];
                let count = u16::from_le_bytes([buf[21], buf[22]]) as usize;

                by_id.insert(
                    sender_id,
                    KadNode {
                        kad_id: sender_id,
                        ip: *src.ip(),
                        udp_port: src.port(),
                        tcp_port: sender_tcp,
                        kad_version: sender_ver,
                        udp_key: 0,
                        udp_key_ip: Ipv4Addr::UNSPECIFIED,
                        verified: true,
                    },
                );

                for c in parse_kad2_contacts(&buf[23..n], count) {
                    by_id.entry(c.kad_id).or_insert(c);
                }
            }
            Ok(_) => {}
            Err(_) => {
                if !responders.is_empty() && deadline.saturating_duration_since(Instant::now()) < Duration::from_millis(800) {
                    break;
                }
            }
        }
    }

    let mut discovered: Vec<KadNode> = by_id.into_values().collect();
    // Keep verified nodes first and cap routing table size cleanly
    discovered.sort_by(|a, b| {
        b.verified
            .cmp(&a.verified)
            .then_with(|| b.kad_version.cmp(&a.kad_version))
    });
    if discovered.len() > 600 {
        discovered.truncate(600);
    }

    let live = responders.len();
    let total = discovered.len();
    let message = if live > 0 {
        format!("Kad2 bootstrapped: {live} live node(s) replied ({total} contacts in routing table).")
    } else {
        format!("Kad2 bootstrap timed out (0/{total} seed nodes replied over UDP).")
    };

    KadBootstrapResult {
        live_responders: live,
        discovered_nodes: discovered,
        message,
    }
}

/// Parses plain `KADEMLIA2_SEARCH_RES` (0xE4, 0x3B) entries into `SearchResult`s.
fn parse_kad2_search_res(body: &[u8]) -> Vec<SearchResult> {
    // Format: [sender_id: 16][target_id: 16][count: u16][entries: (answer_id: 16, tag_count: u8, tags...)]
    if body.len() < 34 {
        return Vec::new();
    }
    let count = u16::from_le_bytes([body[32], body[33]]) as usize;
    let mut pos = 34usize;
    let mut out = Vec::new();

    for _ in 0..count.min(200) {
        if pos + 17 > body.len() {
            break;
        }
        let mut file_hash = [0u8; 16];
        file_hash.copy_from_slice(&body[pos..pos + 16]);
        let ntags = body[pos + 16] as usize;
        pos += 17;

        let mut file_name = String::new();
        let mut file_size = 0u64;
        let mut file_type = String::new();
        let mut sources = 1u32;

        for _ in 0..ntags {
            if pos + 3 > body.len() {
                break;
            }
            let ttype = body[pos];
            pos += 1;
            let nlen = u16::from_le_bytes([body[pos], body[pos + 1]]) as usize;
            pos += 2;
            if pos + nlen > body.len() {
                return out;
            }
            let tid = if nlen == 1 { Some(body[pos]) } else { None };
            pos += nlen;

            let mut s_val = None;
            let mut u_val = None;
            match ttype {
                0x02 => {
                    if pos + 2 > body.len() {
                        return out;
                    }
                    let slen = u16::from_le_bytes([body[pos], body[pos + 1]]) as usize;
                    pos += 2;
                    if pos + slen > body.len() {
                        return out;
                    }
                    s_val = Some(String::from_utf8_lossy(&body[pos..pos + slen]).into_owned());
                    pos += slen;
                }
                0x03 => {
                    if pos + 4 > body.len() {
                        return out;
                    }
                    u_val = Some(u64::from(u32::from_le_bytes([
                        body[pos],
                        body[pos + 1],
                        body[pos + 2],
                        body[pos + 3],
                    ])));
                    pos += 4;
                }
                0x04 => {
                    if pos + 4 > body.len() {
                        return out;
                    }
                    pos += 4;
                }
                0x08 => {
                    if pos + 2 > body.len() {
                        return out;
                    }
                    u_val = Some(u64::from(u16::from_le_bytes([body[pos], body[pos + 1]])));
                    pos += 2;
                }
                0x09 => {
                    if pos + 1 > body.len() {
                        return out;
                    }
                    u_val = Some(u64::from(body[pos]));
                    pos += 1;
                }
                0x0B => {
                    if pos + 8 > body.len() {
                        return out;
                    }
                    u_val = Some(u64::from_le_bytes([
                        body[pos],
                        body[pos + 1],
                        body[pos + 2],
                        body[pos + 3],
                        body[pos + 4],
                        body[pos + 5],
                        body[pos + 6],
                        body[pos + 7],
                    ]));
                    pos += 8;
                }
                _ => return out,
            }

            match tid {
                Some(0x01) => {
                    if let Some(s) = s_val {
                        file_name = s;
                    }
                }
                Some(0x02) => {
                    if let Some(v) = u_val {
                        file_size = v;
                    }
                }
                Some(0x03) => {
                    if let Some(s) = s_val {
                        file_type = s;
                    }
                }
                Some(0x15) => {
                    if let Some(v) = u_val {
                        sources = (v as u32).max(1);
                    }
                }
                _ => {}
            }
        }

        if !file_name.is_empty() {
            if file_type.is_empty() {
                file_type = infer_file_type(&file_name);
            }
            out.push(SearchResult {
                file_name,
                file_size,
                file_hash,
                file_type,
                sources,
                complete_sources: sources,
                origin: "Kad2 DHT".to_string(),
            });
        }
    }
    out
}

/// Performs an iterative Kademlia2 XOR-distance lookup (`KADEMLIA2_REQ` 0x21 -> `0x29`)
/// followed by `KADEMLIA2_SEARCH_KEY_REQ` (0x33) on the closest nodes, streaming progress and results.
pub fn run_kad2_keyword_search<F>(
    seed_nodes: &[KadNode],
    query: &str,
    file_type: &str,
    cancel: &AtomicBool,
    mut on_update: F,
) where
    F: FnMut(u8, String, Vec<SearchResult>),
{
    let keyword = query
        .split_whitespace()
        .next()
        .unwrap_or(query)
        .to_ascii_lowercase();
    if keyword.is_empty() {
        on_update(100, "Empty Kad keyword.".to_string(), Vec::new());
        return;
    }

    let Ok(sock) = UdpSocket::bind("0.0.0.0:0") else {
        on_update(100, "Failed to bind local UDP socket for Kad2 search.".to_string(), Vec::new());
        return;
    };
    let _ = sock.set_read_timeout(Some(Duration::from_millis(160)));

    let target = kad_id_from_md4(&md4_digest(keyword.as_bytes()));
    let mut table: HashMap<[u8; 16], KadNode> = HashMap::new();
    for n in seed_nodes {
        table.insert(n.kad_id, n.clone());
    }
    let mut queried: HashSet<[u8; 16]> = HashSet::new();
    let mut buf = [0u8; 65535];

    // 5 iterative routing hops converging on the keyword's XOR bucket
    let total_hops = 5usize;
    for hop in 1..=total_hops {
        if cancel.load(Ordering::Acquire) {
            on_update(100, "Kad search stopped.".to_string(), Vec::new());
            return;
        }
        let mut closest: Vec<KadNode> = table.values().cloned().collect();
        closest.sort_by_key(|n| kad_xor_distance(&n.kad_id, &target));

        let mut sent = 0usize;
        for node in closest {
            if queried.contains(&node.kad_id) || node.udp_port == 0 {
                continue;
            }
            queried.insert(node.kad_id);
            let mut pkt = Vec::with_capacity(35);
            pkt.push(OP_KADEMLIAHEADER);
            pkt.push(KADEMLIA2_REQ);
            pkt.push(0x0B); // FIND_NODE (11 contacts)
            pkt.extend_from_slice(&target);
            pkt.extend_from_slice(&node.kad_id);
            let _ = sock.send_to(&pkt, SocketAddr::V4(SocketAddrV4::new(node.ip, node.udp_port)));
            sent += 1;
            if sent >= 10 {
                break;
            }
        }

        let hop_until = Instant::now() + Duration::from_millis(650);
        while Instant::now() < hop_until && !cancel.load(Ordering::Acquire) {
            match sock.recv_from(&mut buf) {
                Ok((n, _)) if n >= 19 && buf[0] == OP_KADEMLIAHEADER && buf[1] == KADEMLIA2_RES => {
                    let cnt = buf[18] as usize;
                    for c in parse_kad2_contacts(&buf[19..n], cnt) {
                        table.entry(c.kad_id).or_insert(c);
                    }
                }
                Ok(_) => {}
                Err(_) => break,
            }
        }

        let pct = ((hop * 65) / total_hops) as u8;
        on_update(
            pct,
            format!("Kad2 routing hop {hop}/{total_hops} ({} nodes explored)...", table.len()),
            Vec::new(),
        );
    }

    // Query top 14 closest nodes with KADEMLIA2_SEARCH_KEY_REQ (0x33)
    let mut closest: Vec<KadNode> = table.values().cloned().collect();
    closest.sort_by_key(|n| kad_xor_distance(&n.kad_id, &target));
    let mut search_pkt = Vec::with_capacity(20);
    search_pkt.push(OP_KADEMLIAHEADER);
    search_pkt.push(KADEMLIA2_SEARCH_KEY_REQ);
    search_pkt.extend_from_slice(&target);
    search_pkt.extend_from_slice(&0u16.to_le_bytes());

    for node in closest.iter().take(14) {
        if node.udp_port > 0 {
            let _ = sock.send_to(
                &search_pkt,
                SocketAddr::V4(SocketAddrV4::new(node.ip, node.udp_port)),
            );
        }
    }

    let collect_start = Instant::now();
    let collect_dur = Duration::from_millis(2000);
    while collect_start.elapsed() < collect_dur && !cancel.load(Ordering::Acquire) {
        let mut batch = Vec::new();
        let step = Instant::now() + Duration::from_millis(250);
        while Instant::now() < step && !cancel.load(Ordering::Acquire) {
            match sock.recv_from(&mut buf) {
                Ok((n, _))
                    if n >= 36 && buf[0] == OP_KADEMLIAHEADER && buf[1] == KADEMLIA2_SEARCH_RES =>
                {
                    let parsed = parse_kad2_search_res(&buf[2..n]);
                    for r in parsed {
                        if file_type == "All" || r.file_type.eq_ignore_ascii_case(file_type) {
                            batch.push(r);
                        }
                    }
                }
                Ok(_) => {}
                Err(_) => break,
            }
        }
        let ratio = (collect_start.elapsed().as_secs_f32() / collect_dur.as_secs_f32()).clamp(0.0, 1.0);
        let pct = (65.0 + ratio * 34.0) as u8;
        on_update(
            pct.min(99),
            format!("Querying closest Kad2 nodes ({} nodes in routing table)...", table.len()),
            batch,
        );
    }

    on_update(
        100,
        format!("Kad2 search complete ({} DHT nodes explored).", table.len()),
        Vec::new(),
    );
}
