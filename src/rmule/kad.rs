//! Real Kademlia2 (Kad2) UDP bootstrap, iterative XOR-distance node lookup,
//! and keyword search (`KADEMLIA2_BOOTSTRAP_REQ`, `KADEMLIA2_REQ`, `KADEMLIA2_SEARCH_KEY_REQ`).

use crate::rmule::emule::nodes_dat;
use crate::rmule::defaults::DEFAULT_NODES_DAT_URL;
use crate::rmule::ed2k::md4_digest;
use crate::rmule::model::{KadNode, SearchResult, infer_file_type};
use crate::rmule::network::fetch_http_bytes;
use std::collections::{HashMap, HashSet};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

const OP_KADEMLIAHEADER: u8 = 0xE4;
const OP_KADEMLIAPACKEDPROT: u8 = 0xE5;
const MAX_KAD_DECOMPRESSED_BYTES: usize = 256 * 1024;
const KADEMLIA2_BOOTSTRAP_REQ: u8 = 0x01;
const KADEMLIA2_BOOTSTRAP_RES: u8 = 0x09;
const KADEMLIA2_REQ: u8 = 0x21;
const KADEMLIA2_RES: u8 = 0x29;
const KADEMLIA2_SEARCH_KEY_REQ: u8 = 0x33;
const KADEMLIA2_SEARCH_SOURCE_REQ: u8 = 0x34;
const KADEMLIA2_SEARCH_RES: u8 = 0x3B;

/// Unpacks an incoming Kad2 UDP datagram (`0xE4` plain or `0xE5` zlib-compressed)
/// into `(opcode, body)`, enforcing a 256 KiB decompression limit against zip bombs.
pub fn decode_kad_udp_packet(raw: &[u8]) -> Option<(u8, Vec<u8>)> {
    if raw.len() < 2 {
        return None;
    }
    let op = raw[1];
    match raw[0] {
        OP_KADEMLIAHEADER => Some((op, raw[2..].to_vec())),
        OP_KADEMLIAPACKEDPROT => {
            let body = miniz_oxide::inflate::decompress_to_vec_zlib_with_limit(
                &raw[2..],
                MAX_KAD_DECOMPRESSED_BYTES,
            )
            .ok()?;
            Some((op, body))
        }
        _ => None,
    }
}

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
            Ok((n, SocketAddr::V4(src))) => {
                let Some((KADEMLIA2_BOOTSTRAP_RES, body)) = decode_kad_udp_packet(&buf[..n]) else {
                    continue;
                };
                if body.len() < 21 {
                    continue;
                }
                responders.insert(*src.ip());
                let mut sender_id = [0u8; 16];
                sender_id.copy_from_slice(&body[0..16]);
                let sender_tcp = u16::from_le_bytes([body[16], body[17]]);
                let sender_ver = body[18];
                let count = u16::from_le_bytes([body[19], body[20]]) as usize;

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

                for c in parse_kad2_contacts(&body[21..], count) {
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
                0x01 => {
                    if pos + 16 > body.len() {
                        return out;
                    }
                    pos += 16;
                }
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
                0x05 => {
                    if pos + 1 > body.len() {
                        return out;
                    }
                    u_val = Some(u64::from(body[pos]));
                    pos += 1;
                }
                0x06 => {
                    if pos + 2 > body.len() {
                        return out;
                    }
                    let bits = u16::from_le_bytes([body[pos], body[pos + 1]]) as usize;
                    let blen = (bits / 8) + 1;
                    pos += 2;
                    if pos + blen > body.len() {
                        return out;
                    }
                    pos += blen;
                }
                0x07 => {
                    if pos + 4 > body.len() {
                        return out;
                    }
                    let blen = u32::from_le_bytes([
                        body[pos],
                        body[pos + 1],
                        body[pos + 2],
                        body[pos + 3],
                    ]) as usize;
                    pos += 4;
                    if blen > body.len() - pos {
                        return out;
                    }
                    pos += blen;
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
                0x0A => {
                    if pos + 1 > body.len() {
                        return out;
                    }
                    let blen = body[pos] as usize;
                    pos += 1;
                    if pos + blen > body.len() {
                        return out;
                    }
                    pos += blen;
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

/// Tokenizes a Kad search query using eMule's standard keyword delimiters and full Unicode
/// lowercasing (`KadGetKeywordHash` compatibility).
pub fn tokenize_kad_keywords(query: &str) -> Vec<String> {
    const DELIMS: &[char] = &[
        ' ', '.', ',', ':', ';', '/', '\\', '(', ')', '[', ']', '{', '}', '-', '_', '=', '!', '@',
        '#', '$', '%', '^', '&', '*', '+', '~', '\'', '"', '<', '>', '?', '|',
    ];
    query
        .split(|c: char| c.is_whitespace() || DELIMS.contains(&c))
        .map(|s| s.to_lowercase())
        .filter(|s| !s.is_empty())
        .collect()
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
    let keywords = tokenize_kad_keywords(query);
    let Some(primary_keyword) = keywords
        .iter()
        .find(|k| k.chars().count() >= 3)
        .or_else(|| keywords.first())
    else {
        on_update(100, "Empty Kad keyword.".to_string(), Vec::new());
        return;
    };

    let Ok(sock) = UdpSocket::bind("0.0.0.0:0") else {
        on_update(100, "Failed to bind local UDP socket for Kad2 search.".to_string(), Vec::new());
        return;
    };
    let _ = sock.set_read_timeout(Some(Duration::from_millis(160)));

    let target = kad_id_from_md4(&md4_digest(primary_keyword.as_bytes()));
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
                Ok((n, _)) => {
                    if let Some((KADEMLIA2_RES, body)) = decode_kad_udp_packet(&buf[..n])
                        && body.len() >= 17
                    {
                        let cnt = body[16] as usize;
                        for c in parse_kad2_contacts(&body[17..], cnt) {
                            table.entry(c.kad_id).or_insert(c);
                        }
                    }
                }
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
                Ok((n, _)) => {
                    if let Some((KADEMLIA2_SEARCH_RES, body)) = decode_kad_udp_packet(&buf[..n])
                        && body.len() >= 34
                    {
                        let parsed = parse_kad2_search_res(&body);
                        for r in parsed {
                            let fname_lower = r.file_name.to_lowercase();
                            let matches_all_terms =
                                keywords.iter().all(|kw| fname_lower.contains(kw.as_str()));
                            if matches_all_terms
                                && (file_type == "All" || r.file_type.eq_ignore_ascii_case(file_type))
                            {
                                batch.push(r);
                            }
                        }
                    }
                }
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

/// Builds a `KADEMLIA2_SEARCH_SOURCE_REQ` (0xE4, 0x34) packet for `file_hash` and `file_size`.
/// Wire layout: `[0xE4][0x34][target_kad_id: 16B][start_pos: u16 LE = 0][file_size: u64 LE]`.
pub fn build_kad2_search_source_req(file_hash: &[u8; 16], file_size: u64) -> Vec<u8> {
    let target = kad_id_from_md4(file_hash);
    let mut pkt = Vec::with_capacity(28);
    pkt.push(OP_KADEMLIAHEADER);
    pkt.push(KADEMLIA2_SEARCH_SOURCE_REQ);
    pkt.extend_from_slice(&target);
    pkt.extend_from_slice(&0u16.to_le_bytes());
    pkt.extend_from_slice(&file_size.to_le_bytes());
    pkt
}

/// Parses a `KADEMLIA2_SEARCH_RES` (0x3B) payload returned for a file source query,
/// extracting `(Ipv4Addr, tcp_port)` from `TAG_SOURCEIP` (0xFE) and `TAG_SOURCEPORT` (0xFD).
pub fn parse_kad2_source_res(body: &[u8]) -> Vec<(Ipv4Addr, u16)> {
    let mut out = Vec::new();
    if body.len() < 34 {
        return out;
    }
    let count = u16::from_le_bytes([body[32], body[33]]) as usize;
    let mut pos = 34usize;

    for _ in 0..count.min(256) {
        if pos + 17 > body.len() {
            break;
        }
        pos += 16; // source_id
        let tag_count = body[pos] as usize;
        pos += 1;

        let mut source_ip: Option<Ipv4Addr> = None;
        let mut source_port: u16 = 0;

        for _ in 0..tag_count {
            if pos + 3 > body.len() {
                return out;
            }
            let ttype = body[pos];
            pos += 1;
            let name_len = u16::from_le_bytes([body[pos], body[pos + 1]]) as usize;
            pos += 2;
            if pos + name_len > body.len() {
                return out;
            }
            let tid = if name_len == 1 { Some(body[pos]) } else { None };
            pos += name_len;

            let mut u_val: Option<u64> = None;
            match ttype {
                0x01 => {
                    if pos + 16 > body.len() {
                        return out;
                    }
                    pos += 16;
                }
                0x02 => {
                    if pos + 2 > body.len() {
                        return out;
                    }
                    let slen = u16::from_le_bytes([body[pos], body[pos + 1]]) as usize;
                    pos += 2;
                    if pos + slen > body.len() {
                        return out;
                    }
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
                0x05 => {
                    if pos + 1 > body.len() {
                        return out;
                    }
                    u_val = Some(u64::from(body[pos]));
                    pos += 1;
                }
                0x06 => {
                    if pos + 2 > body.len() {
                        return out;
                    }
                    let bits = u16::from_le_bytes([body[pos], body[pos + 1]]) as usize;
                    let blen = (bits / 8) + 1;
                    pos += 2;
                    if pos + blen > body.len() {
                        return out;
                    }
                    pos += blen;
                }
                0x07 => {
                    if pos + 4 > body.len() {
                        return out;
                    }
                    let blen = u32::from_le_bytes([
                        body[pos],
                        body[pos + 1],
                        body[pos + 2],
                        body[pos + 3],
                    ]) as usize;
                    pos += 4;
                    if blen > body.len() - pos {
                        return out;
                    }
                    pos += blen;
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
                0x0A => {
                    if pos + 1 > body.len() {
                        return out;
                    }
                    let blen = body[pos] as usize;
                    pos += 1;
                    if pos + blen > body.len() {
                        return out;
                    }
                    pos += blen;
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
                Some(0xFE) => {
                    if let Some(v) = u_val {
                        source_ip = Some(ip_from_kad_u32(v as u32));
                    }
                }
                Some(0xFD) => {
                    if let Some(v) = u_val {
                        source_port = v as u16;
                    }
                }
                _ => {}
            }
        }

        if let Some(ip) = source_ip
            && source_port > 0
            && !ip.is_unspecified()
            && !ip.is_loopback()
        {
            out.push((ip, source_port));
        }
    }
    out
}

/// Queries the Kademlia2 DHT for download sources of `file_hash` (`file_size`)
/// using iterative XOR routing followed by `KADEMLIA2_SEARCH_SOURCE_REQ` (0x34).
pub fn query_kad2_sources(
    seed_nodes: &[KadNode],
    file_hash: &[u8; 16],
    file_size: u64,
    cancel: &AtomicBool,
) -> Vec<(Ipv4Addr, u16)> {
    if seed_nodes.is_empty() || cancel.load(Ordering::Acquire) {
        return Vec::new();
    }
    let Ok(sock) = UdpSocket::bind("0.0.0.0:0") else {
        return Vec::new();
    };
    let _ = sock.set_read_timeout(Some(Duration::from_millis(120)));

    let target = kad_id_from_md4(file_hash);
    let mut table: HashMap<[u8; 16], KadNode> = HashMap::new();
    for n in seed_nodes {
        table.insert(n.kad_id, n.clone());
    }
    let mut queried: HashSet<[u8; 16]> = HashSet::new();
    let mut buf = [0u8; 65535];

    // 3 fast routing hops converging on the file hash's XOR bucket
    for _ in 0..3 {
        if cancel.load(Ordering::Acquire) {
            return Vec::new();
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
            pkt.push(0x02); // FIND_VALUE (2 contacts)
            pkt.extend_from_slice(&target);
            pkt.extend_from_slice(&node.kad_id);
            let _ = sock.send_to(
                &pkt,
                SocketAddr::V4(SocketAddrV4::new(node.ip, node.udp_port)),
            );
            sent += 1;
            if sent >= 8 {
                break;
            }
        }

        let hop_until = Instant::now() + Duration::from_millis(400);
        while Instant::now() < hop_until && !cancel.load(Ordering::Acquire) {
            match sock.recv_from(&mut buf) {
                Ok((n, _)) => {
                    if let Some((KADEMLIA2_RES, body)) = decode_kad_udp_packet(&buf[..n])
                        && body.len() >= 17
                    {
                        let cnt = body[16] as usize;
                        for c in parse_kad2_contacts(&body[17..], cnt) {
                            table.entry(c.kad_id).or_insert(c);
                        }
                    }
                }
                Err(_) => break,
            }
        }
    }

    let mut closest: Vec<KadNode> = table.values().cloned().collect();
    closest.sort_by_key(|n| kad_xor_distance(&n.kad_id, &target));
    let req_pkt = build_kad2_search_source_req(file_hash, file_size);
    for node in closest.iter().take(12) {
        if node.udp_port > 0 {
            let _ = sock.send_to(
                &req_pkt,
                SocketAddr::V4(SocketAddrV4::new(node.ip, node.udp_port)),
            );
        }
    }

    let mut peers = Vec::new();
    let mut seen: HashSet<(Ipv4Addr, u16)> = HashSet::new();
    let deadline = Instant::now() + Duration::from_millis(1200);
    while Instant::now() < deadline && !cancel.load(Ordering::Acquire) {
        match sock.recv_from(&mut buf) {
            Ok((n, _)) => {
                if let Some((KADEMLIA2_SEARCH_RES, body)) = decode_kad_udp_packet(&buf[..n])
                    && body.len() >= 34
                {
                    for p in parse_kad2_source_res(&body) {
                        if seen.insert(p) {
                            peers.push(p);
                        }
                    }
                }
            }
            Err(_) => break,
        }
    }
    peers
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loopback_kad_bootstrap_keyword_lookup_and_source_lookup() {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(8)))
            .unwrap();
        let port = socket.local_addr().unwrap().port();
        let id = [0x61; 16];
        let seed = KadNode {
            kad_id: id,
            ip: Ipv4Addr::LOCALHOST,
            udp_port: port,
            tcp_port: 4662,
            kad_version: 8,
            udp_key: 0,
            udp_key_ip: Ipv4Addr::UNSPECIFIED,
            verified: false,
        };
        let node = std::thread::spawn(move || {
            let mut request = [0u8; 1024];
            let mut completed = false;
            while !completed {
                let (len, peer) = socket.recv_from(&mut request).unwrap();
                assert_eq!(request[0], 0xe4);
                let mut reply = vec![0xe4];
                match request[1] {
                    0x01 => {
                        assert_eq!(len, 2);
                        reply.push(0x09);
                        reply.extend_from_slice(&id);
                        reply.extend_from_slice(&4662u16.to_le_bytes());
                        reply.extend_from_slice(&[8, 0, 0]);
                    }
                    0x21 => {
                        assert_eq!(len, 35);
                        assert_eq!(request[19..35], id);
                        reply.push(0x29);
                        reply.extend_from_slice(&request[3..19]);
                        reply.push(0); // no further contacts
                    }
                    0x33 => {
                        reply.push(0x3b);
                        reply.extend_from_slice(&id);
                        reply.extend_from_slice(&request[2..18]);
                        reply.extend_from_slice(&2u16.to_le_bytes());
                        for (hash, name) in [([1; 16], "sample document.txt"), ([2; 16], "sample.jpg")]
                        {
                            reply.extend_from_slice(&hash);
                            reply.push(3);
                            reply.extend_from_slice(&[0x02, 1, 0, 0x01]);
                            reply.extend_from_slice(&(name.len() as u16).to_le_bytes());
                            reply.extend_from_slice(name.as_bytes());
                            reply.extend_from_slice(&[0x0b, 1, 0, 0x02]);
                            reply.extend_from_slice(&4096u64.to_le_bytes());
                            reply.extend_from_slice(&[0x08, 1, 0, 0x15, 5, 0]);
                        }
                    }
                    0x34 => {
                        assert_eq!(&request[20..28], &4096u64.to_le_bytes());
                        reply.push(0x3b);
                        reply.extend_from_slice(&id);
                        reply.extend_from_slice(&request[2..18]);
                        reply.extend_from_slice(&2u16.to_le_bytes());
                        for hash in [[0x11; 16], [0x22; 16]] {
                            reply.extend_from_slice(&hash);
                            reply.extend_from_slice(&[
                                2, 0x03, 1, 0, 0xfe, 55, 113, 0, 203, 0x08, 1, 0, 0xfd, 0x36, 0x12,
                            ]);
                        }
                        completed = true;
                    }
                    opcode => panic!("unexpected Kad opcode {opcode:x}"),
                }
                socket.send_to(&reply, peer).unwrap();
            }
        });

        let bootstrap = bootstrap_kad2(std::slice::from_ref(&seed));
        assert_eq!(bootstrap.live_responders, 1);
        assert!(bootstrap.discovered_nodes[0].verified);
        assert_eq!(bootstrap.discovered_nodes[0].udp_port, port);
        let cancel = AtomicBool::new(false);
        let mut matches = Vec::new();
        let mut progress = 0;
        run_kad2_keyword_search(
            &bootstrap.discovered_nodes,
            "sample document",
            "All",
            &cancel,
            |pct, _, batch| {
                progress = pct;
                matches.extend(batch);
            },
        );
        assert_eq!(progress, 100);
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0].file_name, "sample document.txt");
        assert_eq!(matches[0].file_size, 4096);
        let sources = query_kad2_sources(&[seed], &[1; 16], 4096, &cancel);
        assert_eq!(sources, [(Ipv4Addr::new(203, 0, 113, 55), 4662)]);
        node.join().unwrap();
    }

    #[test]
    fn test_kad_result_rejects_blob_longer_than_remaining_packet() {
        // One result with a single BLOB tag and no payload bytes.
        let mut body = [0u8; 59];
        body[32..34].copy_from_slice(&1u16.to_le_bytes());
        body[50] = 1;
        body[51..].copy_from_slice(&[0x07, 0x01, 0x00, 0x01, 0xFF, 0xFF, 0xFF, 0xFF]);
        assert!(parse_kad2_search_res(&body).is_empty());
        assert!(parse_kad2_source_res(&body).is_empty());
    }

    #[test]
    fn test_kad2_search_source_req_and_res_parsing() {
        let file_hash = [
            0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF, 0xFE, 0xDC, 0xBA, 0x98, 0x76, 0x54,
            0x32, 0x10,
        ];
        let req = build_kad2_search_source_req(&file_hash, 12_345_678);
        assert_eq!(req.len(), 28);
        assert_eq!(req[0], 0xE4);
        assert_eq!(req[1], 0x34);
        assert_eq!(&req[2..18], &kad_id_from_md4(&file_hash));
        assert_eq!(&req[18..20], &0u16.to_le_bytes());
        assert_eq!(&req[20..28], &12_345_678u64.to_le_bytes());

        // Real KADEMLIA2_SEARCH_RES wire body with 1 source: 203.0.113.55:4662
        let mut body = Vec::new();
        body.extend_from_slice(&[0xAA; 16]); // sender_id
        body.extend_from_slice(&kad_id_from_md4(&file_hash)); // target_id
        body.extend_from_slice(&1u16.to_le_bytes()); // count = 1
        body.extend_from_slice(&[0xBB; 16]); // source_id
        body.push(3); // tag_count = 3
        // TAG_SOURCETYPE (0xFF, u8 = 1)
        body.extend_from_slice(&[0x09, 0x01, 0x00, 0xFF, 0x01]);
        // TAG_SOURCEIP (0xFE, u32 LE where MSB=203, ..., LSB=55)
        let ip_kad = u32::from_be_bytes([203, 0, 113, 55]);
        body.extend_from_slice(&[0x03, 0x01, 0x00, 0xFE]);
        body.extend_from_slice(&ip_kad.to_le_bytes());
        // TAG_SOURCEPORT (0xFD, u16 LE = 4662)
        body.extend_from_slice(&[0x08, 0x01, 0x00, 0xFD]);
        body.extend_from_slice(&4662u16.to_le_bytes());

        let peers = parse_kad2_source_res(&body);
        assert_eq!(peers, vec![(Ipv4Addr::new(203, 0, 113, 55), 4662)]);

        // 0xE5 zlib-compressed Kad2 packet unpacks cleanly to the exact same body
        let compressed = miniz_oxide::deflate::compress_to_vec_zlib(&body, 6);
        let mut packed = vec![OP_KADEMLIAPACKEDPROT, KADEMLIA2_SEARCH_RES];
        packed.extend_from_slice(&compressed);
        let (op, unpacked) = decode_kad_udp_packet(&packed).expect("decompress 0xE5");
        assert_eq!(op, KADEMLIA2_SEARCH_RES);
        assert_eq!(unpacked, body);
        assert_eq!(
            parse_kad2_source_res(&unpacked),
            vec![(Ipv4Addr::new(203, 0, 113, 55), 4662)]
        );

        // Invalid/corrupted 0xE5 stream returns None safely
        assert!(decode_kad_udp_packet(&[OP_KADEMLIAPACKEDPROT, 0x3B, 0xFF, 0x00, 0x11]).is_none());
    }

    #[test]
    fn test_kad_bsob_hash_blob_tags_and_unicode_keyword_tokenization() {
        assert_eq!(
            tokenize_kad_keywords("Ubuntu-24.04_LTS (Über).iso"),
            vec!["ubuntu", "24", "04", "lts", "über", "iso"]
        );

        // KADEMLIA2_SEARCH_RES with BSOB (0x0A), HASH (0x01), BOOL (0x05), BLOB (0x07) BEFORE filename
        let mut body = Vec::new();
        body.extend_from_slice(&[0xAA; 16]); // sender_id
        body.extend_from_slice(&[0xBB; 16]); // target_id
        body.extend_from_slice(&1u16.to_le_bytes()); // count = 1
        body.extend_from_slice(&[0xCC; 16]); // file_hash
        body.push(5); // tag_count = 5
        // 1. BSOB tag (0x0A, len=3)
        body.extend_from_slice(&[0x0A, 0x01, 0x00, 0xF0, 3, 1, 2, 3]);
        // 2. HASH tag (0x01, 16 bytes)
        body.extend_from_slice(&[0x01, 0x01, 0x00, 0xF1]);
        body.extend_from_slice(&[0x55; 16]);
        // 3. BOOL tag (0x05, 1 byte)
        body.extend_from_slice(&[0x05, 0x01, 0x00, 0xF2, 1]);
        // 4. BLOB tag (0x07, u32 len=2)
        body.extend_from_slice(&[0x07, 0x01, 0x00, 0xF3, 2, 0, 0, 0, 0xDE, 0xAD]);
        // 5. FT_FILENAME (0x02, 0x01)
        let name = b"movie.mkv";
        body.extend_from_slice(&[0x02, 0x01, 0x00, 0x01]);
        body.extend_from_slice(&(name.len() as u16).to_le_bytes());
        body.extend_from_slice(name);

        let res = parse_kad2_search_res(&body);
        assert_eq!(res.len(), 1);
        assert_eq!(res[0].file_name, "movie.mkv");
    }
}
