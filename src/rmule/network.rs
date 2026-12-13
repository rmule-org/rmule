use crate::rmule::model::{RMuleConfig, SearchResult, SharedFile, infer_file_type};
use std::collections::{HashMap, HashSet};
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpStream, ToSocketAddrs, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const OP_EDONKEYHEADER: u8 = 0xE3;
const OP_EMULEPROT: u8 = 0xC5;
const OP_LOGINREQUEST: u8 = 0x01;
const OP_OFFERFILES: u8 = 0x15;
const OP_SEARCHREQUEST: u8 = 0x16;
const OP_GETSOURCES: u8 = 0x19;
const OP_CALLBACKREQUEST: u8 = 0x1C;
const OP_SEARCHRESULT: u8 = 0x33;
const OP_SERVERSTATUS: u8 = 0x34;
const OP_CALLBACKREQUESTED: u8 = 0x35;
const OP_CALLBACK_FAIL: u8 = 0x36;
const OP_SERVERMESSAGE: u8 = 0x38;
const OP_IDCHANGE: u8 = 0x40;
const OP_FOUNDSOURCES: u8 = 0x42;
const OP_GLOBSEARCHREQ2: u8 = 0x92;
const SRV_UDPFLG_EXT_GETFILES: u32 = 0x02;
const OP_GLOBGETSOURCES2: u8 = 0x94;
const OP_GLOBSTATREQ: u8 = 0x96;
const OP_GLOBSTATRES: u8 = 0x97;
const OP_GLOBSEARCHREQ: u8 = 0x98;
const OP_GLOBSEARCHRES: u8 = 0x99;
const OP_GLOBGETSOURCES: u8 = 0x9A;
const OP_GLOBFOUNDSOURCES: u8 = 0x9B;

// Client-to-client P2P opcodes (0xE3 / 0xC5)
const OP_HELLO: u8 = 0x01;
const OP_SENDINGPART: u8 = 0x46;
const OP_REQUESTPARTS: u8 = 0x47;
const OP_HELLOANSWER: u8 = 0x4C;
const OP_SETREQFILEID: u8 = 0x4F;
const OP_FILESTATUS: u8 = 0x50;
const OP_HASHSETREQUEST: u8 = 0x51;
const OP_HASHSETANSWER: u8 = 0x52;
const OP_STARTUPLOADREQ: u8 = 0x54;
const OP_ACCEPTUPLOADREQ: u8 = 0x55;
const OP_REQUESTFILENAME: u8 = 0x58;
const OP_REQFILENAMEANSWER: u8 = 0x59;
const OP_QUEUERANKING: u8 = 0x5C;
const OP_EMULE_QUEUERANKING: u8 = 0x60;
const OP_SENDINGPART_I64: u8 = 0xA2;
const OP_REQUESTPARTS_I64: u8 = 0xA3;

/// Standard eD2K threshold separating LowID (< 2^24) from HighID (>= 2^24).
pub const HIGH_ID_THRESHOLD: u32 = 16_777_216;

/// Compatible client version tag (`CT_EMULE_VERSION` 0xFB): aMule 2.3.3.
const CT_EMULE_VERSION_AMULE_233: u32 = (3 << 24) | (2 << 17) | (3 << 10) | (3 << 7);

/// `CT_EMULE_MISCOPTIONS2` (0xFE): LargeFiles (>4 GiB, bit 4) | SupportCryptLayer (bit 7) | Kad2 (2).
const CT_EMULE_MISCOPTIONS2_LARGEFILES_CRYPT: u32 = (1 << 4) | (1 << 7) | 2;

/// Server TCP capability flags (`CT_SERVER_FLAGS` 0x20):
/// NEWTAGS (0x08) | UNICODE (0x10) | LARGEFILES (0x100) | RELATEDSEARCH (0x200) | TYPETAGINTEGER (0x400).
/// Compression (0x01) is intentionally omitted so server messages & status arrive in plain 0xE3 framing.
const RMULE_SERVER_TCP_FLAGS: u32 = 0x08 | 0x10 | 0x100 | 0x200 | 0x400;
const SRV_TCPFLG_COMPRESSION: u32 = 0x01;

#[derive(Debug, Clone)]
pub struct ServerProbeResult {
    pub server_id: u64,
    pub reachable: bool,
    pub latency_ms: Option<u32>,
    pub client_id: Option<u32>,
    pub is_high_id: bool,
    pub tcp_flags: u32,
    pub users: Option<u32>,
    pub files: Option<u32>,
    pub max_users: Option<u32>,
    pub soft_files: Option<u32>,
    pub hard_files: Option<u32>,
    pub low_id_users: Option<u32>,
    pub server_messages: Vec<String>,
    pub message: String,
}

impl ServerProbeResult {
    fn failed(server_id: u64, message: String) -> Self {
        Self {
            server_id,
            reachable: false,
            latency_ms: None,
            client_id: None,
            is_high_id: false,
            tcp_flags: 0,
            users: None,
            files: None,
            max_users: None,
            soft_files: None,
            hard_files: None,
            low_id_users: None,
            server_messages: Vec::new(),
            message,
        }
    }
}

/// Decoded server-to-client eD2K TCP control packet.
#[derive(Debug, Clone)]
pub enum ServerTcpEvent {
    IdChange { client_id: u32, is_high_id: bool, tcp_flags: u32 },
    ServerStatus { users: u32, files: u32 },
    ServerMessage(String),
    SearchResults(Vec<SearchResult>),
    FoundSources {
        file_hash: [u8; 16],
        peers: Vec<(Ipv4Addr, u16)>,
        low_id_sources: Vec<u32>,
    },
    CallbackRequested {
        requester_ip: Ipv4Addr,
        requester_port: u16,
    },
    CallbackFailed {
        client_id: u32,
    },
}

/// Parses as many complete `0xE3`/`0xC5` eD2K frames as possible from `buf`,
/// draining consumed bytes and returning decoded events.
pub fn drain_ed2k_frames(buf: &mut Vec<u8>) -> Vec<ServerTcpEvent> {
    let mut events = Vec::new();
    let mut pos = 0usize;

    while pos + 5 <= buf.len() {
        let proto = buf[pos];
        if proto != OP_EDONKEYHEADER && proto != OP_EMULEPROT && proto != 0xD4 {
            // Resync past unexpected byte
            pos += 1;
            continue;
        }
        let pkt_len =
            u32::from_le_bytes([buf[pos + 1], buf[pos + 2], buf[pos + 3], buf[pos + 4]]) as usize;
        if pkt_len == 0 || pkt_len > 4 * 1024 * 1024 {
            pos += 1;
            continue;
        }
        if pos + 5 + pkt_len > buf.len() {
            // Incomplete frame; wait for more bytes
            break;
        }

        let opcode = buf[pos + 5];
        let body = &buf[pos + 6..pos + 5 + pkt_len];
        if proto == OP_EDONKEYHEADER {
            match opcode {
                OP_IDCHANGE if body.len() >= 4 => {
                    let cid = u32::from_le_bytes([body[0], body[1], body[2], body[3]]);
                    events.push(ServerTcpEvent::IdChange {
                        client_id: cid,
                        is_high_id: cid >= HIGH_ID_THRESHOLD,
                        tcp_flags: body.get(4..8)
                            .and_then(|flags| flags.try_into().ok())
                            .map_or(0, u32::from_le_bytes),
                    });
                }
                OP_SERVERSTATUS if body.len() >= 8 => {
                    let users = u32::from_le_bytes([body[0], body[1], body[2], body[3]]);
                    let files = u32::from_le_bytes([body[4], body[5], body[6], body[7]]);
                    events.push(ServerTcpEvent::ServerStatus { users, files });
                }
                OP_SERVERMESSAGE if body.len() >= 2 => {
                    let msg_len = u16::from_le_bytes([body[0], body[1]]) as usize;
                    let end = (2 + msg_len).min(body.len());
                    let text = String::from_utf8_lossy(&body[2..end]).trim().to_string();
                    if !text.is_empty() {
                        events.push(ServerTcpEvent::ServerMessage(text));
                    }
                }
                OP_SEARCHRESULT => {
                    let results = parse_search_result_list(body, "Local Server");
                    events.push(ServerTcpEvent::SearchResults(results));
                }
                OP_FOUNDSOURCES => {
                    if let Some((file_hash, peers, low_id_sources)) = parse_found_sources(body) {
                        events.push(ServerTcpEvent::FoundSources {
                            file_hash,
                            peers,
                            low_id_sources,
                        });
                    }
                }
                OP_CALLBACKREQUESTED if body.len() >= 6 => {
                    let requester_ip = Ipv4Addr::new(body[0], body[1], body[2], body[3]);
                    let requester_port = u16::from_le_bytes([body[4], body[5]]);
                    if requester_port > 0 {
                        events.push(ServerTcpEvent::CallbackRequested {
                            requester_ip,
                            requester_port,
                        });
                    }
                }
                OP_CALLBACK_FAIL if body.len() >= 4 => {
                    let client_id = u32::from_le_bytes([body[0], body[1], body[2], body[3]]);
                    events.push(ServerTcpEvent::CallbackFailed { client_id });
                }
                _ => {}
            }
        }
        pos += 5 + pkt_len;
    }

    if pos > 0 {
        buf.drain(0..pos);
    }
    events
}

/// Queries live eD2K server statistics (`users`, `files`, `max_users`, `ping_ms`)
/// using the standard eD2K UDP `OP_GLOBSTATREQ` (0x96) packet on `tcp_port + 4`.
pub fn query_server_udp_stats(server_id: u64, ip: Ipv4Addr, tcp_port: u16) -> ServerProbeResult {
    let Some(udp_port) = tcp_port.checked_add(4) else {
        return ServerProbeResult::failed(
            server_id,
            format!("Invalid UDP port for {ip}:{tcp_port}"),
        );
    };

    let target = SocketAddr::V4(SocketAddrV4::new(ip, udp_port));
    let Ok(sock) = UdpSocket::bind("0.0.0.0:0") else {
        return ServerProbeResult::failed(
            server_id,
            "Failed to bind local UDP socket".to_string(),
        );
    };
    let _ = sock.set_read_timeout(Some(Duration::from_millis(1800)));
    let _ = sock.set_write_timeout(Some(Duration::from_millis(1200)));

    let challenge: u32 = 0x55AA_0000 ^ (server_id as u32) ^ (u32::from(tcp_port) << 8);
    let mut req = [0u8; 6];
    req[0] = OP_EDONKEYHEADER;
    req[1] = OP_GLOBSTATREQ;
    req[2..6].copy_from_slice(&challenge.to_le_bytes());

    let start = Instant::now();
    if let Err(e) = sock.send_to(&req, target) {
        return ServerProbeResult::failed(
            server_id,
            format!("UDP send to {ip}:{udp_port} failed: {e}"),
        );
    }

    let mut resp = [0u8; 512];
    match sock.recv_from(&mut resp) {
        Ok((n, _)) if n >= 14 && resp[0] == OP_EDONKEYHEADER && resp[1] == OP_GLOBSTATRES => {
            let latency_ms = (start.elapsed().as_millis() as u32).max(1);
            let users = u32::from_le_bytes([resp[6], resp[7], resp[8], resp[9]]);
            let files = u32::from_le_bytes([resp[10], resp[11], resp[12], resp[13]]);
            let max_users = (n >= 18)
                .then(|| u32::from_le_bytes([resp[14], resp[15], resp[16], resp[17]]));
            let soft_files = (n >= 22)
                .then(|| u32::from_le_bytes([resp[18], resp[19], resp[20], resp[21]]));
            let hard_files = (n >= 26)
                .then(|| u32::from_le_bytes([resp[22], resp[23], resp[24], resp[25]]));
            let low_id_users = (n >= 34)
                .then(|| u32::from_le_bytes([resp[30], resp[31], resp[32], resp[33]]));

            ServerProbeResult {
                server_id,
                reachable: true,
                latency_ms: Some(latency_ms),
                client_id: None,
                is_high_id: false,
                tcp_flags: 0,
                users: Some(users),
                files: Some(files),
                max_users,
                soft_files,
                hard_files,
                low_id_users,
                server_messages: Vec::new(),
                message: format!(
                    "UDP status {ip}:{udp_port}: {users} users, {files} files ({latency_ms} ms)"
                ),
            }
        }
        Ok((n, _)) => ServerProbeResult::failed(
            server_id,
            format!("Unexpected UDP reply ({n} bytes) from {ip}:{udp_port}"),
        ),
        Err(e) => ServerProbeResult::failed(
            server_id,
            format!("UDP status timeout from {ip}:{udp_port}: {e}"),
        ),
    }
}

/// SOCKS5 proxy configuration (RFC 1928 + optional RFC 1929 username/password authentication).
#[derive(Debug, Clone)]
pub struct Socks5Config {
    pub host: String,
    pub port: u16,
    pub username: Option<String>,
    pub password: Option<String>,
}

impl Socks5Config {
    pub fn from_rmule_config(cfg: &RMuleConfig) -> Option<Self> {
        if !cfg.proxy_enabled || cfg.proxy_host.trim().is_empty() || cfg.proxy_port == 0 {
            return None;
        }
        let (username, password) = if cfg.proxy_auth {
            (
                Some(cfg.proxy_user.clone()),
                Some(cfg.proxy_password.clone()),
            )
        } else {
            (None, None)
        };
        Some(Self {
            host: cfg.proxy_host.trim().to_string(),
            port: cfg.proxy_port,
            username,
            password,
        })
    }
}

/// Connects to `target` either directly or through an RFC 1928 / RFC 1929 SOCKS5 proxy.
pub fn connect_tcp_maybe_socks5(
    target: SocketAddrV4,
    timeout: Duration,
    proxy: Option<&Socks5Config>,
) -> io::Result<TcpStream> {
    let Some(px) = proxy else {
        return TcpStream::connect_timeout(&SocketAddr::V4(target), timeout);
    };

    let proxy_addr = (px.host.as_str(), px.port)
        .to_socket_addrs()?
        .next()
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                format!("Could not resolve SOCKS5 proxy {}:{}", px.host, px.port),
            )
        })?;
    let mut stream = TcpStream::connect_timeout(&proxy_addr, timeout)?;
    let _ = stream.set_nodelay(true);
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));

    let has_auth = px.username.is_some();
    let greeting: Vec<u8> = if has_auth {
        vec![0x05, 0x02, 0x00, 0x02] // SOCKS5: No-Auth (0x00) or User/Pass (0x02)
    } else {
        vec![0x05, 0x01, 0x00] // SOCKS5: No-Auth only
    };
    stream.write_all(&greeting)?;

    let mut method_resp = [0u8; 2];
    stream.read_exact(&mut method_resp)?;
    if method_resp[0] != 0x05 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Invalid SOCKS5 server version",
        ));
    }
    match method_resp[1] {
        0x00 => {} // No authentication required
        0x02 => {
            let user = px.username.as_deref().unwrap_or("").as_bytes();
            let pass = px.password.as_deref().unwrap_or("").as_bytes();
            if user.len() > 255 || pass.len() > 255 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "SOCKS5 username/password exceeds 255 bytes",
                ));
            }
            let mut auth_req = Vec::with_capacity(3 + user.len() + pass.len());
            auth_req.push(0x01); // RFC 1929 subnegotiation version
            auth_req.push(user.len() as u8);
            auth_req.extend_from_slice(user);
            auth_req.push(pass.len() as u8);
            auth_req.extend_from_slice(pass);
            stream.write_all(&auth_req)?;

            let mut auth_resp = [0u8; 2];
            stream.read_exact(&mut auth_resp)?;
            if auth_resp[1] != 0x00 {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "SOCKS5 authentication failed",
                ));
            }
        }
        0xFF => {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "SOCKS5 proxy rejected authentication methods",
            ));
        }
        other => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("Unsupported SOCKS5 auth method: 0x{other:02X}"),
            ));
        }
    }

    // RFC 1928 CONNECT request for IPv4 target
    let octets = target.ip().octets();
    let port_be = target.port().to_be_bytes();
    let req = [
        0x05, 0x01, 0x00, 0x01, octets[0], octets[1], octets[2], octets[3], port_be[0], port_be[1],
    ];
    stream.write_all(&req)?;

    let mut hdr = [0u8; 4];
    stream.read_exact(&mut hdr)?;
    if hdr[0] != 0x05 || hdr[1] != 0x00 {
        return Err(io::Error::other(format!(
            "SOCKS5 CONNECT failed (reply code 0x{:02X})",
            hdr[1]
        )));
    }
    // Drain bound address & port
    match hdr[3] {
        0x01 => {
            let mut skip = [0u8; 6];
            stream.read_exact(&mut skip)?;
        }
        0x03 => {
            let mut len_b = [0u8; 1];
            stream.read_exact(&mut len_b)?;
            let mut skip = vec![0u8; len_b[0] as usize + 2];
            stream.read_exact(&mut skip)?;
        }
        0x04 => {
            let mut skip = [0u8; 18];
            stream.read_exact(&mut skip)?;
        }
        _ => {}
    }
    Ok(stream)
}

/// Connects to an eD2K server over TCP (directly or via SOCKS5), performs the full `OP_LOGINREQUEST` -> `OP_IDCHANGE`
/// handshake, and returns both the login result and the live persistent `TcpStream` on success.
pub fn connect_ed2k_server(
    server_id: u64,
    ip: Ipv4Addr,
    port: u16,
    nick: &str,
    client_port: u16,
    user_hash: Option<[u8; 16]>,
    proxy: Option<&Socks5Config>,
) -> (ServerProbeResult, Option<TcpStream>) {
    let target_v4 = SocketAddrV4::new(ip, port);
    let start = Instant::now();
    let mut stream = match connect_tcp_maybe_socks5(target_v4, Duration::from_secs(3), proxy) {
        Ok(s) => s,
        Err(e) => {
            return (
                ServerProbeResult::failed(
                    server_id,
                    format!("Connection to {ip}:{port} failed: {e}"),
                ),
                None,
            );
        }
    };

    let latency_ms = (start.elapsed().as_millis() as u32).max(1);
    let _ = stream.set_nodelay(true);
    let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
    let _ = stream.set_read_timeout(Some(Duration::from_millis(450)));

    let packet = build_ed2k_login_packet(nick, client_port, user_hash);
    if let Err(e) = stream.write_all(&packet) {
        return (
            ServerProbeResult::failed(
                server_id,
                format!("Failed sending eD2K login to {ip}:{port}: {e}"),
            ),
            None,
        );
    }

    let mut pending = Vec::with_capacity(2048);
    let mut tmp = [0u8; 2048];
    let mut client_id: Option<u32> = None;
    let mut is_high_id = false;
    let mut tcp_flags = 0;
    let mut users: Option<u32> = None;
    let mut files: Option<u32> = None;
    let mut server_messages: Vec<String> = Vec::new();
    let mut fatal_error: Option<String> = None;
    let mut peer_closed = false;

    let mut deadline = Instant::now() + Duration::from_millis(4500);
    while Instant::now() < deadline {
        match stream.read(&mut tmp) {
            Ok(0) => {
                peer_closed = true;
                break;
            }
            Ok(n) => {
                pending.extend_from_slice(&tmp[..n]);
                for ev in drain_ed2k_frames(&mut pending) {
                    match ev {
                        ServerTcpEvent::IdChange {
                            client_id: cid,
                            is_high_id: high,
                            tcp_flags: flags,
                        } => {
                            client_id = Some(cid);
                            is_high_id = high;
                            tcp_flags = flags;
                            // Give the server a short grace window to send OP_SERVERSTATUS / OP_SERVERIDENT
                            let short_deadline = Instant::now() + Duration::from_millis(300);
                            if short_deadline < deadline {
                                deadline = short_deadline;
                            }
                        }
                        ServerTcpEvent::ServerStatus { users: u, files: f } => {
                            users = Some(u);
                            files = Some(f);
                        }
                        ServerTcpEvent::ServerMessage(msg) => {
                            let lower = msg.to_ascii_lowercase();
                            if lower.starts_with("error") {
                                fatal_error = Some(msg.clone());
                            }
                            server_messages.push(msg);
                        }
                        ServerTcpEvent::SearchResults(_)
                        | ServerTcpEvent::FoundSources { .. }
                        | ServerTcpEvent::CallbackRequested { .. }
                        | ServerTcpEvent::CallbackFailed { .. } => {}
                    }
                }
                if client_id.is_some() && users.is_some() {
                    break;
                }
            }
            Err(e)
                if e.kind() == io::ErrorKind::WouldBlock
                    || e.kind() == io::ErrorKind::TimedOut =>
            {
                if client_id.is_some() {
                    break;
                }
            }
            Err(_) => {
                peer_closed = true;
                break;
            }
        }
    }

    if let Some(err_msg) = fatal_error {
        return (
            ServerProbeResult {
                server_id,
                reachable: false,
                latency_ms: Some(latency_ms),
                client_id: None,
                is_high_id: false,
                tcp_flags,
                users,
                files,
                max_users: None,
                soft_files: None,
                hard_files: None,
                low_id_users: None,
                server_messages,
                message: format!("Server {ip}:{port} rejected login: {err_msg}"),
            },
            None,
        );
    }

    let Some(cid) = client_id else {
        let reason = if peer_closed {
            "server closed connection before assigning ClientID"
        } else {
            "timed out waiting for OP_IDCHANGE"
        };
        return (
            ServerProbeResult {
                server_id,
                reachable: false,
                latency_ms: Some(latency_ms),
                client_id: None,
                is_high_id: false,
                tcp_flags,
                users,
                files,
                max_users: None,
                soft_files: None,
                hard_files: None,
                low_id_users: None,
                server_messages,
                message: format!("Login to {ip}:{port} failed: {reason}"),
            },
            None,
        );
    };

    let mut max_users = None;
    let mut soft_files = None;
    let mut hard_files = None;
    let mut low_id_users = None;
    if users.is_none() {
        let udp = query_server_udp_stats(server_id, ip, port);
        if udp.users.is_some() {
            users = udp.users;
            files = udp.files;
            max_users = udp.max_users;
            soft_files = udp.soft_files;
            hard_files = udp.hard_files;
            low_id_users = udp.low_id_users;
        }
    }

    let id_kind = if is_high_id { "HighID" } else { "LowID" };
    let stats_note = match (users, files) {
        (Some(u), Some(f)) => format!(" ({u} users, {f} files, {latency_ms} ms)"),
        _ => format!(" ({latency_ms} ms)"),
    };

    let res = ServerProbeResult {
        server_id,
        reachable: true,
        latency_ms: Some(latency_ms),
        client_id: Some(cid),
        is_high_id,
        tcp_flags,
        users,
        files,
        max_users,
        soft_files,
        hard_files,
        low_id_users,
        server_messages,
        message: format!("Connected to {ip}:{port} — {id_kind} {cid}{stats_note}"),
    };
    (res, Some(stream))
}

/// Performs a TCP connectivity & eD2K login probe against an eD2K server (discarding the socket).
pub fn probe_ed2k_server(
    server_id: u64,
    ip: Ipv4Addr,
    port: u16,
    nick: &str,
    client_port: u16,
) -> ServerProbeResult {
    connect_ed2k_server(server_id, ip, port, nick, client_port, None, None).0
}

/// Builds a standard aMule/eMule-compatible eD2K `OP_LOGINREQUEST` (0x01) TCP frame.
pub fn build_ed2k_login_packet(
    nick: &str,
    tcp_port: u16,
    user_hash_override: Option<[u8; 16]>,
) -> Vec<u8> {
    let mut payload = Vec::new();
    payload.push(OP_LOGINREQUEST);
    let mut user_hash =
        user_hash_override.unwrap_or_else(|| crate::rmule::ed2k::md4_digest(nick.as_bytes()));
    user_hash[5] = 0x0E;
    user_hash[14] = 0x6F;
    payload.extend_from_slice(&user_hash);
    payload.extend_from_slice(&0u32.to_le_bytes());
    payload.extend_from_slice(&tcp_port.to_le_bytes());
    payload.extend_from_slice(&5u32.to_le_bytes());

    let _ = crate::rmule::emule::tag::write_tag(
        &mut payload,
        &crate::rmule::emule::tag::MetTag::id_string(0x01, nick),
    );
    let _ = crate::rmule::emule::tag::write_tag(
        &mut payload,
        &crate::rmule::emule::tag::MetTag::id_u32(0x11, 0x3C),
    );
    let _ = crate::rmule::emule::tag::write_tag(
        &mut payload,
        &crate::rmule::emule::tag::MetTag::id_u32(0x0F, u32::from(tcp_port)),
    );
    let _ = crate::rmule::emule::tag::write_tag(
        &mut payload,
        &crate::rmule::emule::tag::MetTag::id_u32(0x20, RMULE_SERVER_TCP_FLAGS),
    );
    let _ = crate::rmule::emule::tag::write_tag(
        &mut payload,
        &crate::rmule::emule::tag::MetTag::id_u32(0xFB, CT_EMULE_VERSION_AMULE_233),
    );

    let mut frame = Vec::with_capacity(5 + payload.len());
    frame.push(OP_EDONKEYHEADER);
    frame.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    frame.extend_from_slice(&payload);
    frame
}

fn frame_packet(proto: u8, opcode: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(6 + body.len());
    out.push(proto);
    out.extend_from_slice(&((1 + body.len()) as u32).to_le_bytes());
    out.push(opcode);
    out.extend_from_slice(body);
    out
}

/// Encodes an eD2K search expression tree for `OP_SEARCHREQUEST` / `OP_GLOBSEARCHREQ`.
/// Optionally combines keyword search with an `FT_FILETYPE` (0x03) filter via boolean AND.
pub fn build_search_expression(query: &str, file_type: &str) -> Vec<u8> {
    let trimmed = query.trim();
    let qbytes = trimmed.as_bytes();
    let mut expr = Vec::with_capacity(qbytes.len() + 24);
    let ft_filter = match file_type {
        "Video" | "Audio" | "Arc" | "Iso" | "Doc" | "Image" | "Pro" | "emulecollection" => {
            Some(file_type)
        }
        _ => None,
    };

    if ft_filter.is_some() {
        // Boolean AND (0x00, 0x00)
        expr.push(0x00);
        expr.push(0x00);
    }
    // Keyword string node (0x01)
    expr.push(0x01);
    expr.extend_from_slice(&(qbytes.len().min(u16::MAX as usize) as u16).to_le_bytes());
    expr.extend_from_slice(&qbytes[..qbytes.len().min(u16::MAX as usize)]);

    if let Some(ft) = ft_filter {
        // String tag filter node (0x02): [len: u16][val][name_len: u16 = 1][FT_FILETYPE = 0x03]
        let ftb = ft.as_bytes();
        expr.push(0x02);
        expr.extend_from_slice(&(ftb.len() as u16).to_le_bytes());
        expr.extend_from_slice(ftb);
        expr.extend_from_slice(&1u16.to_le_bytes());
        expr.push(0x03);
    }
    expr
}

/// Builds a TCP `OP_SEARCHREQUEST` (0x16) packet for the connected eD2K server.
pub fn build_tcp_search_packet(query: &str, file_type: &str) -> Vec<u8> {
    let expr = build_search_expression(query, file_type);
    frame_packet(OP_EDONKEYHEADER, OP_SEARCHREQUEST, &expr)
}

/// Builds a TCP `OP_GETSOURCES` (0x19) packet for a specific file hash + size.
pub fn build_get_sources_packet(file_hash: &[u8; 16], file_size: u64) -> Vec<u8> {
    let mut body = Vec::with_capacity(28);
    body.extend_from_slice(file_hash);
    if file_size > u32::MAX as u64 {
        body.extend_from_slice(&0u32.to_le_bytes());
        body.extend_from_slice(&file_size.to_le_bytes());
    } else {
        body.extend_from_slice(&(file_size as u32).to_le_bytes());
    }
    frame_packet(OP_EDONKEYHEADER, OP_GETSOURCES, &body)
}

/// Parses a single eD2K search entry starting at `pos` inside `body`, returning `(result, next_pos)`.
fn parse_one_search_entry(
    body: &[u8],
    mut pos: usize,
    origin: &str,
) -> Option<(SearchResult, usize)> {
    if pos + 26 > body.len() {
        return None;
    }
    let mut file_hash = [0u8; 16];
    file_hash.copy_from_slice(&body[pos..pos + 16]);
    // bytes 16..22 are client_id (u32) + port (u16)
    let ntags = u32::from_le_bytes([
        body[pos + 22],
        body[pos + 23],
        body[pos + 24],
        body[pos + 25],
    ]) as usize;
    pos += 26;

    let mut file_name = String::new();
    let mut size_lo: u64 = 0;
    let mut size_hi: u64 = 0;
    let mut file_type = String::new();
    let mut sources: u32 = 0;
    let mut complete_sources: u32 = 0;

    if ntags > 512 {
        return None;
    }

    for _ in 0..ntags {
        if pos >= body.len() {
            break;
        }
        let raw_type = body[pos];
        pos += 1;

        let (tag_id, base_type): (Option<u8>, u8) = if raw_type & 0x80 != 0 {
            if pos >= body.len() {
                return None;
            }
            let tid = body[pos];
            pos += 1;
            (Some(tid), raw_type & 0x7F)
        } else {
            if pos + 2 > body.len() {
                return None;
            }
            let nlen = u16::from_le_bytes([body[pos], body[pos + 1]]) as usize;
            pos += 2;
            if pos + nlen > body.len() {
                return None;
            }
            let tid = if nlen == 1 { Some(body[pos]) } else { None };
            pos += nlen;
            (tid, raw_type)
        };

        let mut str_val: Option<String> = None;
        let mut int_val: Option<u64> = None;

        match base_type {
            0x01 => {
                if pos + 16 > body.len() {
                    return None;
                }
                pos += 16;
            }
            0x02 => {
                if pos + 2 > body.len() {
                    return None;
                }
                let slen = u16::from_le_bytes([body[pos], body[pos + 1]]) as usize;
                pos += 2;
                if pos + slen > body.len() {
                    return None;
                }
                str_val = Some(String::from_utf8_lossy(&body[pos..pos + slen]).into_owned());
                pos += slen;
            }
            0x03 => {
                if pos + 4 > body.len() {
                    return None;
                }
                int_val = Some(u64::from(u32::from_le_bytes([
                    body[pos],
                    body[pos + 1],
                    body[pos + 2],
                    body[pos + 3],
                ])));
                pos += 4;
            }
            0x04 => {
                if pos + 4 > body.len() {
                    return None;
                }
                pos += 4;
            }
            0x05 => {
                if pos + 1 > body.len() {
                    return None;
                }
                int_val = Some(u64::from(body[pos]));
                pos += 1;
            }
            0x06 => {
                if pos + 2 > body.len() {
                    return None;
                }
                let bits = u16::from_le_bytes([body[pos], body[pos + 1]]) as usize;
                let blen = (bits / 8) + 1;
                pos += 2;
                if pos + blen > body.len() {
                    return None;
                }
                pos += blen;
            }
            0x07 => {
                if pos + 4 > body.len() {
                    return None;
                }
                let blen = u32::from_le_bytes([
                    body[pos],
                    body[pos + 1],
                    body[pos + 2],
                    body[pos + 3],
                ]) as usize;
                pos += 4;
                if blen > body.len() - pos {
                    return None;
                }
                pos += blen;
            }
            0x08 => {
                if pos + 2 > body.len() {
                    return None;
                }
                int_val = Some(u64::from(u16::from_le_bytes([body[pos], body[pos + 1]])));
                pos += 2;
            }
            0x09 => {
                if pos + 1 > body.len() {
                    return None;
                }
                int_val = Some(u64::from(body[pos]));
                pos += 1;
            }
            0x0A => {
                if pos + 1 > body.len() {
                    return None;
                }
                let blen = body[pos] as usize;
                pos += 1;
                if pos + blen > body.len() {
                    return None;
                }
                pos += blen;
            }
            0x0B => {
                if pos + 8 > body.len() {
                    return None;
                }
                int_val = Some(u64::from_le_bytes([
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
            0x11..=0x20 => {
                let slen = (base_type - 0x10) as usize;
                if pos + slen > body.len() {
                    return None;
                }
                str_val = Some(String::from_utf8_lossy(&body[pos..pos + slen]).into_owned());
                pos += slen;
            }
            _ => {
                return None;
            }
        }

        match tag_id {
            Some(0x01) => {
                if let Some(s) = str_val {
                    file_name = s;
                }
            }
            Some(0x02) => {
                if let Some(v) = int_val {
                    size_lo = v;
                }
            }
            Some(0x3A) => {
                if let Some(v) = int_val {
                    size_hi = v;
                }
            }
            Some(0x03) => {
                if let Some(s) = str_val {
                    file_type = s;
                }
            }
            Some(0x15) => {
                if let Some(v) = int_val {
                    sources = v as u32;
                }
            }
            Some(0x30) => {
                if let Some(v) = int_val {
                    complete_sources = v as u32;
                }
            }
            _ => {}
        }
    }

    if file_name.is_empty() {
        return None;
    }
    let file_size = if size_hi > 0 && size_lo <= u32::MAX as u64 {
        (size_hi << 32) | size_lo
    } else {
        size_lo
    };
    if file_type.is_empty() {
        file_type = infer_file_type(&file_name);
    }

    Some((
        SearchResult {
            file_name,
            file_size,
            file_hash,
            file_type,
            sources: sources.max(1),
            complete_sources,
            origin: origin.to_string(),
        },
        pos,
    ))
}

/// Parses TCP `OP_SEARCHRESULT` (0x33) payload: `[count: u32][entries...]`.
pub fn parse_search_result_list(body: &[u8], origin: &str) -> Vec<SearchResult> {
    if body.len() < 4 {
        return Vec::new();
    }
    let count = u32::from_le_bytes([body[0], body[1], body[2], body[3]]) as usize;
    let mut pos = 4usize;
    let mut out = Vec::with_capacity(count.min(256));
    for _ in 0..count.min(400) {
        let Some((item, next_pos)) = parse_one_search_entry(body, pos, origin) else {
            break;
        };
        out.push(item);
        pos = next_pos;
    }
    out
}

/// Parses UDP `OP_GLOBSEARCHRES` (0x99) payload (1 or more search entries;
/// subsequent entries in the same datagram are preceded by the 2-byte `0xE3 0x99` header).
pub fn parse_udp_search_result_packet(body: &[u8], origin: &str) -> Vec<SearchResult> {
    let mut pos = 0usize;
    let mut out = Vec::new();
    while pos + 26 <= body.len() {
        let Some((item, next_pos)) = parse_one_search_entry(body, pos, origin) else {
            break;
        };
        out.push(item);
        if next_pos <= pos {
            break;
        }
        pos = next_pos;
        if pos + 2 <= body.len() && body[pos] == OP_EDONKEYHEADER && body[pos + 1] == OP_GLOBSEARCHRES {
            pos += 2;
        }
    }
    out
}

pub type FoundSources = ([u8; 16], Vec<(Ipv4Addr, u16)>, Vec<u32>);

/// Parses UDP `OP_GLOBFOUNDSOURCES` (0x9B) payload containing 1 or more `[hash][count][peers]`
/// blocks separated by the 2-byte `0xE3 0x9B` header.
pub fn parse_udp_found_sources_packet(body: &[u8]) -> Vec<FoundSources> {
    let mut pos = 0usize;
    let mut out = Vec::new();
    while pos + 17 <= body.len() {
        let count = body[pos + 16] as usize;
        let rec_len = 17 + count * 6;
        if pos + rec_len > body.len() {
            if let Some(parsed) = parse_found_sources(&body[pos..]) {
                out.push(parsed);
            }
            break;
        }
        if let Some(parsed) = parse_found_sources(&body[pos..pos + rec_len]) {
            out.push(parsed);
        }
        pos += rec_len;
        if pos + 2 <= body.len()
            && body[pos] == OP_EDONKEYHEADER
            && body[pos + 1] == OP_GLOBFOUNDSOURCES
        {
            pos += 2;
        }
    }
    out
}

/// Builds a TCP `OP_CALLBACKREQUEST` (0x1C) packet asking the connected eD2K server
/// to instruct a LowID peer (`target_client_id < HIGH_ID_THRESHOLD`) to connect back to us.
pub fn build_callback_request_packet(target_client_id: u32) -> Vec<u8> {
    frame_packet(
        OP_EDONKEYHEADER,
        OP_CALLBACKREQUEST,
        &target_client_id.to_le_bytes(),
    )
}

/// Parses TCP `OP_FOUNDSOURCES` (0x42) payload: `[16-byte hash][count: u8][count * (ip: u32, port: u16)]`.
/// Returns `(file_hash, high_id_peers, low_id_client_ids)`.
pub fn parse_found_sources(body: &[u8]) -> Option<FoundSources> {
    if body.len() < 17 {
        return None;
    }
    let mut file_hash = [0u8; 16];
    file_hash.copy_from_slice(&body[0..16]);
    let count = body[16] as usize;
    let mut peers = Vec::with_capacity(count);
    let mut low_ids = Vec::new();
    for i in 0..count {
        let off = 17 + i * 6;
        if off + 6 > body.len() {
            break;
        }
        let ip_u32 = u32::from_le_bytes([body[off], body[off + 1], body[off + 2], body[off + 3]]);
        let port = u16::from_le_bytes([body[off + 4], body[off + 5]]);
        if ip_u32 >= HIGH_ID_THRESHOLD && port > 0 {
            let ip = Ipv4Addr::new(body[off], body[off + 1], body[off + 2], body[off + 3]);
            peers.push((ip, port));
        } else if ip_u32 > 0 && ip_u32 < HIGH_ID_THRESHOLD {
            low_ids.push(ip_u32);
        }
    }
    Some((file_hash, peers, low_ids))
}

#[derive(Default)]
struct GlobalSearchReplies {
    reports: HashMap<(SocketAddrV4, [u8; 16]), (u32, u32)>,
    totals: HashMap<[u8; 16], SearchResult>,
    responders: HashSet<SocketAddrV4>,
}

impl GlobalSearchReplies {
    fn record(&mut self, server: SocketAddrV4, item: SearchResult) -> Option<SearchResult> {
        const MAX_REPORTS: usize = 100_000;
        let key = (server, item.file_hash);
        if self.reports.len() >= MAX_REPORTS && !self.reports.contains_key(&key) {
            return None;
        }
        let old = self.reports.entry(key).or_default();
        let sources = item.sources.saturating_sub(old.0);
        let complete_sources = item.complete_sources.saturating_sub(old.1);
        old.0 = old.0.max(item.sources);
        old.1 = old.1.max(item.complete_sources);
        match self.totals.entry(item.file_hash) {
            std::collections::hash_map::Entry::Vacant(slot) => Some(slot.insert(item).clone()),
            std::collections::hash_map::Entry::Occupied(mut slot) => {
                if sources == 0 && complete_sources == 0 {
                    return None;
                }
                let total = slot.get_mut();
                total.sources = total.sources.saturating_add(sources);
                total.complete_sources = total.complete_sources.saturating_add(complete_sources);
                Some(total.clone())
            }
        }
    }

    fn collect(
        &mut self,
        sock: &UdpSocket,
        sent_to: &HashMap<SocketAddrV4, &str>,
        duration: Duration,
        cancel: &AtomicBool,
    ) -> Vec<SearchResult> {
        let mut batch = Vec::new();
        let mut buf = [0u8; 65535];
        let deadline = Instant::now() + duration;
        while Instant::now() < deadline && !cancel.load(Ordering::Acquire) {
            match sock.recv_from(&mut buf) {
                Ok((n, SocketAddr::V4(src)))
                    if n >= 2 && buf[0] == OP_EDONKEYHEADER && buf[1] == OP_GLOBSEARCHRES =>
                {
                    if let Some(origin) = sent_to.get(&src) {
                        self.responders.insert(src);
                        for item in parse_udp_search_result_packet(&buf[2..n], origin) {
                            batch.extend(self.record(src, item));
                        }
                    }
                }
                Ok(_) => {}
                Err(_) => break,
            }
        }
        batch
    }
}

/// Queries each eD2K server using its advertised UDP search capability.
/// Each emitted result carries the cumulative source totals across servers.
pub fn run_udp_global_search<F>(
    servers: &[(String, Ipv4Addr, u16, u32)],
    query: &str,
    file_type: &str,
    cancel: &AtomicBool,
    mut on_update: F,
) where
    F: FnMut(u8, String, Vec<SearchResult>),
{
    let Ok(sock) = UdpSocket::bind("0.0.0.0:0") else {
        on_update(100, "Failed to bind local UDP socket.".to_string(), Vec::new());
        return;
    };
    let _ = sock.set_read_timeout(Some(Duration::from_millis(120)));
    let _ = sock.set_write_timeout(Some(Duration::from_millis(800)));

    let expr = build_search_expression(query, file_type);
    let mut pkt_v1 = Vec::with_capacity(2 + expr.len());
    pkt_v1.push(OP_EDONKEYHEADER);
    pkt_v1.push(OP_GLOBSEARCHREQ);
    pkt_v1.extend_from_slice(&expr);

    let mut pkt_v2 = Vec::with_capacity(2 + expr.len());
    pkt_v2.push(OP_EDONKEYHEADER);
    pkt_v2.push(OP_GLOBSEARCHREQ2);
    pkt_v2.extend_from_slice(&expr);

    let mut seen_targets = HashSet::new();
    let targets: Vec<_> = servers
        .iter()
        .filter_map(|(name, ip, tcp_port, flags)| {
            let target = SocketAddrV4::new(*ip, tcp_port.checked_add(4)?);
            seen_targets.insert(target).then_some((name.as_str(), target, *flags))
        })
        .collect();
    if targets.is_empty() {
        on_update(100, "No servers configured for global search.".to_string(), Vec::new());
        return;
    }
    let total = targets.len();
    let mut sent_to = HashMap::new();
    let mut processed = 0;
    let mut replies = GlobalSearchReplies::default();

    // Send staggered queries to servers (2 per tick) while draining incoming results
    for chunk in targets.chunks(2) {
        if cancel.load(Ordering::Acquire) {
            on_update(100, "Search stopped.".to_string(), Vec::new());
            return;
        }
        for &(name, target, flags) in chunk {
            let packet = if flags & SRV_UDPFLG_EXT_GETFILES != 0 { &pkt_v2 } else { &pkt_v1 };
            if sock.send_to(packet, target).is_ok() {
                sent_to.insert(target, name);
            }
        }
        processed += chunk.len();
        let batch = replies.collect(&sock, &sent_to, Duration::from_millis(260), cancel);
        let pct = ((processed * 65) / total).clamp(5, 65) as u8;
        on_update(
            pct,
            format!(
                "Querying global servers ({processed}/{total}, {} responded)...",
                replies.responders.len()
            ),
            batch,
        );
    }

    // Tail window to collect remaining UDP replies smoothly (65% -> 100%)
    let tail_start = Instant::now();
    let tail_duration = Duration::from_millis(2200);
    while tail_start.elapsed() < tail_duration {
        if cancel.load(Ordering::Acquire) {
            on_update(100, "Search stopped.".to_string(), Vec::new());
            return;
        }
        let batch = replies.collect(&sock, &sent_to, Duration::from_millis(250), cancel);
        let elapsed_ratio =
            (tail_start.elapsed().as_secs_f32() / tail_duration.as_secs_f32()).clamp(0.0, 1.0);
        let pct = (65.0 + elapsed_ratio * 34.0) as u8;
        on_update(
            pct.min(99),
            format!(
                "Collecting global results ({}/{} servers responded)...",
                replies.responders.len(),
                total
            ),
            batch,
        );
    }

    on_update(
        100,
        format!(
            "Global search complete ({}/{} servers responded).",
            replies.responders.len(),
            total
        ),
        Vec::new(),
    );
}

/// Queries eD2K servers over UDP (`OP_GLOBGETSOURCES` 0x9A / `OP_GLOBGETSOURCES2` 0x94)
/// for HighID peers hosting `file_hash`.
pub fn query_udp_sources(
    servers: &[(Ipv4Addr, u16)],
    file_hash: &[u8; 16],
    file_size: u64,
) -> Vec<(Ipv4Addr, u16)> {
    let Ok(sock) = UdpSocket::bind("0.0.0.0:0") else {
        return Vec::new();
    };
    let _ = sock.set_read_timeout(Some(Duration::from_millis(180)));

    let mut pkt1 = Vec::with_capacity(18);
    pkt1.push(OP_EDONKEYHEADER);
    pkt1.push(OP_GLOBGETSOURCES);
    pkt1.extend_from_slice(file_hash);

    let mut pkt2 = Vec::with_capacity(26);
    pkt2.push(OP_EDONKEYHEADER);
    pkt2.push(OP_GLOBGETSOURCES2);
    pkt2.extend_from_slice(file_hash);
    if file_size > u32::MAX as u64 {
        pkt2.extend_from_slice(&0u32.to_le_bytes());
        pkt2.extend_from_slice(&file_size.to_le_bytes());
    } else {
        pkt2.extend_from_slice(&(file_size as u32).to_le_bytes());
    }

    for &(ip, tcp_port) in servers {
        if let Some(udp_port) = tcp_port.checked_add(4) {
            let target = SocketAddr::V4(SocketAddrV4::new(ip, udp_port));
            let _ = sock.send_to(&pkt1, target);
            let _ = sock.send_to(&pkt2, target);
        }
    }

    let mut seen = HashSet::new();
    let mut peers = Vec::new();
    let mut buf = [0u8; 4096];
    let deadline = Instant::now() + Duration::from_millis(1500);
    while Instant::now() < deadline {
        match sock.recv_from(&mut buf) {
            Ok((n, _)) if n >= 19 && buf[0] == OP_EDONKEYHEADER && buf[1] == OP_GLOBFOUNDSOURCES => {
                for (h, found, _) in parse_udp_found_sources_packet(&buf[2..n]) {
                    if h == *file_hash {
                        for p in found {
                            if seen.insert(p) {
                                peers.push(p);
                            }
                        }
                    }
                }
            }
            Ok(_) => {}
            Err(_) => break,
        }
    }
    peers
}

/// Progress snapshot reported during an active eD2K peer-to-peer download session.
#[derive(Debug, Clone, Default)]
pub struct PeerTransferUpdate {
    pub bytes_received_delta: u64,
    pub speed_bps: u64,
    pub queue_rank: Option<u16>,
    pub peer_label: String,
    pub user_name: Option<String>,
    pub client_version: Option<String>,
    pub remote_file_name: Option<String>,
    pub available_parts: Option<Vec<bool>>,
}

fn parse_peer_hello_answer(body: &[u8]) -> (Option<String>, Option<String>) {
    // 16-byte hash + 4-byte ID + 2-byte port + 4-byte tag count = 26 bytes
    if body.len() < 26 {
        return (None, None);
    }
    let tag_count = u32::from_le_bytes([body[22], body[23], body[24], body[25]]) as usize;
    let mut off = 26usize;
    let mut nick: Option<String> = None;
    let mut version: Option<String> = None;
    let mut mod_str: Option<String> = None;

    for _ in 0..tag_count.min(32) {
        if off + 3 > body.len() {
            break;
        }
        let tag_type = body[off];
        off += 1;
        let name_len = u16::from_le_bytes([body[off], body[off + 1]]) as usize;
        off += 2;
        if off + name_len > body.len() {
            break;
        }
        let tag_id = if name_len == 1 { body[off] } else { 0 };
        off += name_len;

        match tag_type {
            0x02 => {
                if off + 2 > body.len() {
                    break;
                }
                let slen = u16::from_le_bytes([body[off], body[off + 1]]) as usize;
                off += 2;
                if off + slen > body.len() {
                    break;
                }
                let s = String::from_utf8_lossy(&body[off..off + slen]).trim().to_string();
                off += slen;
                if !s.is_empty() {
                    if tag_id == 0x01 {
                        nick = Some(s);
                    } else if tag_id == 0x55 {
                        mod_str = Some(s);
                    }
                }
            }
            0x03 => {
                if off + 4 > body.len() {
                    break;
                }
                let val = u32::from_le_bytes([body[off], body[off + 1], body[off + 2], body[off + 3]]);
                off += 4;
                if tag_id == 0xFB && val != 0 {
                    let compat = (val >> 24) & 0xFF;
                    let major = (val >> 17) & 0x7F;
                    let minor = (val >> 10) & 0x7F;
                    let update = (val >> 7) & 0x07;
                    version = Some(match compat {
                        0 => format!("eMule v{major}.{minor}{}", (b'a' + (update as u8).min(25)) as char),
                        3 => format!("aMule v{major}.{minor}.{update}"),
                        4 => format!("lPhant v{major}.{minor}"),
                        5 => "eMule Plus".to_string(),
                        _ => format!("eD2K v{major}.{minor}.{update}"),
                    });
                }
            }
            0x08 => {
                if off + 2 > body.len() {
                    break;
                }
                off += 2;
            }
            0x09 => {
                if off + 1 > body.len() {
                    break;
                }
                off += 1;
            }
            0x0B => {
                if off + 8 > body.len() {
                    break;
                }
                off += 8;
            }
            _ => break,
        }
    }

    let final_ver = match (version, mod_str) {
        (Some(v), Some(m)) => Some(format!("{v} [{m}]")),
        (Some(v), None) => Some(v),
        (None, Some(m)) => Some(m),
        (None, None) => None,
    };
    (nick, final_ver)
}

fn parse_filestatus_parts(body: &[u8], expected_chunks: usize) -> Option<Vec<bool>> {
    if body.len() < 18 {
        return None;
    }
    let part_count = u16::from_le_bytes([body[16], body[17]]) as usize;
    if part_count == 0 {
        return Some(vec![true; expected_chunks.max(1)]);
    }
    let needed_bytes = part_count.div_ceil(8);
    if body.len() < 18 + needed_bytes {
        return None;
    }
    let mut parts = Vec::with_capacity(part_count);
    for i in 0..part_count {
        let byte = body[18 + (i / 8)];
        parts.push((byte & (1 << (i % 8))) != 0);
    }
    Some(parts)
}

fn build_peer_hello(nick: &str, client_port: u16, user_hash_override: Option<[u8; 16]>) -> Vec<u8> {
    let mut user_hash =
        user_hash_override.unwrap_or_else(|| crate::rmule::ed2k::md4_digest(nick.as_bytes()));
    user_hash[5] = 0x0E;
    user_hash[14] = 0x6F;

    let mut body = Vec::with_capacity(96);
    body.push(16u8); // user hash length
    body.extend_from_slice(&user_hash);
    body.extend_from_slice(&0u32.to_le_bytes()); // No server-scoped ID is advertised to a direct peer.
    body.extend_from_slice(&client_port.to_le_bytes());
    body.extend_from_slice(&5u32.to_le_bytes()); // 5 tags (includes LargeFiles >4 GiB; no compression)

    let _ = crate::rmule::emule::tag::write_tag(
        &mut body,
        &crate::rmule::emule::tag::MetTag::id_string(0x01, nick),
    );
    let _ = crate::rmule::emule::tag::write_tag(
        &mut body,
        &crate::rmule::emule::tag::MetTag::id_u32(0x11, 0x3C),
    );
    let _ = crate::rmule::emule::tag::write_tag(
        &mut body,
        &crate::rmule::emule::tag::MetTag::id_u32(0x0F, u32::from(client_port)),
    );
    let _ = crate::rmule::emule::tag::write_tag(
        &mut body,
        &crate::rmule::emule::tag::MetTag::id_u32(0xFB, CT_EMULE_VERSION_AMULE_233),
    );
    let _ = crate::rmule::emule::tag::write_tag(
        &mut body,
        &crate::rmule::emule::tag::MetTag::id_u32(0xFE, CT_EMULE_MISCOPTIONS2_LARGEFILES_CRYPT),
    );
    // Server IP (0) + Server Port (0)
    body.extend_from_slice(&0u32.to_le_bytes());
    body.extend_from_slice(&0u16.to_le_bytes());
    frame_packet(OP_EDONKEYHEADER, OP_HELLO, &body)
}

fn received_part_len(start: u64, end: u64, payload_len: usize) -> usize {
    end.saturating_sub(start).min(payload_len as u64) as usize
}

fn build_request_parts(file_hash: &[u8; 16], ranges: &[(u64, u64)], use_i64: bool) -> Vec<u8> {
    let mut starts = [0u64; 3];
    let mut ends = [0u64; 3];
    for (i, &(s, e)) in ranges.iter().take(3).enumerate() {
        starts[i] = s;
        ends[i] = e;
    }
    if use_i64 {
        let mut body = Vec::with_capacity(16 + 48);
        body.extend_from_slice(file_hash);
        for s in starts {
            body.extend_from_slice(&s.to_le_bytes());
        }
        for e in ends {
            body.extend_from_slice(&e.to_le_bytes());
        }
        frame_packet(OP_EMULEPROT, OP_REQUESTPARTS_I64, &body)
    } else {
        let mut body = Vec::with_capacity(16 + 24);
        body.extend_from_slice(file_hash);
        for s in starts {
            body.extend_from_slice(&(s as u32).to_le_bytes());
        }
        for e in ends {
            body.extend_from_slice(&(e as u32).to_le_bytes());
        }
        frame_packet(OP_EDONKEYHEADER, OP_REQUESTPARTS, &body)
    }
}

/// Connects to a single HighID eD2K peer and pulls missing blocks directly into `store` + `snap`.
/// Returns `Ok(bytes_downloaded)` (which may be 0 if peer put us in queue or closed), or `Err` on I/O failure.
#[expect(clippy::too_many_arguments, reason = "Preserve the public single-peer download signature")]
pub fn download_from_peer<F>(
    peer_ip: Ipv4Addr,
    peer_port: u16,
    nick: &str,
    client_port: u16,
    user_hash: Option<[u8; 16]>,
    store: &mut crate::rmule::storage::part_store::PartStore,
    snap: &mut crate::rmule::storage::rmdf::RmdlSnapshot,
    cancel: &AtomicBool,
    mut on_progress: F,
) -> io::Result<u64>
where
    F: FnMut(PeerTransferUpdate, &crate::rmule::storage::rmdf::RmdlSnapshot),
{
    let addr = SocketAddr::V4(SocketAddrV4::new(peer_ip, peer_port));
    let peer_label = format!("{peer_ip}:{peer_port}");
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_millis(2500))?;
    let _ = stream.set_nodelay(true);
    let _ = stream.set_write_timeout(Some(Duration::from_secs(3)));
    let _ = stream.set_read_timeout(Some(Duration::from_millis(400)));

    stream.write_all(&build_peer_hello(nick, client_port, user_hash))?;

    let use_i64 = snap.file_size > u32::MAX as u64;
    let file_hash = snap.ed2k_md4;
    let mut pending = Vec::with_capacity(64 * 1024);
    let mut tmp = [0u8; 32 * 1024];
    let mut in_flight: Vec<(usize, u64, u64)> = Vec::new();
    let mut total_downloaded = 0u64;
    let mut accepted = false;
    let mut hello_done = false;
    let started = Instant::now();
    let mut last_activity = Instant::now();

    let pick_next_blocks = |snap: &crate::rmule::storage::rmdf::RmdlSnapshot| -> Vec<(usize, u64, u64)> {
        let mut ranges = Vec::new();
        for b in 0..snap.bitmap.block_count {
            if !snap.bitmap.is_block_done(b)
                && let Some((s, e)) = snap.bitmap.block_byte_range(b)
            {
                ranges.push((b, s, e));
                if ranges.len() >= 3 {
                    break;
                }
            }
        }
        ranges
    };

    while !cancel.load(Ordering::Acquire) {
        if snap.bitmap.completed_bytes() >= snap.file_size {
            break;
        }
        let idle_limit = if accepted {
            Duration::from_secs(8)
        } else {
            Duration::from_secs(4)
        };
        if last_activity.elapsed() > idle_limit {
            break;
        }

        match stream.read(&mut tmp) {
            Ok(0) => break,
            Ok(n) => {
                last_activity = Instant::now();
                pending.extend_from_slice(&tmp[..n]);

                let mut pos = 0usize;
                while pos + 5 <= pending.len() {
                    let proto = pending[pos];
                    if proto != OP_EDONKEYHEADER && proto != OP_EMULEPROT && proto != 0xD4 {
                        pos += 1;
                        continue;
                    }
                    let plen = u32::from_le_bytes([
                        pending[pos + 1],
                        pending[pos + 2],
                        pending[pos + 3],
                        pending[pos + 4],
                    ]) as usize;
                    if plen == 0 || plen > 2 * 1024 * 1024 {
                        pos += 1;
                        continue;
                    }
                    if pos + 5 + plen > pending.len() {
                        break;
                    }
                    let op = pending[pos + 5];
                    let body = &pending[pos + 6..pos + 5 + plen];

                    match (proto, op) {
                        (OP_EDONKEYHEADER, OP_HELLOANSWER) if !hello_done => {
                            hello_done = true;
                            let _ = stream
                                .write_all(&frame_packet(OP_EDONKEYHEADER, OP_REQUESTFILENAME, &file_hash));
                            let _ = stream
                                .write_all(&frame_packet(OP_EDONKEYHEADER, OP_SETREQFILEID, &file_hash));
                            if snap.bitmap.chunk_count > 1 && snap.ed2k_part_hashes.is_empty() {
                                let _ = stream.write_all(&frame_packet(
                                    OP_EDONKEYHEADER,
                                    OP_HASHSETREQUEST,
                                    &file_hash,
                                ));
                            }
                            let _ = stream
                                .write_all(&frame_packet(OP_EDONKEYHEADER, OP_STARTUPLOADREQ, &file_hash));
                        }
                        (OP_EDONKEYHEADER, OP_HASHSETANSWER) if body.len() >= 18 => {
                            if body[0..16] == file_hash {
                                let cnt = u16::from_le_bytes([body[16], body[17]]) as usize;
                                if body.len() >= 18 + cnt * 16 && snap.ed2k_part_hashes.is_empty() {
                                    let mut hashes = Vec::with_capacity(cnt);
                                    for i in 0..cnt {
                                        let mut h = [0u8; 16];
                                        h.copy_from_slice(&body[18 + i * 16..34 + i * 16]);
                                        hashes.push(h);
                                    }
                                    snap.ed2k_part_hashes = hashes;
                                }
                            }
                        }
                        (OP_EDONKEYHEADER, OP_ACCEPTUPLOADREQ) => {
                            accepted = true;
                            let next = pick_next_blocks(snap);
                            if !next.is_empty() {
                                let req_ranges: Vec<(u64, u64)> =
                                    next.iter().map(|&(_, s, e)| (s, e)).collect();
                                in_flight = next;
                                let _ = stream.write_all(&build_request_parts(
                                    &file_hash,
                                    &req_ranges,
                                    use_i64,
                                ));
                            }
                        }
                        (OP_EDONKEYHEADER, OP_QUEUERANKING)
                        | (OP_EMULEPROT, OP_EMULE_QUEUERANKING) => {
                            let qr = if body.len() >= 2 {
                                Some(u16::from_le_bytes([body[0], body[1]]))
                            } else {
                                None
                            };
                            on_progress(
                                PeerTransferUpdate {
                                    bytes_received_delta: 0,
                                    speed_bps: 0,
                                    queue_rank: qr,
                                    peer_label: peer_label.clone(),
                                    ..Default::default()
                                },
                                snap,
                            );
                            // Don't sit idle in a remote queue when other peers might have open slots
                            if !accepted && total_downloaded == 0 {
                                pos += 5 + plen;
                                pending.drain(0..pos);
                                return Ok(0);
                            }
                        }
                        (OP_EDONKEYHEADER, OP_SENDINGPART) if body.len() >= 24 => {
                            if body[0..16] == file_hash {
                                let start = u64::from(u32::from_le_bytes([
                                    body[16], body[17], body[18], body[19],
                                ]));
                                let end = u64::from(u32::from_le_bytes([
                                    body[20], body[21], body[22], body[23],
                                ]));
                                let payload = &body[24..];
                                let write_len = received_part_len(start, end, payload.len());
                                if write_len > 0 && start + write_len as u64 <= snap.file_size {
                                    let _ = store.write_slice(start, &payload[..write_len], snap);
                                    total_downloaded += write_len as u64;
                                    let elapsed = started.elapsed().as_secs_f64().max(0.05);
                                    on_progress(
                                        PeerTransferUpdate {
                                            bytes_received_delta: write_len as u64,
                                            speed_bps: (total_downloaded as f64 / elapsed) as u64,
                                            queue_rank: None,
                                            peer_label: peer_label.clone(),
                                            ..Default::default()
                                        },
                                        snap,
                                    );
                                }
                            }
                        }
                        (OP_EMULEPROT, OP_SENDINGPART_I64) if body.len() >= 32 => {
                            if body[0..16] == file_hash {
                                let start = u64::from_le_bytes([
                                    body[16], body[17], body[18], body[19], body[20], body[21],
                                    body[22], body[23],
                                ]);
                                let end = u64::from_le_bytes([
                                    body[24], body[25], body[26], body[27], body[28], body[29],
                                    body[30], body[31],
                                ]);
                                let payload = &body[32..];
                                let write_len = received_part_len(start, end, payload.len());
                                if write_len > 0 && start + write_len as u64 <= snap.file_size {
                                    let _ = store.write_slice(start, &payload[..write_len], snap);
                                    total_downloaded += write_len as u64;
                                    let elapsed = started.elapsed().as_secs_f64().max(0.05);
                                    on_progress(
                                        PeerTransferUpdate {
                                            bytes_received_delta: write_len as u64,
                                            speed_bps: (total_downloaded as f64 / elapsed) as u64,
                                            queue_rank: None,
                                            peer_label: peer_label.clone(),
                                            ..Default::default()
                                        },
                                        snap,
                                    );
                                }
                            }
                        }
                        (OP_EDONKEYHEADER, OP_REQFILENAMEANSWER)
                        | (OP_EDONKEYHEADER, OP_FILESTATUS) => {}
                        _ => {}
                    }

                    pos += 5 + plen;
                }
                if pos > 0 {
                    pending.drain(0..pos);
                }

                // Request next batch of missing blocks once all in-flight blocks are filled
                if accepted && snap.bitmap.completed_bytes() < snap.file_size {
                    let all_done = in_flight.iter().all(|&(b_idx, _, _)| snap.bitmap.is_block_done(b_idx));
                    if all_done {
                        let next = pick_next_blocks(snap);
                        if !next.is_empty() {
                            let req_ranges: Vec<(u64, u64)> =
                                next.iter().map(|&(_, s, e)| (s, e)).collect();
                            in_flight = next;
                            let _ = stream.write_all(&build_request_parts(
                                &file_hash,
                                &req_ranges,
                                use_i64,
                            ));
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
            Err(_) => break,
        }
    }

    Ok(total_downloaded)
}

/// Thread-safe shared state for concurrent multi-peer downloading of a single file.
pub struct SharedDownloadContext {
    pub store: crate::rmule::storage::part_store::PartStore,
    pub snap: crate::rmule::storage::rmdf::RmdlSnapshot,
    /// Block indices currently claimed by active peer worker threads.
    pub claimed_blocks: HashSet<usize>,
}

impl SharedDownloadContext {
    pub fn claim_next_blocks(&mut self, max_blocks: usize) -> Vec<(usize, u64, u64)> {
        self.claim_next_blocks_for_peer(max_blocks, None)
    }

    /// Claims up to `max_blocks` unclaimed missing blocks that the peer actually has
    /// according to its `OP_FILESTATUS` chunk bitmap (`peer_parts`).
    pub fn claim_next_blocks_for_peer(
        &mut self,
        max_blocks: usize,
        peer_parts: Option<&[bool]>,
    ) -> Vec<(usize, u64, u64)> {
        let mut ranges = Vec::with_capacity(max_blocks);
        let chunk_size = self.snap.bitmap.chunk_size.max(1);
        for b in 0..self.snap.bitmap.block_count {
            if !self.snap.bitmap.is_block_done(b)
                && !self.claimed_blocks.contains(&b)
                && let Some((s, e)) = self.snap.bitmap.block_byte_range(b)
            {
                if let Some(parts) = peer_parts {
                    let chunk_idx = (s / chunk_size) as usize;
                    if !parts.get(chunk_idx).copied().unwrap_or(false) {
                        continue;
                    }
                }
                self.claimed_blocks.insert(b);
                ranges.push((b, s, e));
                if ranges.len() >= max_blocks {
                    break;
                }
            }
        }
        ranges
    }

    pub fn release_blocks(&mut self, blocks: &[(usize, u64, u64)]) {
        for &(b, _, _) in blocks {
            self.claimed_blocks.remove(&b);
        }
    }
}

/// Returns true iff `[start, end)` is non-empty and completely contained within
/// one of the peer's currently requested `in_flight` block ranges.
pub fn is_within_in_flight(start: u64, end: u64, in_flight: &[(usize, u64, u64)]) -> bool {
    start < end && in_flight.iter().any(|&(_, s, e)| start >= s && end <= e)
}

#[derive(Default)]
pub(crate) struct DownloadRateLimiter {
    next_at: Mutex<Option<Instant>>,
}

impl DownloadRateLimiter {
    fn reserve(&self, now: Instant, bytes: u64, limit_kbps: u32) -> Instant {
        if limit_kbps == 0 || bytes == 0 {
            return now;
        }
        let mut next_at = self.next_at.lock().unwrap();
        let base = next_at.map_or(now, |time| time.max(now));
        let duration = Duration::from_secs_f64(bytes as f64 / (f64::from(limit_kbps) * 1024.0));
        let deadline = base + duration;
        *next_at = Some(deadline);
        deadline
    }

    fn pace(&self, bytes: u64, limit_kbps: u32, cancel: &AtomicBool) {
        let deadline = self.reserve(Instant::now(), bytes, limit_kbps);
        while !cancel.load(Ordering::Acquire) {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break;
            }
            std::thread::sleep(remaining.min(Duration::from_millis(50)));
        }
    }
}

/// invoking `store.maybe_flush_durable(&mut snap)` periodically (every 15s or per 9.28 MiB chunk)
pub(crate) struct PeerDownloadSettings<'a> {
    pub nick: &'a str,
    pub client_port: u16,
    pub user_hash: Option<[u8; 16]>,
    pub max_download_kbps: u32,
    pub proxy: Option<&'a Socks5Config>,
}

/// Pulls unclaimed blocks from a HighID peer using the daemon's shared download limit.
pub(crate) fn download_from_peer_shared<F>(
    target: SocketAddrV4,
    settings: PeerDownloadSettings<'_>,
    rate_limiter: &DownloadRateLimiter,
    shared: &Arc<Mutex<SharedDownloadContext>>,
    cancel: &AtomicBool,
    mut on_progress: F,
) -> io::Result<u64>
where
    F: FnMut(PeerTransferUpdate, &crate::rmule::storage::rmdf::RmdlSnapshot),
{
    let (file_hash, file_size, need_hashset) = {
        let ctx = shared.lock().unwrap();
        (
            ctx.snap.ed2k_md4,
            ctx.snap.file_size,
            ctx.snap.needs_ed2k_hashset(),
        )
    };
    let use_i64 = file_size > u32::MAX as u64;
    let peer_label = target.to_string();
    let mut stream = connect_tcp_maybe_socks5(target, Duration::from_millis(2500), settings.proxy)?;
    let _ = stream.set_nodelay(true);
    let _ = stream.set_write_timeout(Some(Duration::from_secs(3)));
    let _ = stream.set_read_timeout(Some(Duration::from_millis(400)));

    stream.write_all(&build_peer_hello(
        settings.nick,
        settings.client_port,
        settings.user_hash,
    ))?;

    let mut pending = Vec::with_capacity(64 * 1024);
    let mut tmp = [0u8; 32 * 1024];
    let mut in_flight: Vec<(usize, u64, u64)> = Vec::new();
    let mut total_downloaded = 0u64;
    let mut accepted = false;
    let mut hello_done = false;
    let mut peer_available_parts: Option<Vec<bool>> = None;
    let started = Instant::now();
    let mut last_activity = Instant::now();

    let result = (|| -> io::Result<u64> {
        while !cancel.load(Ordering::Acquire) {
            {
                let mut ctx = shared.lock().unwrap();
                let SharedDownloadContext { store, snap, .. } = &mut *ctx;
                let _ = store.maybe_flush_durable(snap);
                if snap.ready_for_verification() {
                    break;
                }
            }

            let idle_limit = if accepted {
                Duration::from_secs(8)
            } else {
                Duration::from_secs(4)
            };
            if last_activity.elapsed() > idle_limit {
                break;
            }

            match stream.read(&mut tmp) {
                Ok(0) => break,
                Ok(n) => {
                    let downloaded_before_read = total_downloaded;
                    pending.extend_from_slice(&tmp[..n]);

                    let mut pos = 0usize;
                    while pos + 5 <= pending.len() {
                        let proto = pending[pos];
                        if proto != OP_EDONKEYHEADER && proto != OP_EMULEPROT && proto != 0xD4 {
                            pos += 1;
                            continue;
                        }
                        let plen = u32::from_le_bytes([
                            pending[pos + 1],
                            pending[pos + 2],
                            pending[pos + 3],
                            pending[pos + 4],
                        ]) as usize;
                        if plen == 0 || plen > 2 * 1024 * 1024 {
                            pos += 1;
                            continue;
                        }
                        if pos + 5 + plen > pending.len() {
                            break;
                        }
                        let op = pending[pos + 5];
                        let body = &pending[pos + 6..pos + 5 + plen];

                        match (proto, op) {
                            (OP_EDONKEYHEADER, OP_HELLOANSWER) if !hello_done => {
                                hello_done = true;
                                let (uname, cver) = parse_peer_hello_answer(body);
                                if uname.is_some() || cver.is_some() {
                                    let ctx = shared.lock().unwrap();
                                    on_progress(
                                        PeerTransferUpdate {
                                            peer_label: peer_label.clone(),
                                            user_name: uname,
                                            client_version: cver,
                                            ..Default::default()
                                        },
                                        &ctx.snap,
                                    );
                                }
                                let _ = stream.write_all(&frame_packet(
                                    OP_EDONKEYHEADER,
                                    OP_REQUESTFILENAME,
                                    &file_hash,
                                ));
                                let _ = stream.write_all(&frame_packet(
                                    OP_EDONKEYHEADER,
                                    OP_SETREQFILEID,
                                    &file_hash,
                                ));
                                if need_hashset {
                                    let _ = stream.write_all(&frame_packet(
                                        OP_EDONKEYHEADER,
                                        OP_HASHSETREQUEST,
                                        &file_hash,
                                    ));
                                }
                                let _ = stream.write_all(&frame_packet(
                                    OP_EDONKEYHEADER,
                                    OP_STARTUPLOADREQ,
                                    &file_hash,
                                ));
                            }
                            (OP_EDONKEYHEADER, OP_HASHSETANSWER) if body.len() >= 18 => {
                                if body[0..16] == file_hash {
                                    let cnt = u16::from_le_bytes([body[16], body[17]]) as usize;
                                    if body.len() >= 18 + cnt * 16 {
                                        let mut ctx = shared.lock().unwrap();
                                        if ctx.snap.ed2k_part_hashes.is_empty() {
                                            let mut hashes = Vec::with_capacity(cnt);
                                            for i in 0..cnt {
                                                let mut h = [0u8; 16];
                                                h.copy_from_slice(
                                                    &body[18 + i * 16..34 + i * 16],
                                                );
                                                hashes.push(h);
                                            }
                                            if crate::rmule::ed2k::verify_ed2k_hashset(
                                                file_size,
                                                &file_hash,
                                                &hashes,
                                            ) {
                                                ctx.snap.ed2k_part_hashes = hashes;
                                            }
                                        }
                                    }
                                }
                            }
                            (OP_EDONKEYHEADER, OP_ACCEPTUPLOADREQ) => {
                                accepted = true;
                                let next = {
                                    let mut ctx = shared.lock().unwrap();
                                    ctx.release_blocks(&in_flight);
                                    ctx.claim_next_blocks_for_peer(3, peer_available_parts.as_deref())
                                };
                                if !next.is_empty() {
                                    let req_ranges: Vec<(u64, u64)> =
                                        next.iter().map(|&(_, s, e)| (s, e)).collect();
                                    in_flight = next;
                                    let _ = stream.write_all(&build_request_parts(
                                        &file_hash,
                                        &req_ranges,
                                        use_i64,
                                    ));
                                }
                            }
                            (OP_EDONKEYHEADER, OP_QUEUERANKING)
                            | (OP_EMULEPROT, OP_EMULE_QUEUERANKING) => {
                                let qr = if body.len() >= 2 {
                                    Some(u16::from_le_bytes([body[0], body[1]]))
                                } else {
                                    None
                                };
                                {
                                    let ctx = shared.lock().unwrap();
                                    on_progress(
                                        PeerTransferUpdate {
                                            bytes_received_delta: 0,
                                            speed_bps: 0,
                                            queue_rank: qr,
                                            peer_label: peer_label.clone(),
                                            ..Default::default()
                                        },
                                        &ctx.snap,
                                    );
                                }
                                if !accepted && total_downloaded == 0 {
                                    return Ok(0);
                                }
                            }
                            (OP_EDONKEYHEADER, OP_SENDINGPART) if body.len() >= 24 => {
                                if body[0..16] == file_hash {
                                    let start = u64::from(u32::from_le_bytes([
                                        body[16], body[17], body[18], body[19],
                                    ]));
                                    let end = u64::from(u32::from_le_bytes([
                                        body[20], body[21], body[22], body[23],
                                    ]));
                                    let payload = &body[24..];
                                    let write_len = received_part_len(start, end, payload.len());
                                    let write_end = start.saturating_add(write_len as u64);
                                    if write_len > 0
                                        && write_end <= file_size
                                        && is_within_in_flight(start, write_end, &in_flight)
                                    {
                                        let mut ctx = shared.lock().unwrap();
                                        let SharedDownloadContext { store, snap, .. } = &mut *ctx;
                                        if let Err(crate::rmule::storage::rmdf::RmdfError::Io(e)) =
                                            store.write_slice(start, &payload[..write_len], snap)
                                            && crate::rmule::storage::platform::is_out_of_space_error(&e)
                                        {
                                            return Err(e);
                                        }
                                        if let Err(crate::rmule::storage::rmdf::RmdfError::Io(e)) =
                                            store.maybe_flush_durable(snap)
                                            && crate::rmule::storage::platform::is_out_of_space_error(&e)
                                        {
                                            return Err(e);
                                        }
                                        total_downloaded += write_len as u64;
                                        let elapsed = started.elapsed().as_secs_f64().max(0.05);
                                        on_progress(
                                            PeerTransferUpdate {
                                                bytes_received_delta: write_len as u64,
                                                speed_bps: (total_downloaded as f64 / elapsed) as u64,
                                                queue_rank: None,
                                                peer_label: peer_label.clone(),
                                                ..Default::default()
                                            },
                                            snap,
                                        );
                                    }
                                }
                            }
                            (OP_EMULEPROT, OP_SENDINGPART_I64) if body.len() >= 32 => {
                                if body[0..16] == file_hash {
                                    let start = u64::from_le_bytes([
                                        body[16], body[17], body[18], body[19], body[20],
                                        body[21], body[22], body[23],
                                    ]);
                                    let end = u64::from_le_bytes([
                                        body[24], body[25], body[26], body[27], body[28],
                                        body[29], body[30], body[31],
                                    ]);
                                    let payload = &body[32..];
                                    let write_len = received_part_len(start, end, payload.len());
                                    let write_end = start.saturating_add(write_len as u64);
                                    if write_len > 0
                                        && write_end <= file_size
                                        && is_within_in_flight(start, write_end, &in_flight)
                                    {
                                        let mut ctx = shared.lock().unwrap();
                                        let SharedDownloadContext { store, snap, .. } = &mut *ctx;
                                        if let Err(crate::rmule::storage::rmdf::RmdfError::Io(e)) =
                                            store.write_slice(start, &payload[..write_len], snap)
                                            && crate::rmule::storage::platform::is_out_of_space_error(&e)
                                        {
                                            return Err(e);
                                        }
                                        if let Err(crate::rmule::storage::rmdf::RmdfError::Io(e)) =
                                            store.maybe_flush_durable(snap)
                                            && crate::rmule::storage::platform::is_out_of_space_error(&e)
                                        {
                                            return Err(e);
                                        }
                                        total_downloaded += write_len as u64;
                                        let elapsed = started.elapsed().as_secs_f64().max(0.05);
                                        on_progress(
                                            PeerTransferUpdate {
                                                bytes_received_delta: write_len as u64,
                                                speed_bps: (total_downloaded as f64 / elapsed) as u64,
                                                queue_rank: None,
                                                peer_label: peer_label.clone(),
                                                ..Default::default()
                                            },
                                            snap,
                                        );
                                    }
                                }
                            }
                            (OP_EDONKEYHEADER, OP_REQFILENAMEANSWER) if body.len() >= 18 => {
                                if body[0..16] == file_hash {
                                    let slen = u16::from_le_bytes([body[16], body[17]]) as usize;
                                    if body.len() >= 18 + slen {
                                        let rname = String::from_utf8_lossy(&body[18..18 + slen])
                                            .trim()
                                            .to_string();
                                        if !rname.is_empty() {
                                            let ctx = shared.lock().unwrap();
                                            on_progress(
                                                PeerTransferUpdate {
                                                    peer_label: peer_label.clone(),
                                                    remote_file_name: Some(rname),
                                                    ..Default::default()
                                                },
                                                &ctx.snap,
                                            );
                                        }
                                    }
                                }
                            }
                            (OP_EDONKEYHEADER, OP_FILESTATUS)
                                if body.len() >= 18 && body[0..16] == file_hash =>
                            {
                                let ctx = shared.lock().unwrap();
                                let expected_chunks = ctx.snap.bitmap.chunk_count;
                                if let Some(parts) = parse_filestatus_parts(body, expected_chunks) {
                                    peer_available_parts = Some(parts.clone());
                                    on_progress(
                                        PeerTransferUpdate {
                                            peer_label: peer_label.clone(),
                                            available_parts: Some(parts),
                                            ..Default::default()
                                        },
                                        &ctx.snap,
                                    );
                                }
                            }
                            _ => {}
                        }
                        pos += 5 + plen;
                    }
                    if pos > 0 {
                        pending.drain(0..pos);
                    }

                    rate_limiter.pace(
                        total_downloaded - downloaded_before_read,
                        settings.max_download_kbps,
                        cancel,
                    );
                    last_activity = Instant::now();

                    // Claim next batch of unclaimed missing blocks once current batch finishes
                    if accepted {
                        let next_opt = {
                            let mut ctx = shared.lock().unwrap();
                            if ctx.snap.ready_for_verification() {
                                None
                            } else if in_flight
                                .iter()
                                .all(|&(b_idx, _, _)| ctx.snap.bitmap.is_block_done(b_idx))
                            {
                                ctx.release_blocks(&in_flight);
                                let next = ctx.claim_next_blocks_for_peer(
                                    3,
                                    peer_available_parts.as_deref(),
                                );
                                if next.is_empty() { None } else { Some(next) }
                            } else {
                                None
                            }
                        };
                        if let Some(next) = next_opt {
                            let req_ranges: Vec<(u64, u64)> =
                                next.iter().map(|&(_, s, e)| (s, e)).collect();
                            in_flight = next;
                            let _ = stream.write_all(&build_request_parts(
                                &file_hash,
                                &req_ranges,
                                use_i64,
                            ));
                        }
                    }
                }
                Err(e)
                    if e.kind() == io::ErrorKind::WouldBlock
                        || e.kind() == io::ErrorKind::TimedOut =>
                {
                    continue;
                }
                Err(_) => break,
            }
        }
        Ok(total_downloaded)
    })();

    // Always release any claimed blocks when this peer session exits
    if !in_flight.is_empty()
        && let Ok(mut ctx) = shared.lock()
    {
        ctx.release_blocks(&in_flight);
    }
    result
}

/// Builds a server `OP_OFFERFILES` (0x15) packet publishing local shared files to the connected eD2K server.
pub fn build_offer_files_packet(
    files: &[SharedFile],
    client_id: u32,
    client_port: u16,
    server_tcp_flags: u32,
) -> Vec<u8> {
    let limit = files.len().min(200);
    let mut body = Vec::with_capacity(4 + limit * 64);
    body.extend_from_slice(&(limit as u32).to_le_bytes());
    let (offer_id, offer_port) = if server_tcp_flags & SRV_TCPFLG_COMPRESSION != 0 {
        // Extended offers use the complete file sentinel in both address fields.
        (0xFBFB_FBFBu32, 0xFBFBu16)
    } else if client_id >= HIGH_ID_THRESHOLD {
        (client_id, client_port)
    } else {
        (0, 0)
    };
    for f in files.iter().take(limit) {
        body.extend_from_slice(&f.file_hash);
        body.extend_from_slice(&offer_id.to_le_bytes());
        body.extend_from_slice(&offer_port.to_le_bytes());
        let tag_count = if f.file_size > u32::MAX as u64 { 4u32 } else { 3u32 };
        body.extend_from_slice(&tag_count.to_le_bytes());
        let _ = crate::rmule::emule::tag::write_tag(
            &mut body,
            &crate::rmule::emule::tag::MetTag::id_string(0x01, &f.file_name),
        );
        let _ = crate::rmule::emule::tag::write_tag(
            &mut body,
            &crate::rmule::emule::tag::MetTag::id_u32(0x02, (f.file_size & 0xFFFF_FFFF) as u32),
        );
        let _ = crate::rmule::emule::tag::write_tag(
            &mut body,
            &crate::rmule::emule::tag::MetTag::id_string(0x03, &f.file_type),
        );
        if f.file_size > u32::MAX as u64 {
            let _ = crate::rmule::emule::tag::write_tag(
                &mut body,
                &crate::rmule::emule::tag::MetTag::id_u32(0x3A, (f.file_size >> 32) as u32),
            );
        }
    }
    frame_packet(OP_EDONKEYHEADER, OP_OFFERFILES, &body)
}

/// Builds a client-to-client `OP_HELLOANSWER` (0x4C) response for inbound TCP peer connections.
pub fn build_peer_hello_answer(
    nick: &str,
    client_port: u16,
    user_hash_override: Option<[u8; 16]>,
) -> Vec<u8> {
    let mut user_hash =
        user_hash_override.unwrap_or_else(|| crate::rmule::ed2k::md4_digest(nick.as_bytes()));
    user_hash[5] = 0x0E;
    user_hash[14] = 0x6F;

    let mut body = Vec::with_capacity(96);
    body.extend_from_slice(&user_hash);
    body.extend_from_slice(&0u32.to_le_bytes());
    body.extend_from_slice(&client_port.to_le_bytes());
    body.extend_from_slice(&5u32.to_le_bytes());
    let _ = crate::rmule::emule::tag::write_tag(
        &mut body,
        &crate::rmule::emule::tag::MetTag::id_string(0x01, nick),
    );
    let _ = crate::rmule::emule::tag::write_tag(
        &mut body,
        &crate::rmule::emule::tag::MetTag::id_u32(0x11, 0x3C),
    );
    let _ = crate::rmule::emule::tag::write_tag(
        &mut body,
        &crate::rmule::emule::tag::MetTag::id_u32(0x0F, u32::from(client_port)),
    );
    let _ = crate::rmule::emule::tag::write_tag(
        &mut body,
        &crate::rmule::emule::tag::MetTag::id_u32(0xFB, CT_EMULE_VERSION_AMULE_233),
    );
    let _ = crate::rmule::emule::tag::write_tag(
        &mut body,
        &crate::rmule::emule::tag::MetTag::id_u32(0xFE, CT_EMULE_MISCOPTIONS2_LARGEFILES_CRYPT),
    );
    body.extend_from_slice(&0u32.to_le_bytes());
    body.extend_from_slice(&0u16.to_le_bytes());
    frame_packet(OP_EDONKEYHEADER, OP_HELLOANSWER, &body)
}

/// Maximum bytes permitted in a single `OP_REQUESTPARTS` range per the eD2K protocol (180 KiB).
pub const ED2K_MAX_REQUEST_PART_LEN: u64 = 184_320;

/// Default number of concurrent active upload slots (matching aMule's ~4 upload slots).
pub const DEFAULT_UPLOAD_SLOTS: usize = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UploadSlotDecision {
    Granted,
    Queued(u16),
    QueueFull,
}

#[derive(Default)]
struct UploadQueueState {
    active_slots: HashSet<String>,
    friend_slot_peer: Option<String>,
    waiting_queue: Vec<(String, f32)>,
}

/// Coordinates upload slots (plus 1 dedicated Friend Slot), credit-weighted waiting queue,
/// and global upload bandwidth pacing across all concurrent inbound P2P peer handlers.
pub struct UploadController {
    max_slots: usize,
    queue: Mutex<UploadQueueState>,
    pace_clock: Mutex<Instant>,
}

impl UploadController {
    pub fn new(max_slots: usize) -> Self {
        Self {
            max_slots: max_slots.max(1),
            queue: Mutex::new(UploadQueueState::default()),
            pace_clock: Mutex::new(Instant::now()),
        }
    }

    pub fn request_slot(&self, peer_key: &str, max_queue_size: usize) -> UploadSlotDecision {
        self.request_slot_with_priority(peer_key, max_queue_size, false, 1.0)
    }

    pub fn request_slot_with_priority(
        &self,
        peer_key: &str,
        max_queue_size: usize,
        has_friend_slot: bool,
        credit_ratio: f32,
    ) -> UploadSlotDecision {
        let mut st = self.queue.lock().unwrap();
        if st.active_slots.contains(peer_key) || st.friend_slot_peer.as_deref() == Some(peer_key) {
            return UploadSlotDecision::Granted;
        }
        if has_friend_slot && st.friend_slot_peer.is_none() {
            st.waiting_queue.retain(|(k, _)| k != peer_key);
            st.friend_slot_peer = Some(peer_key.to_string());
            return UploadSlotDecision::Granted;
        }
        if st.active_slots.len() < self.max_slots {
            st.waiting_queue.retain(|(k, _)| k != peer_key);
            st.active_slots.insert(peer_key.to_string());
            return UploadSlotDecision::Granted;
        }
        let score = credit_ratio.clamp(1.0, 10.0);
        if let Some(entry) = st.waiting_queue.iter_mut().find(|(k, _)| k == peer_key) {
            entry.1 = score;
        } else {
            if max_queue_size == 0 || st.waiting_queue.len() >= max_queue_size {
                return UploadSlotDecision::QueueFull;
            }
            st.waiting_queue.push((peer_key.to_string(), score));
        }
        // Higher credit multiplier ranks closer to the front (stable sort preserves FIFO ties)
        st.waiting_queue
            .sort_by(|a, b| b.1.partial_cmp(&a.1).unwrap_or(std::cmp::Ordering::Equal));
        let rank = st
            .waiting_queue
            .iter()
            .position(|(k, _)| k == peer_key)
            .map(|p| (p + 1).min(u16::MAX as usize) as u16)
            .unwrap_or(1);
        UploadSlotDecision::Queued(rank)
    }

    pub fn has_slot(&self, peer_key: &str) -> bool {
        let st = self.queue.lock().unwrap();
        st.active_slots.contains(peer_key) || st.friend_slot_peer.as_deref() == Some(peer_key)
    }

    pub fn release_peer(&self, peer_key: &str) {
        let mut st = self.queue.lock().unwrap();
        st.active_slots.remove(peer_key);
        if st.friend_slot_peer.as_deref() == Some(peer_key) {
            st.friend_slot_peer = None;
        }
        st.waiting_queue.retain(|(k, _)| k != peer_key);
    }

    /// Global upload rate limiter shared across all active upload connections.
    /// Reserves transmission time for `bytes` on a shared virtual clock and sleeps until allowed.
    pub fn pace_upload(&self, bytes: u64, max_upload_kbps: u32, shutdown: &AtomicBool) -> Duration {
        if max_upload_kbps == 0 || bytes == 0 {
            return Duration::ZERO;
        }
        let limit_bps = u64::from(max_upload_kbps) * 1024;
        let step = Duration::from_secs_f64(bytes as f64 / limit_bps as f64);
        let sleep_dur = {
            let mut next_at = self.pace_clock.lock().unwrap();
            let now = Instant::now();
            let base = if *next_at > now { *next_at } else { now };
            let scheduled = base + step;
            *next_at = scheduled;
            scheduled.saturating_duration_since(now)
        };
        let capped = sleep_dur.min(Duration::from_secs(2));
        let mut remaining = capped;
        while !remaining.is_zero() && !shutdown.load(Ordering::Acquire) {
            let slice = remaining.min(Duration::from_millis(50));
            std::thread::sleep(slice);
            remaining = remaining.saturating_sub(slice);
        }
        capped
    }
}

pub type RequestedParts = ([u8; 16], Vec<(u64, u64)>);

/// Parses and validates an eD2K `OP_REQUESTPARTS` (0x47) payload.
/// Returns `None` if malformed or if any non-empty range exceeds `ED2K_MAX_REQUEST_PART_LEN` (180 KiB).
pub fn parse_and_validate_request_parts(
    body: &[u8],
    file_size: u64,
) -> Option<RequestedParts> {
    if body.len() < 40 {
        return None;
    }
    let mut hash = [0u8; 16];
    hash.copy_from_slice(&body[0..16]);
    let mut ranges = Vec::with_capacity(3);
    for i in 0..3 {
        let so = 16 + i * 4;
        let eo = 28 + i * 4;
        let start = u64::from(u32::from_le_bytes([
            body[so],
            body[so + 1],
            body[so + 2],
            body[so + 3],
        ]));
        let end = u64::from(u32::from_le_bytes([
            body[eo],
            body[eo + 1],
            body[eo + 2],
            body[eo + 3],
        ]));
        if start == 0 && end == 0 {
            continue;
        }
        if start >= end || start >= file_size {
            continue;
        }
        let clamped_end = end.min(file_size);
        if clamped_end.saturating_sub(start) > ED2K_MAX_REQUEST_PART_LEN {
            return None;
        }
        ranges.push((start, clamped_end));
    }
    Some((hash, ranges))
}

/// Parses and validates an eMule `OP_REQUESTPARTS_I64` (0xC5, 0xA3) payload (64-bit offsets).
/// Returns `None` if malformed or if any non-empty range exceeds `ED2K_MAX_REQUEST_PART_LEN` (180 KiB).
pub fn parse_and_validate_request_parts_i64(
    body: &[u8],
    file_size: u64,
) -> Option<RequestedParts> {
    if body.len() < 64 {
        return None;
    }
    let mut hash = [0u8; 16];
    hash.copy_from_slice(&body[0..16]);
    let mut ranges = Vec::with_capacity(3);
    for i in 0..3 {
        let so = 16 + i * 8;
        let eo = 40 + i * 8;
        let start = u64::from_le_bytes([
            body[so],
            body[so + 1],
            body[so + 2],
            body[so + 3],
            body[so + 4],
            body[so + 5],
            body[so + 6],
            body[so + 7],
        ]);
        let end = u64::from_le_bytes([
            body[eo],
            body[eo + 1],
            body[eo + 2],
            body[eo + 3],
            body[eo + 4],
            body[eo + 5],
            body[eo + 6],
            body[eo + 7],
        ]);
        if start == 0 && end == 0 {
            continue;
        }
        if start >= end || start >= file_size {
            continue;
        }
        let clamped_end = end.min(file_size);
        if clamped_end.saturating_sub(start) > ED2K_MAX_REQUEST_PART_LEN {
            return None;
        }
        ranges.push((start, clamped_end));
    }
    Some((hash, ranges))
}

/// Builds an `OP_HASHSETANSWER` (0x52) frame: `[file_hash: 16B][count: u16 LE][count * 16B]`.
pub fn build_hashset_answer(file_hash: &[u8; 16], part_hashes: &[[u8; 16]]) -> Vec<u8> {
    let count = part_hashes.len().min(u16::MAX as usize);
    let mut body = Vec::with_capacity(18 + count * 16);
    body.extend_from_slice(file_hash);
    body.extend_from_slice(&(count as u16).to_le_bytes());
    for h in part_hashes.iter().take(count) {
        body.extend_from_slice(h);
    }
    frame_packet(OP_EDONKEYHEADER, OP_HASHSETANSWER, &body)
}

/// eMule / aMule TCP protocol obfuscation magic constants (`EncryptedStreamSocket.h`).
pub const OBFUSCATION_MAGIC_SYNC: u32 = 0x835E_6FC4;
const OBFUSCATION_MAGIC_REQUESTER: u8 = 34;
const OBFUSCATION_MAGIC_SERVER: u8 = 205;
const OBFUSCATION_METHOD_RC4: u8 = 0x01;

#[derive(Debug, Clone, Copy)]
pub struct ObfuscationPolicy {
    pub supported: bool,
    pub requested: bool,
    pub required: bool,
}

impl Default for ObfuscationPolicy {
    fn default() -> Self {
        Self {
            supported: true,
            requested: true,
            required: false,
        }
    }
}

/// Pure-Rust RC4 stream cipher (matching eMule's `RC4CreateKey` / `RC4Crypt`).
#[derive(Clone)]
pub struct Rc4State {
    s: [u8; 256],
    i: u8,
    j: u8,
}

impl Rc4State {
    pub fn new(key: &[u8]) -> Self {
        let mut s = [0u8; 256];
        for (idx, slot) in s.iter_mut().enumerate() {
            *slot = idx as u8;
        }
        if !key.is_empty() {
            let mut j = 0u8;
            for i in 0..256 {
                j = j.wrapping_add(s[i]).wrapping_add(key[i % key.len()]);
                s.swap(i, j as usize);
            }
        }
        Self { s, i: 0, j: 0 }
    }

    pub fn discard(&mut self, count: usize) {
        for _ in 0..count {
            self.next_byte();
        }
    }

    #[inline]
    fn next_byte(&mut self) -> u8 {
        self.i = self.i.wrapping_add(1);
        self.j = self.j.wrapping_add(self.s[self.i as usize]);
        self.s.swap(self.i as usize, self.j as usize);
        let idx = self.s[self.i as usize].wrapping_add(self.s[self.j as usize]);
        self.s[idx as usize]
    }

    pub fn apply(&mut self, buf: &mut [u8]) {
        for b in buf.iter_mut() {
            *b ^= self.next_byte();
        }
    }
}

/// Pure-Rust RFC 1321 MD5 digest (used by eMule protocol obfuscation key derivation).
pub fn md5_digest(input: &[u8]) -> [u8; 16] {
    const S: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
        5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20,
        4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
        6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];
    const K: [u32; 64] = [
        0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501,
        0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821,
        0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8,
        0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed, 0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a,
        0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70,
        0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665,
        0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
        0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391,
    ];
    let mut msg = input.to_vec();
    let bit_len = (input.len() as u64).wrapping_mul(8);
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_le_bytes());

    let mut a0: u32 = 0x6745_2301;
    let mut b0: u32 = 0xefcd_ab89;
    let mut c0: u32 = 0x98ba_dcfe;
    let mut d0: u32 = 0x1032_5476;

    for chunk in msg.as_chunks::<64>().0 {
        let mut m = [0u32; 16];
        for (word, bytes) in m.iter_mut().zip(chunk.as_chunks::<4>().0) {
            *word = u32::from_le_bytes(*bytes);
        }
        let (mut a, mut b, mut c, mut d) = (a0, b0, c0, d0);
        for i in 0..64 {
            let (f, g) = match i {
                0..=15 => ((b & c) | ((!b) & d), i),
                16..=31 => ((d & b) | ((!d) & c), (5 * i + 1) % 16),
                32..=47 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | (!d)), (7 * i) % 16),
            };
            let temp = d;
            d = c;
            c = b;
            let sum = a
                .wrapping_add(f)
                .wrapping_add(K[i])
                .wrapping_add(m[g]);
            b = b.wrapping_add(sum.rotate_left(S[i]));
            a = temp;
        }
        a0 = a0.wrapping_add(a);
        b0 = b0.wrapping_add(b);
        c0 = c0.wrapping_add(c);
        d0 = d0.wrapping_add(d);
    }
    let mut out = [0u8; 16];
    out[0..4].copy_from_slice(&a0.to_le_bytes());
    out[4..8].copy_from_slice(&b0.to_le_bytes());
    out[8..12].copy_from_slice(&c0.to_le_bytes());
    out[12..16].copy_from_slice(&d0.to_le_bytes());
    out
}

/// Derives eMule RC4 `(send_rc4, recv_rc4)` keystreams (with standard 1024-byte drop)
/// from a target user/server hash and random 32-bit key part.
pub fn derive_obfuscation_keys(
    target_hash: &[u8; 16],
    random_key_part: u32,
    is_requester: bool,
) -> (Rc4State, Rc4State) {
    let mut req_buf = [0u8; 21];
    req_buf[0..16].copy_from_slice(target_hash);
    req_buf[16] = OBFUSCATION_MAGIC_REQUESTER;
    req_buf[17..21].copy_from_slice(&random_key_part.to_le_bytes());

    let mut srv_buf = [0u8; 21];
    srv_buf[0..16].copy_from_slice(target_hash);
    srv_buf[16] = OBFUSCATION_MAGIC_SERVER;
    srv_buf[17..21].copy_from_slice(&random_key_part.to_le_bytes());

    let mut req_rc4 = Rc4State::new(&md5_digest(&req_buf));
    req_rc4.discard(1024);
    let mut srv_rc4 = Rc4State::new(&md5_digest(&srv_buf));
    srv_rc4.discard(1024);

    if is_requester {
        (req_rc4, srv_rc4)
    } else {
        (srv_rc4, req_rc4)
    }
}

/// Builds an eMule UserHash-keyed obfuscated TCP handshake init packet.
pub fn build_obfuscated_handshake_init(
    target_hash: &[u8; 16],
    random_key_part: u32,
    pad_len: u8,
) -> (Vec<u8>, Rc4State, Rc4State) {
    let (mut send_rc4, recv_rc4) = derive_obfuscation_keys(target_hash, random_key_part, true);
    let mut first_byte = (random_key_part & 0xFF) as u8;
    if matches!(first_byte, OP_EDONKEYHEADER | OP_EMULEPROT | 0xD4) {
        first_byte ^= 0x55;
    }
    let mut enc = Vec::with_capacity(6 + pad_len as usize);
    enc.extend_from_slice(&OBFUSCATION_MAGIC_SYNC.to_le_bytes());
    enc.push(OBFUSCATION_METHOD_RC4);
    enc.push(pad_len);
    enc.resize(6 + pad_len as usize, 0);
    send_rc4.apply(&mut enc);

    let mut wire = Vec::with_capacity(5 + enc.len());
    wire.push(first_byte);
    wire.extend_from_slice(&random_key_part.to_le_bytes());
    wire.extend_from_slice(&enc);
    (wire, send_rc4, recv_rc4)
}

/// Attempts to accept an incoming UserHash-keyed obfuscated eMule TCP handshake.
/// On success returns `(consumed_bytes, send_rc4, recv_rc4, encrypted_sync_reply)`.
pub fn try_accept_obfuscated_handshake(
    buf: &[u8],
    my_user_hash: &[u8; 16],
) -> Option<(usize, Rc4State, Rc4State, Vec<u8>)> {
    if buf.len() < 11 {
        return None;
    }
    if matches!(buf[0], OP_EDONKEYHEADER | OP_EMULEPROT | 0xD4) {
        return None;
    }
    let random_key_part = u32::from_le_bytes([buf[1], buf[2], buf[3], buf[4]]);
    let (mut send_rc4, mut recv_rc4) = derive_obfuscation_keys(my_user_hash, random_key_part, false);
    let mut hdr = [0u8; 6];
    hdr.copy_from_slice(&buf[5..11]);
    recv_rc4.apply(&mut hdr);
    let magic = u32::from_le_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]);
    if magic != OBFUSCATION_MAGIC_SYNC {
        return None;
    }
    let _supported_methods = hdr[4];
    let pad_len = hdr[5] as usize;
    if buf.len() < 11 + pad_len {
        return None;
    }
    let mut pad_discard = buf[11..11 + pad_len].to_vec();
    recv_rc4.apply(&mut pad_discard);

    let mut reply = Vec::with_capacity(6);
    reply.extend_from_slice(&OBFUSCATION_MAGIC_SYNC.to_le_bytes());
    reply.push(OBFUSCATION_METHOD_RC4);
    reply.push(0u8); // 0 padding bytes
    send_rc4.apply(&mut reply);

    Some((11 + pad_len, send_rc4, recv_rc4, reply))
}

/// Handles a single inbound eD2K peer TCP connection (for HighID port reachability + real file uploads).
#[allow(clippy::too_many_arguments)]
pub fn handle_inbound_peer<F>(
    mut stream: TcpStream,
    peer_key: &str,
    nick: &str,
    client_port: u16,
    user_hash: Option<[u8; 16]>,
    max_upload_kbps: u32,
    upload_queue_size: usize,
    upload_ctrl: &UploadController,
    peer_privileges: &HashMap<[u8; 16], (bool, f32)>,
    obfuscation: ObfuscationPolicy,
    shared_files: Vec<SharedFile>,
    shutdown: &AtomicBool,
    mut on_upload: F,
) where
    F: FnMut(&str, u64, u64),
{
    struct PeerUploadReleaseGuard<'a> {
        ctrl: &'a UploadController,
        key: &'a str,
    }
    impl Drop for PeerUploadReleaseGuard<'_> {
        fn drop(&mut self) {
            self.ctrl.release_peer(self.key);
        }
    }
    let _release_guard = PeerUploadReleaseGuard {
        ctrl: upload_ctrl,
        key: peer_key,
    };
    let _ = stream.set_nodelay(true);
    let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(3)));

    let mut pending = Vec::with_capacity(8192);
    let mut tmp = [0u8; 4096];
    let mut requested_file: Option<SharedFile> = None;
    let mut remote_user_hash: Option<[u8; 16]> = None;
    let mut uploaded_total = 0u64;
    let started = Instant::now();
    let mut last_activity = Instant::now();
    let mut handshake_decided = false;
    let mut send_rc4: Option<Rc4State> = None;
    let mut recv_rc4: Option<Rc4State> = None;

    let write_frame = |s: &mut TcpStream, rc4: &mut Option<Rc4State>, mut bytes: Vec<u8>| -> io::Result<()> {
        if let Some(cipher) = rc4.as_mut() {
            cipher.apply(&mut bytes);
        }
        s.write_all(&bytes)
    };

    while !shutdown.load(Ordering::Acquire) && last_activity.elapsed() < Duration::from_secs(12) {
        match stream.read(&mut tmp) {
            Ok(0) => break,
            Ok(n) => {
                last_activity = Instant::now();
                let mut chunk_in = tmp[..n].to_vec();
                if let Some(cipher) = recv_rc4.as_mut() {
                    cipher.apply(&mut chunk_in);
                }
                pending.extend_from_slice(&chunk_in);

                if !handshake_decided && !pending.is_empty() {
                    let is_plain = matches!(pending[0], OP_EDONKEYHEADER | OP_EMULEPROT | 0xD4);
                    if is_plain {
                        if obfuscation.required {
                            return;
                        }
                        handshake_decided = true;
                    } else if obfuscation.supported {
                        let Some(my_hash) = user_hash else {
                            return;
                        };
                        if pending.len() < 11 {
                            continue;
                        }
                        if let Some((consumed, s_rc4, mut r_rc4, reply)) =
                            try_accept_obfuscated_handshake(&pending, &my_hash)
                        {
                            let _ = stream.write_all(&reply);
                            pending.drain(0..consumed);
                            r_rc4.apply(&mut pending);
                            send_rc4 = Some(s_rc4);
                            recv_rc4 = Some(r_rc4);
                            handshake_decided = true;
                        } else {
                            return;
                        }
                    } else {
                        return;
                    }
                }

                let mut pos = 0usize;
                while pos + 5 <= pending.len() {
                    let proto = pending[pos];
                    if proto != OP_EDONKEYHEADER && proto != OP_EMULEPROT {
                        pos += 1;
                        continue;
                    }
                    let plen = u32::from_le_bytes([
                        pending[pos + 1],
                        pending[pos + 2],
                        pending[pos + 3],
                        pending[pos + 4],
                    ]) as usize;
                    if plen == 0 || plen > 1024 * 1024 {
                        pos += 1;
                        continue;
                    }
                    if pos + 5 + plen > pending.len() {
                        break;
                    }
                    let op = pending[pos + 5];
                    let body = &pending[pos + 6..pos + 5 + plen];

                    if proto == OP_EDONKEYHEADER {
                        match op {
                            OP_HELLO => {
                                if body.len() >= 17 && body[0] == 16 {
                                    let mut rh = [0u8; 16];
                                    rh.copy_from_slice(&body[1..17]);
                                    remote_user_hash = Some(rh);
                                }
                                let _ = write_frame(
                                    &mut stream,
                                    &mut send_rc4,
                                    build_peer_hello_answer(nick, client_port, user_hash),
                                );
                            }
                            OP_REQUESTFILENAME | OP_SETREQFILEID if body.len() >= 16 => {
                                let mut h = [0u8; 16];
                                h.copy_from_slice(&body[0..16]);
                                if let Some(sf) = shared_files.iter().find(|f| f.file_hash == h) {
                                    requested_file = Some(sf.clone());
                                    if op == OP_REQUESTFILENAME {
                                        let nb = sf.file_name.as_bytes();
                                        let mut ans = Vec::with_capacity(18 + nb.len());
                                        ans.extend_from_slice(&sf.file_hash);
                                        ans.extend_from_slice(&(nb.len() as u16).to_le_bytes());
                                        ans.extend_from_slice(nb);
                                        let _ = write_frame(
                                            &mut stream,
                                            &mut send_rc4,
                                            frame_packet(
                                                OP_EDONKEYHEADER,
                                                OP_REQFILENAMEANSWER,
                                                &ans,
                                            ),
                                        );
                                    }
                                    // OP_FILESTATUS (0x50): hash + part_count = 0 (complete file)
                                    let mut fs_body = Vec::with_capacity(18);
                                    fs_body.extend_from_slice(&sf.file_hash);
                                    fs_body.extend_from_slice(&0u16.to_le_bytes());
                                    let _ = write_frame(
                                        &mut stream,
                                        &mut send_rc4,
                                        frame_packet(OP_EDONKEYHEADER, OP_FILESTATUS, &fs_body),
                                    );
                                }
                            }
                            OP_STARTUPLOADREQ if body.len() >= 16 => {
                                let mut h = [0u8; 16];
                                h.copy_from_slice(&body[0..16]);
                                if let Some(sf) = shared_files.iter().find(|f| f.file_hash == h) {
                                    requested_file = Some(sf.clone());
                                    let (has_friend_slot, credit_ratio) = remote_user_hash
                                        .and_then(|rh| peer_privileges.get(&rh).copied())
                                        .unwrap_or((false, 1.0));
                                    match upload_ctrl.request_slot_with_priority(
                                        peer_key,
                                        upload_queue_size,
                                        has_friend_slot,
                                        credit_ratio,
                                    ) {
                                        UploadSlotDecision::Granted => {
                                            let _ = write_frame(
                                                &mut stream,
                                                &mut send_rc4,
                                                frame_packet(
                                                    OP_EDONKEYHEADER,
                                                    OP_ACCEPTUPLOADREQ,
                                                    &[],
                                                ),
                                            );
                                        }
                                        UploadSlotDecision::Queued(rank) => {
                                            let mut qr = [0u8; 12];
                                            qr[0..2].copy_from_slice(&rank.to_le_bytes());
                                            let _ = write_frame(
                                                &mut stream,
                                                &mut send_rc4,
                                                frame_packet(
                                                    OP_EDONKEYHEADER,
                                                    OP_QUEUERANKING,
                                                    &qr,
                                                ),
                                            );
                                        }
                                        UploadSlotDecision::QueueFull => {}
                                    }
                                }
                            }
                            OP_HASHSETREQUEST if body.len() >= 16 => {
                                let mut h = [0u8; 16];
                                h.copy_from_slice(&body[0..16]);
                                if let Some(sf) = shared_files.iter().find(|f| f.file_hash == h) {
                                    let _ = write_frame(
                                        &mut stream,
                                        &mut send_rc4,
                                        build_hashset_answer(&sf.file_hash, &sf.part_hashes),
                                    );
                                }
                            }
                            OP_REQUESTPARTS if body.len() >= 40 => {
                                if !upload_ctrl.has_slot(peer_key) {
                                    pos += 5 + plen;
                                    continue;
                                }
                                let mut h = [0u8; 16];
                                h.copy_from_slice(&body[0..16]);
                                let sf_opt = requested_file
                                    .as_ref()
                                    .filter(|f| f.file_hash == h)
                                    .or_else(|| shared_files.iter().find(|f| f.file_hash == h));
                                if let Some(sf) = sf_opt
                                    && let Some((_, ranges)) =
                                        parse_and_validate_request_parts(body, sf.file_size)
                                    && let Some(ref path) = sf.file_path
                                    && let Ok(file) = std::fs::File::open(path)
                                {
                                    for (start, end) in ranges {
                                        let mut cur = start;
                                        while cur < end && !shutdown.load(Ordering::Acquire) {
                                            let chunk_len = (end - cur).min(10_240) as usize;
                                            let mut chunk = vec![0u8; chunk_len];
                                            if crate::rmule::storage::platform::read_exact_or_zero_at(
                                                &file,
                                                cur,
                                                &mut chunk,
                                            )
                                            .is_err()
                                            {
                                                break;
                                            }
                                            let mut pkt_body = Vec::with_capacity(24 + chunk_len);
                                            pkt_body.extend_from_slice(&sf.file_hash);
                                            pkt_body.extend_from_slice(&(cur as u32).to_le_bytes());
                                            pkt_body.extend_from_slice(
                                                &((cur + chunk_len as u64) as u32).to_le_bytes(),
                                            );
                                            pkt_body.extend_from_slice(&chunk);
                                            if write_frame(
                                                &mut stream,
                                                &mut send_rc4,
                                                frame_packet(
                                                    OP_EDONKEYHEADER,
                                                    OP_SENDINGPART,
                                                    &pkt_body,
                                                ),
                                            )
                                            .is_err()
                                            {
                                                return;
                                            }
                                            cur += chunk_len as u64;
                                            uploaded_total += chunk_len as u64;
                                            upload_ctrl.pace_upload(
                                                chunk_len as u64,
                                                max_upload_kbps,
                                                shutdown,
                                            );
                                            let elapsed = started.elapsed().as_secs_f64().max(0.05);
                                            on_upload(
                                                &sf.file_name,
                                                uploaded_total,
                                                (uploaded_total as f64 / elapsed) as u64,
                                            );
                                        }
                                    }
                                }
                            }
                            _ => {}
                        }
                    } else if proto == OP_EMULEPROT
                        && op == OP_REQUESTPARTS_I64
                        && body.len() >= 64
                        && upload_ctrl.has_slot(peer_key)
                    {
                        let mut h = [0u8; 16];
                        h.copy_from_slice(&body[0..16]);
                        let sf_opt = requested_file
                            .as_ref()
                            .filter(|f| f.file_hash == h)
                            .or_else(|| shared_files.iter().find(|f| f.file_hash == h));
                        if let Some(sf) = sf_opt
                            && let Some((_, ranges)) =
                                parse_and_validate_request_parts_i64(body, sf.file_size)
                            && let Some(ref path) = sf.file_path
                            && let Ok(file) = std::fs::File::open(path)
                        {
                            for (start, end) in ranges {
                                let mut cur = start;
                                while cur < end && !shutdown.load(Ordering::Acquire) {
                                    let chunk_len = (end - cur).min(10_240) as usize;
                                    let mut chunk = vec![0u8; chunk_len];
                                    if crate::rmule::storage::platform::read_exact_or_zero_at(
                                        &file,
                                        cur,
                                        &mut chunk,
                                    )
                                    .is_err()
                                    {
                                        break;
                                    }
                                    let mut pkt_body = Vec::with_capacity(32 + chunk_len);
                                    pkt_body.extend_from_slice(&sf.file_hash);
                                    pkt_body.extend_from_slice(&cur.to_le_bytes());
                                    pkt_body
                                        .extend_from_slice(&(cur + chunk_len as u64).to_le_bytes());
                                    pkt_body.extend_from_slice(&chunk);
                                    if write_frame(
                                        &mut stream,
                                        &mut send_rc4,
                                        frame_packet(OP_EMULEPROT, OP_SENDINGPART_I64, &pkt_body),
                                    )
                                    .is_err()
                                    {
                                        return;
                                    }
                                    cur += chunk_len as u64;
                                    uploaded_total += chunk_len as u64;
                                    upload_ctrl.pace_upload(
                                        chunk_len as u64,
                                        max_upload_kbps,
                                        shutdown,
                                    );
                                    let elapsed = started.elapsed().as_secs_f64().max(0.05);
                                    on_upload(
                                        &sf.file_name,
                                        uploaded_total,
                                        (uploaded_total as f64 / elapsed) as u64,
                                    );
                                }
                            }
                        }
                    }
                    pos += 5 + plen;
                }
                if pos > 0 {
                    pending.drain(0..pos);
                }
            }
            Err(e)
                if e.kind() == io::ErrorKind::WouldBlock
                    || e.kind() == io::ErrorKind::TimedOut =>
            {
                continue;
            }
            Err(_) => break,
        }
    }
}

/// Lightweight zero-dependency HTTP/1.1 GET helper for downloading `server.met` / `nodes.dat`
/// from standard eD2K HTTP update URLs (supports up to 4 redirects & chunked transfer encoding).
pub fn fetch_http_bytes(url: &str) -> io::Result<Vec<u8>> {
    let mut current_url = url.trim().to_string();
    for _redirect in 0..5 {
        let rest = current_url
            .strip_prefix("http://")
            .or_else(|| current_url.strip_prefix("HTTP://"))
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "Only http:// URLs are supported for direct server.met/nodes.dat updates (e.g. http://upd.emule-security.org/server.met)",
                )
            })?;

        let (host_port, path) = match rest.find('/') {
            Some(idx) => (&rest[..idx], &rest[idx..]),
            None => (rest, "/"),
        };
        let (host, port): (&str, u16) = match host_port.rsplit_once(':') {
            Some((h, p)) => (
                h,
                p.parse::<u16>().map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidInput, "Invalid port in URL")
                })?,
            ),
            None => (host_port, 80),
        };

        let addr = (host, port)
            .to_socket_addrs()?
            .next()
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "Could not resolve host"))?;
        let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(6))?;
        let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(6)));

        let req = format!(
            "GET {path} HTTP/1.1\r\nHost: {host_port}\r\nUser-Agent: rMule/0.1 (aMule-compatible)\r\nConnection: close\r\n\r\n"
        );
        stream.write_all(req.as_bytes())?;
        stream.flush()?;

        let mut raw = Vec::new();
        stream.read_to_end(&mut raw)?;

        let header_end = raw
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "Malformed HTTP response"))?;
        let header_str = String::from_utf8_lossy(&raw[..header_end]);
        let body = &raw[header_end + 4..];

        let status_code: u16 = header_str
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|c| c.parse().ok())
            .unwrap_or(0);

        if matches!(status_code, 301 | 302 | 303 | 307 | 308) {
            let loc = header_str
                .lines()
                .find_map(|l| {
                    let (k, v) = l.split_once(':')?;
                    if k.eq_ignore_ascii_case("location") {
                        Some(v.trim().to_string())
                    } else {
                        None
                    }
                })
                .ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidData, "Redirect without Location header")
                })?;
            current_url = if loc.starts_with('/') {
                format!("http://{host_port}{loc}")
            } else {
                loc
            };
            continue;
        }

        if status_code != 200 {
            return Err(io::Error::other(format!("HTTP status {status_code}")));
        }

        let is_chunked = header_str.lines().any(|l| {
            l.split_once(':').is_some_and(|(k, v)| {
                k.eq_ignore_ascii_case("transfer-encoding")
                    && v.to_ascii_lowercase().contains("chunked")
            })
        });

        if is_chunked {
            return decode_chunked_body(body);
        }
        return Ok(body.to_vec());
    }
    Err(io::Error::other("Too many HTTP redirects"))
}

fn decode_chunked_body(mut data: &[u8]) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    while let Some(crlf) = data.windows(2).position(|w| w == b"\r\n") {
        let size_str = std::str::from_utf8(&data[..crlf])
            .unwrap_or("0")
            .split(';')
            .next()
            .unwrap_or("0")
            .trim();
        let chunk_len = usize::from_str_radix(size_str, 16).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidData, "Invalid HTTP chunk size")
        })?;
        data = &data[crlf + 2..];
        if chunk_len == 0 {
            break;
        }
        if data.len() < chunk_len {
            out.extend_from_slice(data);
            break;
        }
        out.extend_from_slice(&data[..chunk_len]);
        data = &data[chunk_len..];
        if data.starts_with(b"\r\n") {
            data = &data[2..];
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn transfer_snapshot(file_size: u64, hash: [u8; 16]) -> crate::rmule::storage::rmdf::RmdlSnapshot {
        use crate::rmule::model::{DownloadStatus, Priority};
        use crate::rmule::storage::{bitmap::TransferBitmap, rmdf::RmdlSnapshot};

        RmdlSnapshot {
            flags: 0,
            status: DownloadStatus::Downloading,
            priority: Priority::Normal,
            category: 0,
            file_size,
            ed2k_md4: hash,
            created_at: 0,
            updated_at: 0,
            last_seen_complete: 0,
            transferred_bytes: 0,
            file_name: "fixture.bin".into(),
            target_dir: String::new(),
            file_type: String::new(),
            part_file_alias: None,
            aich_hash: None,
            blake3_root: None,
            ed2k_part_hashes: Vec::new(),
            blake3_chunk_hashes: Vec::new(),
            bitmap: TransferBitmap::new(file_size),
            cached_peers: Vec::new(),
            raw_tags: Vec::new(),
        }
    }

    #[test]
    fn loopback_upload_download_supports_both_offset_widths_and_reuses_slots() {
        use crate::rmule::ed2k::{Md4, md4_digest};
        use crate::rmule::model::ED2K_CHUNK_SIZE;
        use crate::rmule::storage::{bitmap::ED2K_BLOCK_SIZE, part_store::PartStore};
        use std::net::TcpListener;

        let dir = tempfile::tempdir().unwrap();
        let payload: Vec<u8> = (0..ED2K_BLOCK_SIZE * 4).map(|i| (i % 241) as u8).collect();
        let file = dir.path().join("published.bin");
        std::fs::write(&file, &payload).unwrap();
        for persistent in [true, false] {
            for large in [false, true] {
                let file_size = if large {
                    u64::from(u32::MAX) + 100
                } else {
                    payload.len() as u64
                };
                let hashes = if large {
                    vec![md4_digest(b"fixture part"); file_size.div_ceil(ED2K_CHUNK_SIZE) as usize]
                } else {
                    Vec::new()
                };
                let hash = if large {
                    let mut root = Md4::new();
                    for part in &hashes {
                        root.update(part);
                    }
                    root.finalize()
                } else {
                    md4_digest(&payload)
                };

                let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
                let port = listener.local_addr().unwrap().port();
                let shared_file = SharedFile {
                    id: 1,
                    file_name: "published.bin".into(),
                    file_path: Some(file.clone()),
                    file_hash: hash,
                    part_hashes: hashes.clone(),
                    aich_hash: None,
                    file_size,
                    file_type: "Other".into(),
                    priority: crate::rmule::model::Priority::Normal,
                    requests: 0,
                    accepted_requests: 0,
                    transferred_total: 0,
                    last_modified: 0,
                };
                let uploader = std::thread::spawn(move || {
                    let (stream, _) = listener.accept().unwrap();
                    let controller = UploadController::new(1);
                    let mut uploaded = 0;
                    handle_inbound_peer(
                        stream,
                        "download-client",
                        "Uploader",
                        4662,
                        Some([3; 16]),
                        0,
                        10,
                        &controller,
                        &HashMap::new(),
                        ObfuscationPolicy {
                            supported: true,
                            requested: false,
                            required: false,
                        },
                        vec![shared_file],
                        &AtomicBool::new(false),
                        |_, total, _| uploaded = total,
                    );
                    assert!(!controller.has_slot("download-client"));
                    uploaded
                });

                let mut snap = transfer_snapshot(file_size, hash);
                snap.bitmap
                    .add_downloaded_range(payload.len() as u64, file_size);
                let data_dir = dir.path().join(format!("{persistent}-{large}"));
                let mut store = PartStore::open(&data_dir, &snap).unwrap();
                let cancel = AtomicBool::new(false);
                let mut received = 0;
                if persistent {
                    let context = Arc::new(Mutex::new(SharedDownloadContext {
                        store,
                        snap,
                        claimed_blocks: HashSet::new(),
                    }));
                    let mut named = false;
                    let mut saw_status = false;
                    let downloaded = download_from_peer_shared(
                        SocketAddrV4::new(Ipv4Addr::LOCALHOST, port),
                        PeerDownloadSettings {
                            nick: "Peer",
                            client_port: 4663,
                            user_hash: Some([4; 16]),
                            max_download_kbps: 0,
                            proxy: None,
                        },
                        &DownloadRateLimiter::default(),
                        &context,
                        &cancel,
                        |event, _| {
                            named |= event.remote_file_name.as_deref() == Some("published.bin");
                            saw_status |= event
                                .available_parts
                                .as_ref()
                                .is_some_and(|parts| parts.iter().all(|p| *p));
                            received += event.bytes_received_delta;
                        },
                    )
                    .unwrap();
                    assert_eq!(downloaded, payload.len() as u64);
                    assert!(named && saw_status);
                    let ctx = Arc::try_unwrap(context).ok().unwrap().into_inner().unwrap();
                    assert!(ctx.claimed_blocks.is_empty());
                    store = ctx.store;
                    snap = ctx.snap;
                } else {
                    let downloaded = download_from_peer(
                        Ipv4Addr::LOCALHOST,
                        port,
                        "Peer",
                        4663,
                        None,
                        &mut store,
                        &mut snap,
                        &cancel,
                        |event, _| received += event.bytes_received_delta,
                    )
                    .unwrap();
                    assert_eq!(downloaded, payload.len() as u64);
                }
                store.flush_durable(&mut snap).unwrap();
                assert_eq!(received, payload.len() as u64);
                assert_eq!(uploader.join().unwrap(), payload.len() as u64);
                assert_eq!(snap.ed2k_part_hashes, hashes);
                assert_eq!(snap.bitmap.completed_bytes(), file_size);
                assert_eq!(std::fs::read(store.part_path()).unwrap(), payload);
            }
        }
    }

    #[test]
    fn http_updates_follow_redirects_and_decode_chunked_payloads() {
        use std::io::{BufRead, BufReader};
        use std::net::TcpListener;

        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let worker = std::thread::spawn(move || {
            for (path, response) in [
                (
                    "/initial",
                    "HTTP/1.1 302 Found\r\nLocation: /servers\r\n\r\n",
                ),
                (
                    "/servers",
                    "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3;tag=value\r\nabc\r\n2\r\nde\r\n0\r\n\r\n",
                ),
                ("/missing", "HTTP/1.1 404 Not Found\r\n\r\n"),
            ] {
                let (mut stream, _) = listener.accept().unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(3)))
                    .unwrap();
                let mut reader = BufReader::new(&mut stream);
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                assert_eq!(line, format!("GET {path} HTTP/1.1\r\n"));
                loop {
                    line.clear();
                    assert_ne!(reader.read_line(&mut line).unwrap(), 0);
                    if line == "\r\n" {
                        break;
                    }
                }
                stream.write_all(response.as_bytes()).unwrap();
            }
        });
        let base = format!("http://127.0.0.1:{port}");
        assert_eq!(
            fetch_http_bytes(&format!("{base}/initial")).unwrap(),
            b"abcde"
        );
        assert!(
            fetch_http_bytes(&format!("{base}/missing"))
                .unwrap_err()
                .to_string()
                .contains("404")
        );
        assert_eq!(
            fetch_http_bytes("https://127.0.0.1/").unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        worker.join().unwrap();
    }

    #[test]
    fn test_sending_part_length_is_bounded_before_narrowing() {
        let start = 1u64 << 32;
        assert_eq!(received_part_len(start, start + 8, 32), 8);
        assert_eq!(received_part_len(start, start * 2, 32), 32);
        assert_eq!(received_part_len(start, start - 1, 32), 0);
    }

    #[test]
    fn test_search_result_rejects_blob_longer_than_remaining_packet() {
        // OP_SEARCHRESULT entry with one compact BLOB tag.
        let mut entry = [0u8; 32];
        entry[22..26].copy_from_slice(&1u32.to_le_bytes());
        entry[26..].copy_from_slice(&[0x87, 0x01, 0xFF, 0xFF, 0xFF, 0xFF]);
        assert!(parse_one_search_entry(&entry, 0, "test").is_none());
    }

    #[test]
    fn test_login_packet_includes_amule_version_and_no_compression() {
        let pkt = build_ed2k_login_packet("rMule", 4662, None);
        assert_eq!(pkt[0], OP_EDONKEYHEADER);
        let plen = u32::from_le_bytes([pkt[1], pkt[2], pkt[3], pkt[4]]) as usize;
        assert_eq!(plen + 5, pkt.len());
        assert_eq!(pkt[5], OP_LOGINREQUEST);
        // Tag count = 5 at offset 5 + 1 (opcode) + 16 (hash) + 4 (id) + 2 (port) = 28
        let tag_count = u32::from_le_bytes([pkt[28], pkt[29], pkt[30], pkt[31]]);
        assert_eq!(tag_count, 5);
        // Confirm CT_EMULE_VERSION (0xFB) bytes are present
        let ver_bytes = CT_EMULE_VERSION_AMULE_233.to_le_bytes();
        assert!(pkt.windows(4).any(|w| w == ver_bytes));
    }

    #[test]
    fn test_drain_ed2k_frames_parses_idchange_status_and_message() {
        let mut buf = Vec::new();
        // OP_SERVERMESSAGE (0x38): "hello"
        buf.push(OP_EDONKEYHEADER);
        buf.extend_from_slice(&(1u32 + 2 + 5).to_le_bytes());
        buf.push(OP_SERVERMESSAGE);
        buf.extend_from_slice(&5u16.to_le_bytes());
        buf.extend_from_slice(b"hello");

        // OP_SERVERSTATUS (0x34): 12345 users, 987654 files
        buf.push(OP_EDONKEYHEADER);
        buf.extend_from_slice(&9u32.to_le_bytes());
        buf.push(OP_SERVERSTATUS);
        buf.extend_from_slice(&12_345u32.to_le_bytes());
        buf.extend_from_slice(&987_654u32.to_le_bytes());

        // OP_IDCHANGE (0x40): LowID 3570610
        buf.push(OP_EDONKEYHEADER);
        buf.extend_from_slice(&5u32.to_le_bytes());
        buf.push(OP_IDCHANGE);
        buf.extend_from_slice(&3_570_610u32.to_le_bytes());

        // Trailing partial frame should stay buffered
        buf.extend_from_slice(&[OP_EDONKEYHEADER, 10, 0, 0, 0, OP_IDCHANGE]);

        let events = drain_ed2k_frames(&mut buf);
        assert_eq!(events.len(), 3);
        assert_eq!(buf.len(), 6);
        assert!(matches!(&events[0], ServerTcpEvent::ServerMessage(m) if m == "hello"));
        assert!(matches!(
            events[1],
            ServerTcpEvent::ServerStatus {
                users: 12_345,
                files: 987_654
            }
        ));
        assert!(matches!(
            events[2],
            ServerTcpEvent::IdChange {
                client_id: 3_570_610,
                is_high_id: false,
                tcp_flags: 0
            }
        ));
    }

    #[test]
    fn test_complete_offer_uses_capability_specific_address_fields() {
        let mut login_reply = vec![0xE3, 9, 0, 0, 0, 0x40, 203, 0, 113, 2, 0x01, 0, 0, 0];
        let events = drain_ed2k_frames(&mut login_reply);
        let [ServerTcpEvent::IdChange { client_id, tcp_flags, .. }] = events.as_slice()
        else {
            panic!("expected OP_IDCHANGE");
        };
        let files = [SharedFile {
            id: 1,
            file_name: "example.txt".into(),
            file_path: None,
            file_hash: [0xAA; 16],
            part_hashes: Vec::new(),
            aich_hash: None,
            file_size: 42,
            file_type: "Doc".into(),
            priority: crate::rmule::model::Priority::Normal,
            requests: 0,
            accepted_requests: 0,
            transferred_total: 0,
            last_modified: 0,
        }];
        let extended = build_offer_files_packet(&files, *client_id, 4662, *tcp_flags);
        assert_eq!(extended[5], 0x15);
        assert_eq!(&extended[6..10], &[1, 0, 0, 0]);
        assert_eq!(&extended[26..32], &[0xFB; 6]);
        let legacy_high = build_offer_files_packet(&files, *client_id, 4662, 0);
        assert_eq!(&legacy_high[26..32], &[203, 0, 113, 2, 0x36, 0x12]);
        let legacy_low = build_offer_files_packet(&files, 123_456, 4662, 0);
        assert_eq!(&legacy_low[26..32], &[0; 6]);
    }

    #[test]
    fn test_socks5_tcp_connect_and_auth() {
        // 1. Target echo server on localhost
        let target_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let target_addr = match target_listener.local_addr().unwrap() {
            SocketAddr::V4(v4) => v4,
            _ => unreachable!(),
        };
        let target_handle = std::thread::spawn(move || {
            let (mut s, _) = target_listener.accept().unwrap();
            let mut buf = [0u8; 5];
            s.read_exact(&mut buf).unwrap();
            assert_eq!(&buf, b"hello");
            s.write_all(b"world").unwrap();
        });

        // 2. Mock SOCKS5 server requiring RFC 1929 user/pass ("mule" / "s3cr3t")
        let proxy_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let proxy_port = proxy_listener.local_addr().unwrap().port();
        let proxy_handle = std::thread::spawn(move || {
            let (mut client, _) = proxy_listener.accept().unwrap();
            // Greeting: VER=5, NMETHODS, METHODS...
            let mut hdr = [0u8; 2];
            client.read_exact(&mut hdr).unwrap();
            assert_eq!(hdr[0], 0x05);
            let mut methods = vec![0u8; hdr[1] as usize];
            client.read_exact(&mut methods).unwrap();
            assert!(methods.contains(&0x02));
            // Select user/pass auth (0x02)
            client.write_all(&[0x05, 0x02]).unwrap();

            // RFC 1929 sub-negotiation
            let mut aver = [0u8; 2];
            client.read_exact(&mut aver).unwrap();
            assert_eq!(aver[0], 0x01);
            let mut user = vec![0u8; aver[1] as usize];
            client.read_exact(&mut user).unwrap();
            let mut plen = [0u8; 1];
            client.read_exact(&mut plen).unwrap();
            let mut pass = vec![0u8; plen[0] as usize];
            client.read_exact(&mut pass).unwrap();
            assert_eq!(&user, b"mule");
            assert_eq!(&pass, b"s3cr3t");
            client.write_all(&[0x01, 0x00]).unwrap();

            // CONNECT request (IPv4)
            let mut req = [0u8; 10];
            client.read_exact(&mut req).unwrap();
            assert_eq!(req[0], 0x05);
            assert_eq!(req[1], 0x01);
            assert_eq!(req[3], 0x01);
            let dst_ip = Ipv4Addr::new(req[4], req[5], req[6], req[7]);
            let dst_port = u16::from_be_bytes([req[8], req[9]]);
            assert_eq!(dst_ip, *target_addr.ip());
            assert_eq!(dst_port, target_addr.port());

            let mut upstream = TcpStream::connect((dst_ip, dst_port)).unwrap();
            client
                .write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
                .unwrap();

            // Relay 5 bytes each way
            let mut buf = [0u8; 5];
            client.read_exact(&mut buf).unwrap();
            upstream.write_all(&buf).unwrap();
            upstream.read_exact(&mut buf).unwrap();
            client.write_all(&buf).unwrap();
        });

        let cfg = Socks5Config {
            host: "127.0.0.1".to_string(),
            port: proxy_port,
            username: Some("mule".to_string()),
            password: Some("s3cr3t".to_string()),
        };
        let mut tunneled =
            connect_tcp_maybe_socks5(target_addr, Duration::from_secs(3), Some(&cfg)).unwrap();
        tunneled.write_all(b"hello").unwrap();
        let mut reply = [0u8; 5];
        tunneled.read_exact(&mut reply).unwrap();
        assert_eq!(&reply, b"world");

        proxy_handle.join().unwrap();
        target_handle.join().unwrap();
    }

    #[test]
    fn test_parse_request_parts_rejects_oversized_range_and_accepts_180kib() {
        // Real eD2K OP_REQUESTPARTS (0x47) wire body: 16-byte hash + 3x u32 start + 3x u32 end
        let mut valid_body = Vec::new();
        valid_body.extend_from_slice(&[0xAA; 16]);
        // starts: 0, 184320, 0
        valid_body.extend_from_slice(&0u32.to_le_bytes());
        valid_body.extend_from_slice(&184_320u32.to_le_bytes());
        valid_body.extend_from_slice(&0u32.to_le_bytes());
        // ends: 184320, 368640, 0
        valid_body.extend_from_slice(&184_320u32.to_le_bytes());
        valid_body.extend_from_slice(&368_640u32.to_le_bytes());
        valid_body.extend_from_slice(&0u32.to_le_bytes());

        let (hash, ranges) =
            parse_and_validate_request_parts(&valid_body, 1_000_000).expect("valid 180 KiB parts");
        assert_eq!(hash, [0xAA; 16]);
        assert_eq!(ranges, vec![(0, 184_320), (184_320, 368_640)]);

        // Oversized range: 184321 bytes (> 180 KiB) must be rejected
        let mut oversized_body = Vec::new();
        oversized_body.extend_from_slice(&[0xBB; 16]);
        oversized_body.extend_from_slice(&0u32.to_le_bytes());
        oversized_body.extend_from_slice(&0u32.to_le_bytes());
        oversized_body.extend_from_slice(&0u32.to_le_bytes());
        oversized_body.extend_from_slice(&(ED2K_MAX_REQUEST_PART_LEN as u32 + 1).to_le_bytes());
        oversized_body.extend_from_slice(&0u32.to_le_bytes());
        oversized_body.extend_from_slice(&0u32.to_le_bytes());

        assert!(
            parse_and_validate_request_parts(&oversized_body, 10_000_000).is_none(),
            "range > 180 KiB must be rejected"
        );
    }

    #[test]
    fn test_download_rate_limit_is_shared_across_reservations() {
        let limiter = DownloadRateLimiter::default();
        let now = Instant::now();
        assert_eq!(limiter.reserve(now, 1024, 1), now + Duration::from_secs(1));
        assert_eq!(limiter.reserve(now, 2048, 1), now + Duration::from_secs(3));
        assert_eq!(limiter.reserve(now, 2048, 0), now);
        let later = now + Duration::from_secs(10);
        assert_eq!(limiter.reserve(later, 1024, 1), later + Duration::from_secs(1));
    }

    #[test]
    fn test_upload_controller_enforces_slots_queue_ranking_and_global_pacing() {
        let ctrl = UploadController::new(2);
        assert_eq!(ctrl.request_slot("p1", 2), UploadSlotDecision::Granted);
        assert_eq!(ctrl.request_slot("p2", 2), UploadSlotDecision::Granted);
        assert!(ctrl.has_slot("p1"));
        assert_eq!(ctrl.request_slot("p3", 2), UploadSlotDecision::Queued(1));
        assert_eq!(ctrl.request_slot("p4", 2), UploadSlotDecision::Queued(2));
        assert_eq!(ctrl.request_slot("p5", 2), UploadSlotDecision::QueueFull);
        assert!(!ctrl.has_slot("p3"));

        ctrl.release_peer("p1");
        assert!(!ctrl.has_slot("p1"));
        assert_eq!(ctrl.request_slot("p3", 2), UploadSlotDecision::Granted);
        assert!(ctrl.has_slot("p3"));

        // Global pacer accumulates delay across multiple calls sharing the same controller
        let shutdown = AtomicBool::new(false);
        // 10 KiB at 200 KiB/s = 50ms per call; two consecutive calls should schedule ~100ms total
        let t0 = Instant::now();
        let d1 = ctrl.pace_upload(10_240, 200, &shutdown);
        let d2 = ctrl.pace_upload(10_240, 200, &shutdown);
        assert!(d1 >= Duration::from_millis(40));
        assert!(d2 >= Duration::from_millis(40));
        assert!(t0.elapsed() >= Duration::from_millis(85));
    }

    #[test]
    fn test_lowid_callback_request_and_frame_parsing() {
        // 1. Verify OP_CALLBACKREQUEST (0x1C) wire layout for LowID 12345 (0x00003039)
        let req = build_callback_request_packet(12_345);
        assert_eq!(req, vec![0xE3, 0x05, 0x00, 0x00, 0x00, 0x1C, 0x39, 0x30, 0x00, 0x00]);

        // 2. Real wire frames: OP_CALLBACKREQUESTED (0x35) + OP_CALLBACK_FAIL (0x36) + OP_FOUNDSOURCES (0x42)
        let mut wire = Vec::new();
        // OP_CALLBACKREQUESTED: 203.0.113.42 port 4662 (0x1236)
        wire.extend_from_slice(&[0xE3, 0x07, 0x00, 0x00, 0x00, 0x35, 203, 0, 113, 42, 0x36, 0x12]);
        // OP_CALLBACK_FAIL: LowID 9999 (0x0000270F)
        wire.extend_from_slice(&[0xE3, 0x05, 0x00, 0x00, 0x00, 0x36, 0x0F, 0x27, 0x00, 0x00]);
        // OP_FOUNDSOURCES: 16-byte hash + count=2 (1 HighID 198.51.100.7:4662, 1 LowID 4242)
        let mut fs = vec![0x11; 16];
        fs.push(2);
        fs.extend_from_slice(&[198, 51, 100, 7, 0x36, 0x12]);
        fs.extend_from_slice(&4242u32.to_le_bytes());
        fs.extend_from_slice(&4662u16.to_le_bytes());
        wire.extend_from_slice(&frame_packet(OP_EDONKEYHEADER, OP_FOUNDSOURCES, &fs));

        let events = drain_ed2k_frames(&mut wire);
        assert!(wire.is_empty());
        assert_eq!(events.len(), 3);

        match &events[0] {
            ServerTcpEvent::CallbackRequested {
                requester_ip,
                requester_port,
            } => {
                assert_eq!(*requester_ip, Ipv4Addr::new(203, 0, 113, 42));
                assert_eq!(*requester_port, 4662);
            }
            other => panic!("expected CallbackRequested, got {other:?}"),
        }
        match &events[1] {
            ServerTcpEvent::CallbackFailed { client_id } => assert_eq!(*client_id, 9999),
            other => panic!("expected CallbackFailed, got {other:?}"),
        }
        match &events[2] {
            ServerTcpEvent::FoundSources {
                file_hash,
                peers,
                low_id_sources,
            } => {
                assert_eq!(*file_hash, [0x11; 16]);
                assert_eq!(peers, &vec![(Ipv4Addr::new(198, 51, 100, 7), 4662)]);
                assert_eq!(low_id_sources, &vec![4242]);
            }
            other => panic!("expected FoundSources, got {other:?}"),
        }
    }

    #[test]
    fn test_md5_and_rc4_standard_vectors_and_obfuscation_handshake() {
        // RFC 1321 MD5 test vectors
        assert_eq!(
            md5_digest(b""),
            [
                0xd4, 0x1d, 0x8c, 0xd9, 0x8f, 0x00, 0xb2, 0x04, 0xe9, 0x80, 0x09, 0x98, 0xec, 0xf8,
                0x42, 0x7e
            ]
        );
        assert_eq!(
            md5_digest(b"abc"),
            [
                0x90, 0x01, 0x50, 0x98, 0x3c, 0xd2, 0x4f, 0xb0, 0xd6, 0x96, 0x3f, 0x7d, 0x28, 0xe1,
                0x7f, 0x72
            ]
        );

        // Standard RC4 test vector: Key = "Key", Plaintext = "Plaintext"
        let mut rc4 = Rc4State::new(b"Key");
        let mut data = b"Plaintext".to_vec();
        rc4.apply(&mut data);
        assert_eq!(data, vec![0xBB, 0xF3, 0x16, 0xE8, 0xD9, 0x40, 0xAF, 0x0A, 0xD3]);

        // eMule UserHash-keyed obfuscation handshake requester <-> responder
        let target_hash = [0x42u8; 16];
        let (wire, mut req_send, mut req_recv) =
            build_obfuscated_handshake_init(&target_hash, 0x1234_5678, 4);
        assert!(!matches!(wire[0], OP_EDONKEYHEADER | OP_EMULEPROT | 0xD4));

        // Wrong user hash must fail sync magic check
        assert!(try_accept_obfuscated_handshake(&wire, &[0x99u8; 16]).is_none());

        // Matching user hash accepts and produces valid encrypted MAGICVALUE_SYNC reply
        let (consumed, mut srv_send, mut srv_recv, mut reply) =
            try_accept_obfuscated_handshake(&wire, &target_hash).expect("valid handshake");
        assert_eq!(consumed, wire.len());
        req_recv.apply(&mut reply);
        let sync = u32::from_le_bytes([reply[0], reply[1], reply[2], reply[3]]);
        assert_eq!(sync, OBFUSCATION_MAGIC_SYNC);
        assert_eq!(reply[4], OBFUSCATION_METHOD_RC4);

        // Subsequent bidirectional encrypted frames match cleanly
        let mut msg = b"OP_HELLO_PAYLOAD".to_vec();
        req_send.apply(&mut msg);
        assert_ne!(&msg, b"OP_HELLO_PAYLOAD");
        srv_recv.apply(&mut msg);
        assert_eq!(&msg, b"OP_HELLO_PAYLOAD");

        let mut ans = b"OP_HELLOANSWER".to_vec();
        srv_send.apply(&mut ans);
        req_recv.apply(&mut ans);
        assert_eq!(&ans, b"OP_HELLOANSWER");
    }

    #[test]
    fn test_upload_controller_friend_slot_and_credit_priority() {
        let ctrl = UploadController::new(1);
        assert_eq!(ctrl.request_slot("regular-1", 4), UploadSlotDecision::Granted);
        // Dedicated friend slot bypasses full regular slots
        assert_eq!(
            ctrl.request_slot_with_priority("friend-1", 4, true, 1.0),
            UploadSlotDecision::Granted
        );
        assert!(ctrl.has_slot("friend-1"));

        // Queued peers are ordered by credit multiplier (high credit gets rank 1)
        assert_eq!(
            ctrl.request_slot_with_priority("low-credit", 4, false, 1.0),
            UploadSlotDecision::Queued(1)
        );
        assert_eq!(
            ctrl.request_slot_with_priority("high-credit", 4, false, 8.5),
            UploadSlotDecision::Queued(1)
        );
        assert_eq!(
            ctrl.request_slot_with_priority("low-credit", 4, false, 1.0),
            UploadSlotDecision::Queued(2)
        );
    }

    #[test]
    fn test_is_within_in_flight_rejects_unrequested_ranges() {
        let in_flight = vec![(0, 0, 184_320), (1, 184_320, 368_640)];
        assert!(is_within_in_flight(0, 10_240, &in_flight));
        assert!(is_within_in_flight(184_320, 368_640, &in_flight));
        // Empty, inverted, outside requested blocks, or straddling boundary must be rejected
        assert!(!is_within_in_flight(0, 0, &in_flight));
        assert!(!is_within_in_flight(100, 50, &in_flight));
        assert!(!is_within_in_flight(368_640, 378_880, &in_flight));
        assert!(!is_within_in_flight(180_000, 190_000, &in_flight));
    }

    #[test]
    fn test_global_search_selects_one_request_and_sums_distinct_server_reports() {
        let legacy = UdpSocket::bind("127.0.0.1:0").unwrap();
        let extended = UdpSocket::bind("127.0.0.1:0").unwrap();
        for server in [&legacy, &extended] {
            server.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        }
        let local = Ipv4Addr::LOCALHOST;
        let servers = [
            ("legacy".to_string(), local, legacy.local_addr().unwrap().port() - 4, 0),
            ("extended".to_string(), local, extended.local_addr().unwrap().port() - 4, 2),
        ];
        let cancel = AtomicBool::new(false);
        std::thread::scope(|scope| {
            let search = scope.spawn(|| {
                let mut counts = (0, 0);
                run_udp_global_search(&servers, "a", "All", &cancel, |_, _, results| {
                    for item in results {
                        counts = (item.sources, item.complete_sources);
                        if counts == (17, 7) {
                            cancel.store(true, Ordering::Release);
                        }
                    }
                });
                counts
            });
            let mut request = [0; 128];
            let (legacy_len, client) = legacy.recv_from(&mut request).unwrap();
            assert!(legacy_len > 2);
            assert_eq!(request[..2], [0xE3, 0x98]);
            let (extended_len, other_client) = extended.recv_from(&mut request).unwrap();
            assert!(extended_len > 2);
            assert_eq!(request[..2], [0xE3, 0x92]);
            assert_eq!(client, other_client);

            let send_reply = |socket: &UdpSocket, sources, complete| {
                let mut reply = vec![0xE3, 0x99];
                reply.extend_from_slice(&[0xAA; 16]);
                reply.extend_from_slice(&[0; 6]);
                reply.extend_from_slice(&[4, 0, 0, 0]);
                reply.extend_from_slice(&[0x91, 0x01, b'a']);
                reply.extend_from_slice(&[0x89, 0x02, 16]);
                reply.extend_from_slice(&[0x89, 0x15, sources]);
                reply.extend_from_slice(&[0x89, 0x30, complete]);
                socket.send_to(&reply, client).unwrap();
            };
            send_reply(&legacy, 10, 4);
            send_reply(&legacy, 10, 4);
            send_reply(&extended, 5, 2);
            send_reply(&legacy, 12, 5);
            assert_eq!(search.join().unwrap(), (17, 7));

            for server in [&legacy, &extended] {
                server.set_nonblocking(true).unwrap();
                assert_eq!(server.recv_from(&mut request).unwrap_err().kind(), io::ErrorKind::WouldBlock);
            }
        });
    }

    #[test]
    fn test_udp_globsearchres_and_globfoundsources_skip_e3_separators() {
        // Build 2 real OP_GLOBSEARCHRES entries separated by 0xE3 0x99
        let make_entry = |hash_byte: u8, name: &str, size: u32| -> Vec<u8> {
            let mut b = vec![hash_byte; 16];
            b.extend_from_slice(&0u32.to_le_bytes()); // client_id
            b.extend_from_slice(&0u16.to_le_bytes()); // client_port
            b.extend_from_slice(&2u32.to_le_bytes()); // tag_count = 2
            // Tag 1: FT_FILENAME (0x01, string)
            b.extend_from_slice(&[0x02, 0x01, 0x00, 0x01]);
            b.extend_from_slice(&(name.len() as u16).to_le_bytes());
            b.extend_from_slice(name.as_bytes());
            // Tag 2: FT_FILESIZE (0x02, u32)
            b.extend_from_slice(&[0x03, 0x01, 0x00, 0x02]);
            b.extend_from_slice(&size.to_le_bytes());
            b
        };
        let mut search_body = make_entry(0x11, "first.mkv", 1024);
        search_body.extend_from_slice(&[0xE3, 0x99]);
        search_body.extend_from_slice(&make_entry(0x22, "second.mkv", 2048));

        let results = parse_udp_search_result_packet(&search_body, "UDP");
        assert_eq!(results.len(), 2);
        assert_eq!(results[0].file_name, "first.mkv");
        assert_eq!(results[1].file_name, "second.mkv");
        assert_eq!(results[1].file_size, 2048);

        // Build 2 real OP_GLOBFOUNDSOURCES blocks separated by 0xE3 0x9B
        let mut src_body = vec![0xAA; 16];
        src_body.push(1);
        src_body.extend_from_slice(&[203, 0, 113, 1, 0x36, 0x12]);
        src_body.extend_from_slice(&[0xE3, 0x9B]);
        src_body.extend_from_slice(&[0xBB; 16]);
        src_body.push(1);
        src_body.extend_from_slice(&[198, 51, 100, 2, 0x36, 0x12]);

        let parsed = parse_udp_found_sources_packet(&src_body);
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].0, [0xAA; 16]);
        assert_eq!(parsed[0].1, vec![(Ipv4Addr::new(203, 0, 113, 1), 4662)]);
        assert_eq!(parsed[1].0, [0xBB; 16]);
        assert_eq!(parsed[1].1, vec![(Ipv4Addr::new(198, 51, 100, 2), 4662)]);
    }

    #[test]
    fn test_peer_hello_advertises_large_files_and_partial_source_selection() {
        // 1. Both OP_HELLO and OP_HELLOANSWER include CT_EMULE_MISCOPTIONS2 (0xFE) with LargeFiles bit 4
        let hello = build_peer_hello("rMuleTest", 4662, None);
        let ans = build_peer_hello_answer("rMuleTest", 4662, None);
        assert_eq!(&hello[23..27], &[0; 4]);
        assert_eq!(&ans[22..26], &[0; 4]);
        let expected_tag = [
            0x03, 0x01, 0x00, 0xFE,
            (CT_EMULE_MISCOPTIONS2_LARGEFILES_CRYPT & 0xFF) as u8,
            ((CT_EMULE_MISCOPTIONS2_LARGEFILES_CRYPT >> 8) & 0xFF) as u8,
            ((CT_EMULE_MISCOPTIONS2_LARGEFILES_CRYPT >> 16) & 0xFF) as u8,
            ((CT_EMULE_MISCOPTIONS2_LARGEFILES_CRYPT >> 24) & 0xFF) as u8,
        ];
        assert!(hello.windows(expected_tag.len()).any(|w| w == expected_tag));
        assert!(ans.windows(expected_tag.len()).any(|w| w == expected_tag));

        // 2. Partial source only has chunk 1 (not chunk 0) of a 2-chunk file
        let tmp = tempfile::tempdir().expect("tempdir");
        let file_size = crate::rmule::model::ED2K_CHUNK_SIZE + 500_000;
        let snap = crate::rmule::storage::rmdf::RmdlSnapshot {
            flags: 0,
            status: crate::rmule::model::DownloadStatus::Downloading,
            priority: crate::rmule::model::Priority::Normal,
            category: 0,
            file_size,
            ed2k_md4: [0x11; 16],
            created_at: 0,
            updated_at: 0,
            last_seen_complete: 0,
            transferred_bytes: 0,
            file_name: "two_chunks.bin".into(),
            target_dir: tmp.path().display().to_string(),
            file_type: "Any".into(),
            part_file_alias: None,
            aich_hash: None,
            blake3_root: None,
            ed2k_part_hashes: Vec::new(),
            blake3_chunk_hashes: Vec::new(),
            bitmap: crate::rmule::storage::bitmap::TransferBitmap::new(file_size),
            cached_peers: Vec::new(),
            raw_tags: Vec::new(),
        };
        let store = crate::rmule::storage::part_store::PartStore::open(tmp.path(), &snap)
            .expect("open store");
        let mut ctx = SharedDownloadContext {
            store,
            snap,
            claimed_blocks: HashSet::new(),
        };

        let peer_parts = vec![false, true];
        let claimed = ctx.claim_next_blocks_for_peer(3, Some(&peer_parts));
        assert_eq!(claimed.len(), 3);
        for &(_, s, _) in &claimed {
            assert!(
                s >= crate::rmule::model::ED2K_CHUNK_SIZE,
                "must only claim blocks from chunk 1 that peer actually has (got offset {s})"
            );
        }
    }

    #[test]
    fn test_upload_hashset_answer_and_request_parts_i64() {
        let fh = [0xAA; 16];
        let p0 = [0x11; 16];
        let p1 = [0x22; 16];
        let ans = build_hashset_answer(&fh, &[p0, p1]);
        assert_eq!(ans[0], OP_EDONKEYHEADER);
        assert_eq!(ans[5], OP_HASHSETANSWER);
        assert_eq!(&ans[6..22], &fh);
        assert_eq!(u16::from_le_bytes([ans[22], ans[23]]), 2);
        assert_eq!(&ans[24..40], &p0);
        assert_eq!(&ans[40..56], &p1);

        // 64-bit offsets above 4 GiB (5 GiB .. 5 GiB + 180 KiB)
        let five_gib: u64 = 5 * 1024 * 1024 * 1024;
        let mut body = Vec::new();
        body.extend_from_slice(&fh);
        body.extend_from_slice(&five_gib.to_le_bytes());
        body.extend_from_slice(&0u64.to_le_bytes());
        body.extend_from_slice(&0u64.to_le_bytes());
        body.extend_from_slice(&(five_gib + ED2K_MAX_REQUEST_PART_LEN).to_le_bytes());
        body.extend_from_slice(&0u64.to_le_bytes());
        body.extend_from_slice(&0u64.to_le_bytes());

        let (parsed_hash, ranges) =
            parse_and_validate_request_parts_i64(&body, five_gib + 1_000_000)
                .expect("valid >4 GiB range");
        assert_eq!(parsed_hash, fh);
        assert_eq!(ranges, vec![(five_gib, five_gib + ED2K_MAX_REQUEST_PART_LEN)]);

        // Oversized >180 KiB I64 range must be rejected
        body[40..48].copy_from_slice(&(five_gib + ED2K_MAX_REQUEST_PART_LEN + 1).to_le_bytes());
        assert!(parse_and_validate_request_parts_i64(&body, five_gib + 1_000_000).is_none());
    }
}
