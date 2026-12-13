//! `rmule-cli`: Standalone CLI controller & lightweight Search/Download Console UI for `rmuled`.
//!
//! Works against local `rmuled` (auto-spawning if needed) OR a remote `rmuled` over TCP
//! (`--remote HOST:PORT --password SECRET`), with zero GUI dependencies.
//!
//! Modes:
//!   rmule-cli                                     Launch interactive Search & Download Console UI
//!   rmule-cli console                             Launch interactive Search & Download Console UI
//!   rmule-cli status                              Show daemon & transfer summary
//!   rmule-cli connect                             Connect/disconnect eD2K & Kad2
//!   rmule-cli bootstrap-kad                       Bootstrap Kademlia2 over UDP
//!   rmule-cli servers                             List eD2K servers (sorted by users)
//!   rmule-cli search [global|server|kad|local] <QUERY>
//!   rmule-cli download <INDEX>                    Download result #INDEX from latest search
//!   rmule-cli add <ed2k://...>                    Add ed2k:// link
//!   rmule-cli transfers                           List active & completed downloads
//!   rmule-cli pause|resume|remove <ID>            Control a download task
//!   rmule-cli import <PATH>                       Import aMule/eMule profile/file
//!   rmule-cli stop                                Gracefully flush & stop daemon

use rmule::ipc::client::IpcClient;
use rmule::ipc::protocol::{DaemonSnapshot, DownloadAction, RpcRequest, RpcResponse};
use rmule::ipc::transport::default_endpoint_path;
use rmule::model::{
    DownloadStatus, SearchScope, format_bytes, format_speed,
};
use std::collections::{HashMap, HashSet};
use std::io::{self, BufRead, Write};
use std::path::PathBuf;
use std::time::{Duration, Instant};

// Compact ANSI styling helpers
const RESET: &str = "\x1b[0m";
const BOLD: &str = "\x1b[1m";
const DIM: &str = "\x1b[2m";
const RED: &str = "\x1b[31m";
const GREEN: &str = "\x1b[32m";
const YELLOW: &str = "\x1b[33m";
const BLUE: &str = "\x1b[34m";
const CYAN: &str = "\x1b[36m";

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut endpoint = default_endpoint_path();
    let mut remote: Option<(String, u16)> = None;
    let mut password = String::new();
    let mut positional: Vec<String> = Vec::new();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--endpoint" if i + 1 < args.len() => {
                endpoint = PathBuf::from(&args[i + 1]);
                i += 2;
            }
            "--remote" if i + 1 < args.len() => {
                let raw = &args[i + 1];
                let (h, p) = match raw.rsplit_once(':') {
                    Some((host, port_s)) => (host.to_string(), port_s.parse().unwrap_or(4712)),
                    None => (raw.clone(), 4712),
                };
                remote = Some((h, p));
                i += 2;
            }
            "--password" if i + 1 < args.len() => {
                password = args[i + 1].clone();
                i += 2;
            }
            "-h" | "--help" => {
                print_help();
                return;
            }
            other => {
                positional.push(other.to_string());
                i += 1;
            }
        }
    }

    let client = match remote {
        Some((host, port)) => IpcClient::remote(host, port, password),
        None => IpcClient::new(endpoint),
    };

    if positional.is_empty() || matches!(positional[0].as_str(), "console" | "ui") {
        if let Err(e) = client.ensure_daemon_running() {
            eprintln!("{RED}Failed to connect to rmuled ({}): {e}{RESET}", client.target_label());
            std::process::exit(1);
        }
        run_console_ui(&client);
        return;
    }

    let cmd = positional[0].as_str();
    if cmd != "stop"
        && let Err(e) = client.ensure_daemon_running()
    {
        eprintln!("{RED}Failed to connect to rmuled ({}): {e}{RESET}", client.target_label());
        std::process::exit(1);
    }

    match cmd {
        "status" => match call_state(&client, RpcRequest::GetState) {
            Ok((msg, snap)) => {
                if let Some(m) = msg {
                    println!("{m}");
                }
                print_header(&client, &snap);
                print_transfers(&snap);
            }
            Err(e) => die(&e),
        },
        "connect" => match call_state(
            &client,
            RpcRequest::ToggleConnectAll {
                preferred_server_id: None,
            },
        ) {
            Ok((msg, snap)) => {
                if let Some(m) = msg {
                    println!("{m}");
                }
                print_header(&client, &snap);
            }
            Err(e) => die(&e),
        },
        "bootstrap-kad" => match call_state(&client, RpcRequest::BootstrapKad) {
            Ok((msg, snap)) => {
                if let Some(m) = msg {
                    println!("{m}");
                }
                print_header(&client, &snap);
            }
            Err(e) => die(&e),
        },
        "servers" => match call_state(&client, RpcRequest::GetState) {
            Ok((_, mut snap)) => {
                snap.servers.sort_by_key(|server| std::cmp::Reverse(server.users));
                println!(
                    "{BOLD}{:<4} {:<30} {:<21} {:>9} {:>11} {:>7} {:<7}{RESET}",
                    "ID", "SERVER NAME", "ADDRESS", "USERS", "FILES", "PING", "PRIO"
                );
                for s in &snap.servers {
                    let live = if s.connected { " *" } else { "" };
                    let ping = s
                        .ping_ms
                        .map(|p| format!("{p}ms"))
                        .unwrap_or_else(|| "—".to_string());
                    println!(
                        "{:<4} {:<30} {:<21} {:>9} {:>11} {:>7} {:<7}",
                        s.id,
                        truncate_str(&format!("{}{live}", s.name), 30),
                        s.address(),
                        s.users,
                        s.files,
                        ping,
                        s.priority.label()
                    );
                }
            }
            Err(e) => die(&e),
        },
        "search" => {
            if positional.len() < 2 {
                die("Usage: rmule-cli search [global|server|kad|local] <query>");
            }
            let (scope, query) = if positional.len() >= 3 {
                match parse_scope(&positional[1]) {
                    Some(sc) => (sc, positional[2..].join(" ")),
                    None => (SearchScope::GlobalServers, positional[1..].join(" ")),
                }
            } else {
                (SearchScope::GlobalServers, positional[1].clone())
            };
            if let Err(e) = run_search_with_progress(&client, scope, &query) {
                die(&e);
            }
        }
        "download" | "dl" => {
            let idx: usize = positional
                .get(1)
                .and_then(|s| s.parse().ok())
                .unwrap_or_else(|| die("Usage: rmule-cli download <result_index>"));
            if let Err(e) = trigger_download_by_index(&client, idx) {
                die(&e);
            }
        }
        "add" => {
            let link = positional
                .get(1)
                .map(|s| s.as_str())
                .unwrap_or_else(|| die("Usage: rmule-cli add <ed2k://...>"));
            match call_state(
                &client,
                RpcRequest::AddEd2kLinks {
                    text: link.to_string(),
                },
            ) {
                Ok((msg, snap)) => {
                    if let Some(m) = msg {
                        println!("{GREEN}{m}{RESET}");
                    }
                    print_transfers(&snap);
                }
                Err(e) => die(&e),
            }
        }
        "transfers" | "ls" => match call_state(&client, RpcRequest::GetState) {
            Ok((_, snap)) => print_transfers(&snap),
            Err(e) => die(&e),
        },
        "pause" | "resume" | "remove" => {
            let id: u64 = positional
                .get(1)
                .and_then(|s| s.parse().ok())
                .unwrap_or_else(|| die(&format!("Usage: rmule-cli {cmd} <download_id>")));
            let action = match cmd {
                "pause" => DownloadAction::Pause,
                "resume" => DownloadAction::Resume,
                _ => DownloadAction::Remove,
            };
            match call_state(&client, RpcRequest::DownloadAction { id, action }) {
                Ok((msg, snap)) => {
                    if let Some(m) = msg {
                        println!("{m}");
                    }
                    print_transfers(&snap);
                }
                Err(e) => die(&e),
            }
        }
        "import" => {
            let path = positional
                .get(1)
                .map(|s| s.as_str())
                .unwrap_or_else(|| die("Usage: rmule-cli import <PATH>"));
            match call_state(
                &client,
                RpcRequest::ImportPath {
                    path: path.to_string(),
                },
            ) {
                Ok((msg, _)) => {
                    if let Some(m) = msg {
                        println!("{GREEN}{m}{RESET}");
                    }
                }
                Err(e) => die(&e),
            }
        }
        "stop" => match client.call(RpcRequest::Shutdown) {
            Ok(RpcResponse::Ack { message }) => println!("{GREEN}{message}{RESET}"),
            Ok(RpcResponse::Error { message }) => die(&message),
            Ok(_) => println!("Daemon stopped."),
            Err(e) => die(&format!("Failed to stop rmuled: {e}")),
        },
        other => die(&format!("Unknown command: {other}. Run `rmule-cli --help`.")),
    }
}

/// Interactive Console UI focused on simple Search & Download.
fn run_console_ui(client: &IpcClient) {
    println!(
        "{BOLD}{CYAN}rMule Console UI{RESET} {DIM}(Target: {}){RESET}",
        client.target_label()
    );
    println!(
        "{DIM}Commands: s <query> (Global) | ss <query> (Server) | sk <query> (Kad) | sl <query> (Local) | d <#> (Download) | t (Transfers) | w (Watch) | c (Connect) | q (Quit){RESET}\n"
    );

    if let Ok((_, snap)) = call_state(client, RpcRequest::GetState) {
        print_header(client, &snap);
    }

    let stdin = io::stdin();
    let mut lines = stdin.lock().lines();

    loop {
        print!("\n{BOLD}{CYAN}rmule>{RESET} ");
        let _ = io::stdout().flush();
        let Some(Ok(raw)) = lines.next() else {
            break;
        };
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        let mut parts = line.splitn(2, ' ');
        let verb = parts.next().unwrap_or("");
        let rest = parts.next().unwrap_or("").trim();

        match verb {
            "q" | "quit" | "exit" => {
                println!("{DIM}Exited console UI (rmuled keeps running in background).{RESET}");
                break;
            }
            "h" | "help" | "?" => {
                println!("  {BOLD}s <query>{RESET}   Search Global Servers (UDP)");
                println!("  {BOLD}ss <query>{RESET}  Search Local Server (TCP)");
                println!("  {BOLD}sk <query>{RESET}  Search Kad2 DHT");
                println!("  {BOLD}sl <query>{RESET}  Search Local Files");
                println!("  {BOLD}d <#>{RESET}       Download search result #");
                println!("  {BOLD}t{RESET}           Show Transfers");
                println!("  {BOLD}w{RESET}           Watch active transfers live (10s)");
                println!("  {BOLD}p/r/x <id>{RESET}  Pause / Resume / Remove download");
                println!("  {BOLD}c{RESET}           Connect / Disconnect eD2K & Kad2");
                println!("  {BOLD}q{RESET}           Quit console UI");
            }
            "s" | "sg" => {
                if rest.is_empty() {
                    println!("{YELLOW}Usage: s <keyword>{RESET}");
                } else if let Err(e) =
                    run_search_with_progress(client, SearchScope::GlobalServers, rest)
                {
                    println!("{RED}{e}{RESET}");
                }
            }
            "ss" => {
                if rest.is_empty() {
                    println!("{YELLOW}Usage: ss <keyword>{RESET}");
                } else if let Err(e) =
                    run_search_with_progress(client, SearchScope::LocalServer, rest)
                {
                    println!("{RED}{e}{RESET}");
                }
            }
            "sk" => {
                if rest.is_empty() {
                    println!("{YELLOW}Usage: sk <keyword>{RESET}");
                } else if let Err(e) = run_search_with_progress(client, SearchScope::Kad, rest) {
                    println!("{RED}{e}{RESET}");
                }
            }
            "sl" => {
                if let Err(e) = run_search_with_progress(client, SearchScope::LocalLibrary, rest) {
                    println!("{RED}{e}{RESET}");
                }
            }
            "d" | "dl" | "download" => match rest.parse::<usize>() {
                Ok(idx) => {
                    if let Err(e) = trigger_download_by_index(client, idx) {
                        println!("{RED}{e}{RESET}");
                    }
                }
                Err(_) => println!("{YELLOW}Usage: d <result_index>{RESET}"),
            },
            "t" | "transfers" | "ls" => match call_state(client, RpcRequest::GetState) {
                Ok((_, snap)) => {
                    print_header(client, &snap);
                    print_transfers(&snap);
                }
                Err(e) => println!("{RED}{e}{RESET}"),
            },
            "w" | "watch" => {
                let until = Instant::now() + Duration::from_secs(10);
                while Instant::now() < until {
                    if let Ok((_, snap)) = call_state(client, RpcRequest::GetState) {
                        print!("\r");
                        let active: Vec<_> = snap
                            .downloads
                            .iter()
                            .filter(|d| d.status == DownloadStatus::Downloading)
                            .collect();
                        if active.is_empty() {
                            println!();
                            print_transfers(&snap);
                            break;
                        }
                        let dl = active[0];
                        let pct = dl.progress() * 100.0;
                        print!(
                            "{CYAN}[{}]{RESET} {:.1}% ({}/{}) {} ({} active src)   ",
                            progress_bar(pct, 20),
                            pct,
                            format_bytes(dl.completed_bytes),
                            format_bytes(dl.file_size),
                            format_speed(dl.speed_bps),
                            dl.sources_active
                        );
                        let _ = io::stdout().flush();
                    }
                    std::thread::sleep(Duration::from_millis(500));
                }
                println!();
            }
            "p" | "r" | "x" => match rest.parse::<u64>() {
                Ok(id) => {
                    let action = match verb {
                        "p" => DownloadAction::Pause,
                        "r" => DownloadAction::Resume,
                        _ => DownloadAction::Remove,
                    };
                    match call_state(client, RpcRequest::DownloadAction { id, action }) {
                        Ok((msg, snap)) => {
                            if let Some(m) = msg {
                                println!("{m}");
                            }
                            print_transfers(&snap);
                        }
                        Err(e) => println!("{RED}{e}{RESET}"),
                    }
                }
                Err(_) => println!("{YELLOW}Usage: {verb} <download_id>{RESET}"),
            },
            "c" | "connect" => {
                match call_state(
                    client,
                    RpcRequest::ToggleConnectAll {
                        preferred_server_id: None,
                    },
                ) {
                    Ok((msg, snap)) => {
                        if let Some(m) = msg {
                            println!("{m}");
                        }
                        print_header(client, &snap);
                    }
                    Err(e) => println!("{RED}{e}{RESET}"),
                }
            }
            other => {
                println!("{YELLOW}Unknown command '{other}'. Type 'h' for help.{RESET}");
            }
        }
    }
}

fn run_search_with_progress(
    client: &IpcClient,
    scope: SearchScope,
    query: &str,
) -> Result<(), String> {
    let (_, snap) = call_state(
        client,
        RpcRequest::StartSearch {
            query: query.to_string(),
            scope,
            file_type: "All".to_string(),
        },
    )?;
    let search_id = snap
        .searches
        .last()
        .map(|s| s.id)
        .ok_or_else(|| "Search session was not created".to_string())?;

    let final_snap = loop {
        let (_, cur) = call_state(client, RpcRequest::GetState)?;
        let Some(sess) = cur.searches.iter().find(|s| s.id == search_id) else {
            return Err("Search tab closed".to_string());
        };
        print!(
            "\r{CYAN}[{}]{RESET} {:>3}%  {}   ",
            progress_bar(f32::from(sess.progress), 22),
            sess.progress,
            truncate_str(&sess.status_text, 64)
        );
        let _ = io::stdout().flush();
        if !sess.in_progress {
            println!();
            break cur;
        }
        std::thread::sleep(Duration::from_millis(250));
    };

    if let Some(sess) = final_snap.searches.iter().find(|s| s.id == search_id) {
        let existing: HashMap<[u8; 16], DownloadStatus> = final_snap
            .downloads
            .iter()
            .map(|d| (d.file_hash, d.status.clone()))
            .collect();
        let shared: HashSet<[u8; 16]> = final_snap.shared_files.iter().map(|s| s.file_hash).collect();
        let cancelled: HashSet<[u8; 16]> = final_snap.cancelled_hashes.iter().copied().collect();

        println!(
            "{BOLD}{:<4} {:<48} {:>10} {:>7} {:<16}{RESET}",
            "#", "FILE NAME", "SIZE", "SRC", "ORIGIN"
        );
        if sess.results.is_empty() {
            println!("{DIM}(No results){RESET}");
        } else {
            for (idx, r) in sess.results.iter().take(25).enumerate() {
                let (color, tag) = match (existing.get(&r.file_hash), shared.contains(&r.file_hash), cancelled.contains(&r.file_hash)) {
                    (Some(DownloadStatus::Downloading), _, _) => (BLUE, " [DL]"),
                    (Some(DownloadStatus::Waiting | DownloadStatus::Paused), _, _) => (CYAN, " [Q]"),
                    (Some(DownloadStatus::Complete), _, _) | (_, true, _) => (GREEN, " [OK]"),
                    (_, false, true) => (YELLOW, " [CAN]"),
                    _ => ("", ""),
                };
                println!(
                    "{color}{:<4} {:<48} {:>10} {:>7} {:<16}{RESET}",
                    idx,
                    truncate_str(&format!("{}{tag}", r.file_name), 48),
                    format_bytes(r.file_size),
                    r.sources,
                    truncate_str(&r.origin, 16)
                );
            }
            if sess.results.len() > 25 {
                println!(
                    "{DIM}... showing top 25 of {} results (use `d <#>` to download){RESET}",
                    sess.results.len()
                );
            }
        }
    }
    Ok(())
}

fn trigger_download_by_index(client: &IpcClient, idx: usize) -> Result<(), String> {
    let (_, snap) = call_state(client, RpcRequest::GetState)?;
    let item = snap
        .searches
        .last()
        .and_then(|s| s.results.get(idx))
        .cloned()
        .ok_or_else(|| format!("No search result at index {idx}. Run a search first."))?;

    let (msg, updated) = call_state(
        client,
        RpcRequest::StartDownloadFromSearch {
            file_name: item.file_name,
            file_size: item.file_size,
            file_hash: item.file_hash,
            file_type: item.file_type,
            sources: item.sources,
        },
    )?;
    if let Some(m) = msg {
        println!("{GREEN}{m}{RESET}");
    }
    print_transfers(&updated);
    Ok(())
}

fn print_header(client: &IpcClient, snap: &DaemonSnapshot) {
    let dl_bps: u64 = snap.downloads.iter().map(|d| d.speed_bps).sum();
    let ul_bps: u64 = snap.uploads.iter().map(|u| u.speed_bps).sum();
    let free_str = snap
        .temp_free_bytes
        .map(format_bytes)
        .unwrap_or_else(|| "—".to_string());
    println!(
        "{BOLD}[{} PID {}]{RESET} eD2K: {} ({}) | Kad: {} ({} nodes) | Down: {} | Up: {} | Free: {}",
        client.target_label(),
        snap.pid,
        snap.ed2k_state.label(),
        snap.client_id_label,
        snap.kad_state.label(),
        snap.kad_nodes.len(),
        format_speed(dl_bps),
        format_speed(ul_bps),
        free_str
    );
    if let Some(ref warn) = snap.disk_space_warning {
        println!("{RED}{BOLD}WARNING: {warn}{RESET}");
    }
}

fn print_transfers(snap: &DaemonSnapshot) {
    if snap.downloads.is_empty() {
        println!("{DIM}No transfers in queue.{RESET}");
        return;
    }
    println!(
        "{BOLD}{:<4} {:<38} {:<16} {:>10} {:>10} {:<11}{RESET}",
        "ID", "FILE NAME", "PROGRESS", "SPEED", "SIZE", "STATUS"
    );
    for d in &snap.downloads {
        let pct = d.progress() * 100.0;
        let color = match d.status {
            DownloadStatus::Complete => GREEN,
            DownloadStatus::Downloading => CYAN,
            DownloadStatus::Paused => YELLOW,
            DownloadStatus::Error(_) => RED,
            _ => "",
        };
        println!(
            "{color}{:<4} {:<38} [{}] {:>5.1}% {:>10} {:>10} {:<11}{RESET}",
            d.id,
            truncate_str(&d.file_name, 38),
            progress_bar(pct, 10),
            pct,
            format_speed(d.speed_bps),
            format_bytes(d.file_size),
            d.status.label()
        );
    }
}

fn progress_bar(pct: f32, width: usize) -> String {
    let filled = ((pct.clamp(0.0, 100.0) / 100.0) * width as f32).round() as usize;
    let empty = width.saturating_sub(filled);
    format!("{}{}", "█".repeat(filled), "░".repeat(empty))
}

fn truncate_str(s: &str, max_chars: usize) -> String {
    let count = s.chars().count();
    if count <= max_chars {
        s.to_string()
    } else if max_chars > 1 {
        let mut out: String = s.chars().take(max_chars - 1).collect();
        out.push('…');
        out
    } else {
        s.chars().take(max_chars).collect()
    }
}

fn parse_scope(s: &str) -> Option<SearchScope> {
    match s.to_ascii_lowercase().as_str() {
        "global" | "g" => Some(SearchScope::GlobalServers),
        "server" | "s" | "local_server" => Some(SearchScope::LocalServer),
        "kad" | "k" => Some(SearchScope::Kad),
        "local" | "library" | "l" => Some(SearchScope::LocalLibrary),
        _ => None,
    }
}

fn call_state(
    client: &IpcClient,
    req: RpcRequest,
) -> Result<(Option<String>, Box<DaemonSnapshot>), String> {
    match client.call(req) {
        Ok(RpcResponse::State {
            message,
            is_error,
            snapshot,
        }) => {
            if is_error && let Some(ref m) = message {
                return Err(m.clone());
            }
            Ok((message, snapshot))
        }
        Ok(RpcResponse::Error { message }) => Err(message),
        Ok(other) => Err(format!("Unexpected RPC response: {other:?}")),
        Err(e) => Err(format!("RPC error: {e}")),
    }
}

fn die(msg: &str) -> ! {
    eprintln!("{RED}Error: {msg}{RESET}");
    std::process::exit(1);
}

fn print_help() {
    println!(
        "rmule-cli — Standalone CLI & Search/Download Console UI for rMule\n\n\
         USAGE:\n\
           rmule-cli [OPTIONS] [COMMAND]\n\n\
         OPTIONS:\n\
           --remote <HOST:PORT>     Connect to remote rmuled over TCP (default port 4712)\n\
           --password <SECRET>      Remote RPC password (ECPassword)\n\
           --endpoint <PATH>        Custom local IPC socket path\n\
           -h, --help               Show this help\n\n\
         COMMANDS:\n\
           (none) | console         Launch interactive Search & Download Console UI\n\
           status                   Show daemon status, speeds, free disk & transfers\n\
           connect                  Connect/disconnect eD2K & Kad2\n\
           bootstrap-kad            Bootstrap Kademlia2 over UDP\n\
           servers                  List eD2K servers sorted by users\n\
           search [global|server|kad|local] <QUERY>\n\
           download <INDEX>         Download search result #INDEX\n\
           add <ed2k://...>         Add ed2k:// file or server link\n\
           transfers                List transfers with progress bars\n\
           pause|resume|remove <ID> Control a transfer\n\
           import <PATH>            Import aMule/eMule profile or file\n\
           stop                     Flush snapshots and stop rmuled"
    );
}
