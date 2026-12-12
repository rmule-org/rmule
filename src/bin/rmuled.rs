//! `rmuled`: Lightweight, headless, zero-GUI rMule background daemon & CLI controller.
//!
//! Runs with zero GPUI/Metal/AppKit dependency (~2-4 MB binary, ~3-6 MB background RSS).
//! Usage:
//!   rmuled                         Start background daemon on OS-default local IPC endpoint
//!   rmuled --endpoint <PATH>       Start daemon at custom IPC socket/endpoint path
//!   rmuled --status                Query running rmuled status via local IPC
//!   rmuled --import <PATH>         Import aMule/eMule directory or file into running rmuled
//!   rmuled --add <ed2k://...>      Add ed2k:// link to running rmuled
//!   rmuled --stop                  Flush all .rmdl snapshots and stop running rmuled

use rmule::ipc::client::IpcClient;
use rmule::ipc::protocol::{RpcRequest, RpcResponse};
use rmule::ipc::server::DaemonServer;
use rmule::ipc::transport::default_endpoint_path;
use rmule::model::{SearchScope, format_bytes};
use rmule::storage::platform::default_rmule_config_dir;
use std::path::PathBuf;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut endpoint = default_endpoint_path();
    let mut config_dir = default_rmule_config_dir();
    let mut remote_target: Option<(String, u16)> = None;
    let mut listen_addr: Option<String> = None;
    let mut password: Option<String> = None;
    let mut cmd_mode: Option<(String, Option<String>, Option<String>)> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--endpoint" if i + 1 < args.len() => {
                endpoint = PathBuf::from(&args[i + 1]);
                i += 2;
            }
            "--config-dir" if i + 1 < args.len() => {
                config_dir = PathBuf::from(&args[i + 1]);
                i += 2;
            }
            "--listen" if i + 1 < args.len() => {
                listen_addr = Some(args[i + 1].clone());
                i += 2;
            }
            "--remote" if i + 1 < args.len() => {
                let raw = &args[i + 1];
                let (h, p) = match raw.rsplit_once(':') {
                    Some((host, port_s)) => (host.to_string(), port_s.parse().unwrap_or(4712)),
                    None => (raw.clone(), 4712),
                };
                remote_target = Some((h, p));
                i += 2;
            }
            "--password" if i + 1 < args.len() => {
                password = Some(args[i + 1].clone());
                i += 2;
            }
            "--status" | "--stop" | "--connect" | "--refresh-stats" | "--bootstrap-kad" | "--mcp" => {
                cmd_mode = Some((args[i].clone(), None, None));
                i += 1;
            }
            "--import" | "--add" | "--download" if i + 1 < args.len() => {
                cmd_mode = Some((args[i].clone(), Some(args[i + 1].clone()), None));
                i += 2;
            }
            "--search" if i + 2 < args.len() => {
                cmd_mode = Some((
                    args[i].clone(),
                    Some(args[i + 1].clone()),
                    Some(args[i + 2].clone()),
                ));
                i += 3;
            }
            "--help" | "-h" => {
                print_help();
                return;
            }
            other => {
                eprintln!("Unknown argument: {other}");
                print_help();
                std::process::exit(2);
            }
        }
    }

    if let Some((cmd, arg1, arg2)) = cmd_mode {
        let client = match remote_target {
            Some((host, port)) => IpcClient::remote(host, port, password.unwrap_or_default()),
            None => IpcClient::new(endpoint),
        };
        if cmd == "--mcp" {
            if let Err(e) = rmule::mcp::run_mcp_stdio(&client) {
                eprintln!("rmuled MCP server exited with error: {e}");
                std::process::exit(1);
            }
            return;
        }
        let req = match cmd.as_str() {
            "--status" => RpcRequest::GetState,
            "--stop" => RpcRequest::Shutdown,
            "--connect" => RpcRequest::ToggleConnectAll {
                preferred_server_id: None,
            },
            "--refresh-stats" => RpcRequest::RefreshServerStats,
            "--bootstrap-kad" => RpcRequest::BootstrapKad,
            "--import" => RpcRequest::ImportPath {
                path: arg1.unwrap_or_default(),
            },
            "--add" => RpcRequest::AddEd2kLinks {
                text: arg1.unwrap_or_default(),
            },
            "--search" => {
                let scope = match arg1.as_deref().unwrap_or("global") {
                    "server" | "local_server" => SearchScope::LocalServer,
                    "kad" => SearchScope::Kad,
                    "local" | "library" => SearchScope::LocalLibrary,
                    _ => SearchScope::GlobalServers,
                };
                RpcRequest::StartSearch {
                    query: arg2.unwrap_or_default(),
                    scope,
                    file_type: "All".to_string(),
                }
            }
            "--download" => {
                // Download the N-th result (0-based) from the latest search tab
                let idx: usize = arg1.as_deref().unwrap_or("0").parse().unwrap_or(0);
                let Ok(RpcResponse::State { snapshot, .. }) = client.call(RpcRequest::GetState)
                else {
                    eprintln!("Failed to query state before --download");
                    std::process::exit(1);
                };
                let Some(item) = snapshot
                    .searches
                    .last()
                    .and_then(|s| s.results.get(idx))
                    .cloned()
                else {
                    eprintln!("No search result at index {idx}");
                    std::process::exit(1);
                };
                RpcRequest::StartDownloadFromSearch {
                    file_name: item.file_name,
                    file_size: item.file_size,
                    file_hash: item.file_hash,
                    file_type: item.file_type,
                    sources: item.sources,
                }
            }
            _ => unreachable!(),
        };
        match client.call(req) {
            Ok(RpcResponse::State {
                message,
                snapshot,
                is_error,
            }) => {
                if let Some(m) = message {
                    println!("{m}");
                }
                println!(
                    "rmuled PID {} | uptime {}s | eD2K: {} ({}) | Kad: {} ({} nodes) | transfers: {} | servers: {} | searches: {} | shared: {}",
                    snapshot.pid,
                    snapshot.uptime_secs,
                    snapshot.ed2k_state.label(),
                    snapshot.client_id_label,
                    snapshot.kad_state.label(),
                    snapshot.kad_nodes.len(),
                    snapshot.downloads.len(),
                    snapshot.servers.len(),
                    snapshot.searches.len(),
                    snapshot.shared_files.len(),
                );
                for s in &snapshot.searches {
                    println!(
                        "  [Search #{}: {} \"{}\"] {}% ({}) — {} result(s)",
                        s.id,
                        s.scope.label(),
                        s.query,
                        s.progress,
                        if s.in_progress { "running" } else { "done" },
                        s.results.len()
                    );
                    for (idx, r) in s.results.iter().take(5).enumerate() {
                        println!(
                            "    [{idx}] {} ({}, {} src, via {})",
                            r.file_name,
                            format_bytes(r.file_size),
                            r.sources,
                            r.origin
                        );
                    }
                }
                for d in &snapshot.downloads {
                    println!(
                        "  [DL #{}] {} — {:?} ({}/{} bytes, {} src)",
                        d.id,
                        d.file_name,
                        d.status,
                        d.completed_bytes,
                        d.file_size,
                        d.sources_total
                    );
                }
                if is_error {
                    std::process::exit(1);
                }
            }
            Ok(RpcResponse::Ack { message }) => println!("{message}"),
            Ok(RpcResponse::Unchanged { state_rev }) => println!("Unchanged (rev {state_rev})"),
            Ok(RpcResponse::Pong {
                pid,
                uptime_secs,
                version,
            }) => println!("rmuled v{version} (PID {pid}, uptime {uptime_secs}s)"),
            Ok(RpcResponse::Error { message }) => {
                eprintln!("Error: {message}");
                std::process::exit(1);
            }
            Err(e) => {
                eprintln!("Failed to reach rmuled: {e}");
                std::process::exit(1);
            }
        }
        return;
    }

    rmule::rmule::storage::platform::install_shutdown_signal_handler();
    let mut server = DaemonServer::new(endpoint.clone(), config_dir);
    if let Some(addr) = listen_addr {
        let pw = password.unwrap_or_default();
        if pw.trim().is_empty() {
            eprintln!("Error: --listen requires --password <SECRET> for authenticated remote RPC.");
            std::process::exit(2);
        }
        eprintln!("rmuled remote TCP RPC enabled on {addr}");
        server = server.with_remote_listen(addr, pw);
    }
    eprintln!(
        "rmuled v{} listening on {}",
        env!("CARGO_PKG_VERSION"),
        endpoint.display()
    );
    if let Err(e) = server.run_forever() {
        eprintln!("rmuled exited with error: {e}");
        std::process::exit(1);
    }
}

fn print_help() {
    println!(
        "rmuled — Headless rMule Background Daemon & CLI Controller\n\n\
         USAGE:\n\
           rmuled [OPTIONS]\n\n\
         OPTIONS:\n\
           --endpoint <PATH>               Custom IPC socket/endpoint path\n\
           --config-dir <PATH>             Custom rMule config directory\n\
           --status                        Show running rmuled status, searches & downloads\n\
           --connect                       Connect/disconnect eD2K server\n\
           --refresh-stats                 Refresh live UDP server user/file counts\n\
           --search <global|server|kad|local> <QUERY>  Run a search in a new tab\n\
           --download <IDX>                Download result #IDX from latest search tab\n\
           --import <PATH>                 Import aMule/eMule directory or file into running rmuled\n\
           --add <ed2k://...>              Add ed2k:// link to running rmuled\n\
           --stop                          Flush .rmdl snapshots and stop running rmuled\n\
           -h, --help                      Show this help"
    );
}
