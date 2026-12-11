//! Lightweight, zero-dependency MCP (Model Context Protocol, JSON-RPC 2.0 over stdio)
//! server embedded in `rmuled --mcp` for simple AI-driven Search & Download control.
//!
//! Exposed tools:
//! - `rmule_status`: Show daemon status, eD2K/Kad state, speeds, free disk & transfers
//! - `rmule_connect`: Connect or disconnect eD2K & Kad2 networks
//! - `rmule_search`: Search files across global/server/kad/local and return numbered results
//! - `rmule_download`: Start downloading a search result by index OR an `ed2k://` link
//! - `rmule_transfers`: List downloads or pause/resume/remove a download by ID

use crate::rmule::ipc::client::IpcClient;
use crate::rmule::ipc::protocol::{DownloadAction, RpcRequest, RpcResponse};
use crate::rmule::model::{SearchScope, format_bytes, format_speed};
use serde_json::{Value, json};
use std::io::{self, BufRead, Write};
use std::time::{Duration, Instant};

const MCP_PROTOCOL_VERSION: &str = "2024-11-05";

/// Runs the blocking MCP JSON-RPC 2.0 stdio loop, forwarding tool calls to `client`.
pub fn run_mcp_stdio(client: &IpcClient) -> io::Result<()> {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut out = stdout.lock();

    for line_res in stdin.lock().lines() {
        let line = line_res?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(reply) = handle_jsonrpc_line(trimmed, client) {
            let encoded = serde_json::to_string(&reply).unwrap_or_else(|_| {
                "{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32603,\"message\":\"Serialization error\"}}".to_string()
            });
            writeln!(out, "{encoded}")?;
            out.flush()?;
        }
    }
    Ok(())
}

/// Processes a single JSON-RPC 2.0 message line and returns an optional JSON-RPC response
/// (`None` for notifications that have no `id`).
pub fn handle_jsonrpc_line(line: &str, client: &IpcClient) -> Option<Value> {
    let req: Value = match serde_json::from_str(line) {
        Ok(v) => v,
        Err(e) => {
            return Some(json!({
                "jsonrpc": "2.0",
                "id": Value::Null,
                "error": { "code": -32700, "message": format!("Parse error: {e}") }
            }));
        }
    };

    let id = req.get("id").cloned();
    let method = req.get("method").and_then(|m| m.as_str()).unwrap_or("");
    let params = req.get("params").cloned().unwrap_or_else(|| json!({}));

    // Notifications (no id) require no response per JSON-RPC 2.0
    if id.is_none() || method.starts_with("notifications/") {
        return None;
    }
    let id = id.unwrap_or(Value::Null);

    let result = match method {
        "initialize" => Ok(json!({
            "protocolVersion": MCP_PROTOCOL_VERSION,
            "capabilities": { "tools": {} },
            "serverInfo": {
                "name": "rmuled-mcp",
                "version": env!("CARGO_PKG_VERSION")
            }
        })),
        "ping" => Ok(json!({})),
        "tools/list" => Ok(json!({ "tools": tool_definitions() })),
        "tools/call" => {
            let name = params.get("name").and_then(|n| n.as_str()).unwrap_or("");
            let args = params.get("arguments").cloned().unwrap_or_else(|| json!({}));
            match call_tool(name, &args, client) {
                Ok(text) => Ok(json!({
                    "content": [{ "type": "text", "text": text }],
                    "isError": false
                })),
                Err(err_text) => Ok(json!({
                    "content": [{ "type": "text", "text": err_text }],
                    "isError": true
                })),
            }
        }
        _ => Err((-32601, format!("Method not found: {method}"))),
    };

    Some(match result {
        Ok(res) => json!({ "jsonrpc": "2.0", "id": id, "result": res }),
        Err((code, msg)) => json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": { "code": code, "message": msg }
        }),
    })
}

pub fn tool_definitions() -> Vec<Value> {
    vec![
        json!({
            "name": "rmule_status",
            "description": "Get rMule daemon status including eD2K/Kad connection state, download/upload speeds, free disk space, and current transfers.",
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }
        }),
        json!({
            "name": "rmule_connect",
            "description": "Toggle connecting or disconnecting rMule from eD2K servers and Kademlia2.",
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }
        }),
        json!({
            "name": "rmule_search",
            "description": "Search files on eD2K/Kad/local library and return numbered results ready for rmule_download.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "query": {
                        "type": "string",
                        "description": "Search keyword (e.g. 'ubuntu', 'readme')"
                    },
                    "scope": {
                        "type": "string",
                        "enum": ["global", "server", "kad", "local"],
                        "description": "Search scope: global (UDP all servers, default), server (connected TCP server), kad (Kademlia2 DHT), or local (shared/queue files)."
                    },
                    "file_type": {
                        "type": "string",
                        "enum": ["All", "Arc", "Audio", "Iso", "Image", "Pro", "Doc", "Video", "emulecollection"],
                        "description": "Optional aMule eD2K file type filter (default: All)."
                    },
                    "limit": {
                        "type": "integer",
                        "description": "Maximum number of results to return (default: 20)."
                    }
                },
                "required": ["query"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "rmule_download",
            "description": "Start downloading a file either by search result index (from the latest rmule_search) or by an ed2k:// link.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "index": {
                        "type": "integer",
                        "description": "0-based result index from the latest rmule_search."
                    },
                    "ed2k_link": {
                        "type": "string",
                        "description": "Direct ed2k://|file|...| link to add and queue."
                    }
                },
                "additionalProperties": false
            }
        }),
        json!({
            "name": "rmule_transfers",
            "description": "List current downloads with progress and speeds, or pause/resume/remove a download by ID.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "action": {
                        "type": "string",
                        "enum": ["list", "pause", "resume", "remove"],
                        "description": "Action to perform (default: list)."
                    },
                    "id": {
                        "type": "integer",
                        "description": "Download ID (required for pause, resume, remove)."
                    }
                },
                "additionalProperties": false
            }
        }),
    ]
}

fn call_tool(name: &str, args: &Value, client: &IpcClient) -> Result<String, String> {
    client
        .ensure_daemon_running()
        .map_err(|e| format!("Failed connecting to rmuled ({}): {e}", client.target_label()))?;

    match name {
        "rmule_status" => {
            let (_, snap) = rpc_state(client, RpcRequest::GetState)?;
            let dl_bps: u64 = snap.downloads.iter().map(|d| d.speed_bps).sum();
            let ul_bps: u64 = snap.uploads.iter().map(|u| u.speed_bps).sum();
            let summary = json!({
                "target": client.target_label(),
                "pid": snap.pid,
                "ed2k": snap.ed2k_state.label(),
                "client_id": snap.client_id_label,
                "kad": snap.kad_state.label(),
                "kad_nodes": snap.kad_nodes.len(),
                "down_speed": format_speed(dl_bps),
                "up_speed": format_speed(ul_bps),
                "free_disk": snap.temp_free_bytes.map(format_bytes),
                "disk_warning": snap.disk_space_warning,
                "transfers_count": snap.downloads.len(),
                "shared_count": snap.shared_files.len(),
            });
            Ok(serde_json::to_string_pretty(&summary).unwrap_or_default())
        }
        "rmule_connect" => {
            let (msg, snap) = rpc_state(
                client,
                RpcRequest::ToggleConnectAll {
                    preferred_server_id: None,
                },
            )?;
            let out = json!({
                "message": msg,
                "ed2k": snap.ed2k_state.label(),
                "client_id": snap.client_id_label,
                "kad": snap.kad_state.label(),
                "kad_nodes": snap.kad_nodes.len(),
            });
            Ok(serde_json::to_string_pretty(&out).unwrap_or_default())
        }
        "rmule_search" => {
            let query = args
                .get("query")
                .and_then(|q| q.as_str())
                .unwrap_or("")
                .trim()
                .to_string();
            if query.is_empty() {
                return Err("Missing required parameter: query".to_string());
            }
            let scope = match args.get("scope").and_then(|s| s.as_str()).unwrap_or("global") {
                "server" => SearchScope::LocalServer,
                "kad" => SearchScope::Kad,
                "local" => SearchScope::LocalLibrary,
                _ => SearchScope::GlobalServers,
            };
            let file_type = args
                .get("file_type")
                .and_then(|f| f.as_str())
                .unwrap_or("All")
                .to_string();
            let limit = args
                .get("limit")
                .and_then(|l| l.as_u64())
                .unwrap_or(20)
                .clamp(1, 100) as usize;

            let (_, snap) = rpc_state(
                client,
                RpcRequest::StartSearch {
                    query: query.clone(),
                    scope,
                    file_type,
                },
            )?;
            let search_id = snap
                .searches
                .last()
                .map(|s| s.id)
                .ok_or_else(|| "Search failed to start".to_string())?;

            let deadline = Instant::now() + Duration::from_secs(12);
            let final_snap = loop {
                let (_, cur) = rpc_state(client, RpcRequest::GetState)?;
                let done = cur
                    .searches
                    .iter()
                    .find(|s| s.id == search_id)
                    .map(|s| !s.in_progress)
                    .unwrap_or(true);
                if done || Instant::now() >= deadline {
                    break cur;
                }
                std::thread::sleep(Duration::from_millis(250));
            };

            let sess = final_snap
                .searches
                .iter()
                .find(|s| s.id == search_id)
                .ok_or_else(|| "Search session disappeared".to_string())?;

            let items: Vec<Value> = sess
                .results
                .iter()
                .take(limit)
                .enumerate()
                .map(|(idx, r)| {
                    json!({
                        "index": idx,
                        "file_name": r.file_name,
                        "file_size": r.file_size,
                        "size_human": format_bytes(r.file_size),
                        "sources": r.sources,
                        "complete_sources": r.complete_sources,
                        "file_type": r.file_type,
                        "origin": r.origin,
                        "md4": r.hash_hex(),
                    })
                })
                .collect();

            let out = json!({
                "search_id": search_id,
                "query": query,
                "scope": scope.label(),
                "status": sess.status_text,
                "total_results": sess.results.len(),
                "results": items,
            });
            Ok(serde_json::to_string_pretty(&out).unwrap_or_default())
        }
        "rmule_download" => {
            if let Some(link) = args.get("ed2k_link").and_then(|v| v.as_str()) {
                let (msg, snap) = rpc_state(
                    client,
                    RpcRequest::AddEd2kLinks {
                        text: link.to_string(),
                    },
                )?;
                let out = json!({
                    "message": msg,
                    "transfers_count": snap.downloads.len(),
                });
                return Ok(serde_json::to_string_pretty(&out).unwrap_or_default());
            }

            let idx = args
                .get("index")
                .and_then(|v| v.as_u64())
                .ok_or_else(|| "Provide either `index` (from rmule_search) or `ed2k_link`.".to_string())?
                as usize;

            let (_, snap) = rpc_state(client, RpcRequest::GetState)?;
            let item = snap
                .searches
                .last()
                .and_then(|s| s.results.get(idx))
                .cloned()
                .ok_or_else(|| format!("No search result at index {idx}. Run rmule_search first."))?;

            let (msg, updated) = rpc_state(
                client,
                RpcRequest::StartDownloadFromSearch {
                    file_name: item.file_name.clone(),
                    file_size: item.file_size,
                    file_hash: item.file_hash,
                    file_type: item.file_type,
                    sources: item.sources,
                },
            )?;
            let dl_id = updated
                .downloads
                .iter()
                .find(|d| d.file_hash == item.file_hash)
                .map(|d| d.id);
            let out = json!({
                "message": msg,
                "download_id": dl_id,
                "file_name": item.file_name,
                "size_human": format_bytes(item.file_size),
            });
            Ok(serde_json::to_string_pretty(&out).unwrap_or_default())
        }
        "rmule_transfers" => {
            let action = args.get("action").and_then(|a| a.as_str()).unwrap_or("list");
            let (_, snap) = match action {
                "list" => rpc_state(client, RpcRequest::GetState)?,
                "pause" | "resume" | "remove" => {
                    let id = args
                        .get("id")
                        .and_then(|v| v.as_u64())
                        .ok_or_else(|| format!("Parameter `id` is required for action `{action}`"))?;
                    let act = match action {
                        "pause" => DownloadAction::Pause,
                        "resume" => DownloadAction::Resume,
                        _ => DownloadAction::Remove,
                    };
                    rpc_state(client, RpcRequest::DownloadAction { id, action: act })?
                }
                other => return Err(format!("Unsupported action: {other}")),
            };
            let list: Vec<Value> = snap
                .downloads
                .iter()
                .map(|d| {
                    json!({
                        "id": d.id,
                        "file_name": d.file_name,
                        "status": d.status.label(),
                        "progress_pct": (d.progress() * 100.0 * 10.0).round() / 10.0,
                        "completed_bytes": d.completed_bytes,
                        "file_size": d.file_size,
                        "speed": format_speed(d.speed_bps),
                        "sources_active": d.sources_active,
                        "sources_total": d.sources_total,
                    })
                })
                .collect();
            Ok(serde_json::to_string_pretty(&json!({ "transfers": list })).unwrap_or_default())
        }
        _ => Err(format!("Unknown tool: {name}")),
    }
}

fn rpc_state(
    client: &IpcClient,
    req: RpcRequest,
) -> Result<(Option<String>, Box<crate::rmule::ipc::protocol::DaemonSnapshot>), String> {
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
        Ok(other) => Err(format!("Unexpected daemon response: {other:?}")),
        Err(e) => Err(format!("IPC error: {e}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_mcp_jsonrpc_initialize_and_tools_list() {
        let client = IpcClient::default();

        let init_req = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#;
        let init_res = handle_jsonrpc_line(init_req, &client).expect("init response");
        assert_eq!(init_res["id"], 1);
        assert_eq!(init_res["result"]["serverInfo"]["name"], "rmuled-mcp");

        // Notifications must return None
        let notif = r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#;
        assert!(handle_jsonrpc_line(notif, &client).is_none());

        // tools/list returns all 5 focused Search & Download tools
        let list_req = r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#;
        let list_res = handle_jsonrpc_line(list_req, &client).expect("tools/list response");
        let tools = list_res["result"]["tools"].as_array().expect("tools array");
        assert_eq!(tools.len(), 5);
        let names: Vec<&str> = tools.iter().filter_map(|t| t["name"].as_str()).collect();
        assert!(names.contains(&"rmule_search"));
        assert!(names.contains(&"rmule_download"));
        assert!(names.contains(&"rmule_transfers"));
    }
}
