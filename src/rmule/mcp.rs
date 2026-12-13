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

/// Processes one JSON-RPC message, including batch requests.
pub fn handle_jsonrpc_line(line: &str, client: &IpcClient) -> Option<Value> {
    match serde_json::from_str(line) {
        Ok(Value::Array(batch)) if batch.is_empty() => {
            Some(rpc_error(Value::Null, -32600, "Empty batch"))
        }
        Ok(Value::Array(batch)) => {
            let replies: Vec<_> = batch
                .iter()
                .filter_map(|request| handle_request(request, client))
                .collect();
            (!replies.is_empty()).then_some(Value::Array(replies))
        }
        Ok(request) => handle_request(&request, client),
        Err(_) => Some(rpc_error(Value::Null, -32700, "Parse error")),
    }
}

fn rpc_error(id: Value, code: i32, message: impl Into<String>) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": message.into() } })
}

fn handle_request(request: &Value, client: &IpcClient) -> Option<Value> {
    let id = request.get("id");
    if request.get("jsonrpc").and_then(Value::as_str) != Some("2.0")
        || id.is_some_and(|v| !v.is_null() && !v.is_number() && !v.is_string())
    {
        return Some(rpc_error(Value::Null, -32600, "Invalid Request"));
    }
    let Some(method) = request.get("method").and_then(Value::as_str) else {
        return Some(rpc_error(Value::Null, -32600, "Invalid Request"));
    };

    let empty = json!({});
    let params = request.get("params").unwrap_or(&empty);
    let result = dispatch_method(method, params, client);
    id.map(|id| match result {
        Ok(result) => json!({ "jsonrpc": "2.0", "id": id, "result": result }),
        Err((code, message)) => rpc_error(id.clone(), code, message),
    })
}

fn dispatch_method(method: &str, params: &Value, client: &IpcClient) -> Result<Value, (i32, String)> {
    let invalid = |message: &str| (-32602, message.to_owned());
    if !params.is_object() || params.get("_meta").is_some_and(|meta| !meta.is_object()) {
        return Err(invalid("Expected named parameters"));
    }

    match method {
        "initialize" => {
            let client_info = &params["clientInfo"];
            if !params["protocolVersion"].is_string()
                || !params["capabilities"].is_object()
                || !client_info["name"].is_string()
                || !client_info["version"].is_string()
            {
                return Err(invalid("Expected protocolVersion, capabilities, and clientInfo"));
            }
            Ok(json!({
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": { "tools": {} },
                "serverInfo": { "name": "rmuled-mcp", "version": env!("CARGO_PKG_VERSION") }
            }))
        }
        "ping" | "notifications/initialized" => Ok(json!({})),
        "tools/list" => {
            if params.get("cursor").is_some() {
                return Err(invalid("Invalid tools/list cursor"));
            }
            Ok(json!({ "tools": tool_definitions() }))
        }
        "tools/call" => {
            let name = params["name"].as_str().ok_or_else(|| invalid("Expected a tool name"))?;
            let empty = json!({});
            let args = params.get("arguments").unwrap_or(&empty);
            validate_tool_args(name, args).map_err(|message| (-32602, message))?;
            let (text, is_error) = match call_tool(name, args, client) {
                Ok(text) => (text, false),
                Err(text) => (text, true),
            };
            Ok(json!({ "content": [{ "type": "text", "text": text }], "isError": is_error }))
        }
        _ => Err((-32601, format!("Method not found: {method}"))),
    }
}

fn validate_tool_args(name: &str, args: &Value) -> Result<(), String> {
    let definition = tool_definitions()
        .into_iter()
        .find(|tool| tool["name"] == name)
        .ok_or_else(|| format!("Unknown tool: {name}"))?;
    let schema = &definition["inputSchema"];
    let args = args.as_object().ok_or("Expected a tool arguments object")?;
    if let Some(required) = schema["required"].as_array() {
        for key in required.iter().filter_map(Value::as_str) {
            if !args.contains_key(key) {
                return Err(format!("Missing required argument: {key}"));
            }
        }
    }
    for (key, value) in args {
        let property = &schema["properties"][key];
        let valid_type = match property["type"].as_str() {
            Some("string") => value.as_str().is_some_and(|s| !s.trim().is_empty()),
            Some("integer") => value.as_u64().is_some_and(|n| {
                n >= property["minimum"].as_u64().unwrap_or(0)
                    && n <= property["maximum"].as_u64().unwrap_or(u64::MAX)
            }),
            _ => return Err(format!("Unknown argument: {key}")),
        };
        if !valid_type || property["enum"].as_array().is_some_and(|items| !items.contains(value)) {
            return Err(format!("Invalid argument: {key}"));
        }
    }
    match name {
        "rmule_download" if args.contains_key("index") == args.contains_key("ed2k_link") => {
            Err("Provide exactly one of index and ed2k_link".to_owned())
        }
        "rmule_transfers" if args.get("action").and_then(Value::as_str).unwrap_or("list") != "list"
            && !args.contains_key("id") =>
        {
            Err("A download id is required for this action".to_owned())
        }
        _ => Ok(()),
    }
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
                        "description": "Maximum number of results to return (default: 20).",
                        "minimum": 1,
                        "maximum": 100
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
                        "description": "0-based result index from the latest rmule_search.",
                        "minimum": 0,
                        "maximum": 299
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
            if is_error {
                return Err(message.unwrap_or_else(|| "Daemon rejected the request".to_owned()));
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
    fn test_mcp_batch_omits_notifications_and_reports_invalid_entries() {
        let client = IpcClient::default();
        let reply = handle_jsonrpc_line(
            r#"[
                {"jsonrpc":"2.0","method":"notifications/initialized"},
                {"jsonrpc":"2.0","id":"ping","method":"ping"},
                {"jsonrpc":"2.0","id":null,"method":"missing"},
                42,
                {"jsonrpc":"1.0","id":3,"method":"ping"},
                {"jsonrpc":"2.0","id":{},"method":"ping"}
            ]"#,
            &client,
        )
        .unwrap();
        let replies = reply.as_array().unwrap();
        assert_eq!(replies.len(), 5);
        assert_eq!(replies[0], json!({"jsonrpc":"2.0","id":"ping","result":{}}));
        assert!(replies[1]["id"].is_null());
        assert_eq!(replies[1]["error"]["code"], -32601);
        for invalid in &replies[2..] {
            assert!(invalid["id"].is_null());
            assert_eq!(invalid["error"]["code"], -32600);
        }
        assert_eq!(handle_jsonrpc_line("[]", &client).unwrap()["error"]["code"], -32600);
        assert_eq!(handle_jsonrpc_line("[", &client).unwrap()["error"]["code"], -32700);
        assert!(handle_jsonrpc_line(r#"[{"jsonrpc":"2.0","method":"ping"}]"#, &client).is_none());
    }

    #[test]
    fn test_mcp_reports_invalid_params_without_contacting_daemon() {
        let client = IpcClient::default();
        for params in [
            json!([]),
            json!({"name": "missing"}),
            json!({"name": "rmule_status", "arguments": {"extra": 1}}),
            json!({"name": "rmule_search", "arguments": {"query": "ubuntu", "scope": "other"}}),
            json!({"name": "rmule_search", "arguments": {"query": "ubuntu", "limit": 0}}),
            json!({"name": "rmule_download", "arguments": {"index": 4_294_967_296u64}}),
            json!({"name": "rmule_download", "arguments": {"index": 0, "ed2k_link": "file"}}),
            json!({"name": "rmule_transfers", "arguments": {"action": "pause"}}),
        ] {
            let request = json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":params});
            let reply = handle_jsonrpc_line(&request.to_string(), &client).unwrap();
            assert_eq!(reply["error"]["code"], -32602, "{request}");
        }
    }

    #[test]
    fn test_mcp_jsonrpc_initialize_and_tools_list() {
        let client = IpcClient::default();

        let init_req = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"test","version":"1"}}}"#;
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
