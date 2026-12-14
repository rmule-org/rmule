use rmule::config::save_rmule_toml_atomic;
use rmule::ipc::client::IpcClient;
use rmule::ipc::protocol::{DaemonSnapshot, RpcRequest, RpcResponse};
use rmule::model::{RMuleConfig, SearchScope};
use serde_json::{Value, json};
use std::io::Write;
use std::path::PathBuf;
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

const DAEMON: &str = env!("CARGO_BIN_EXE_rmuled");
const CLI: &str = env!("CARGO_BIN_EXE_rmule-cli");
const LINK: &str = "ed2k://|file|coverage-fixture.bin|3|A448017AAF21D8525FC10AE87AA6729D|/";

struct Daemon {
    child: Child,
    client: IpcClient,
    endpoint: PathBuf,
    dir: tempfile::TempDir,
}

impl Daemon {
    fn start() -> Self {
        Self::with_upload_port(0)
    }

    fn with_upload_port(tcp_port: u16) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let endpoint = dir.path().join("rmule-test.sock");
        let config = RMuleConfig {
            temp_dir: dir.path().join("temp").display().to_string(),
            incoming_dir: dir.path().join("incoming").display().to_string(),
            tcp_port,
            connect_ed2k: false,
            connect_kad: false,
            add_downloads_paused: true,
            min_free_disk_mb: 0,
            ..Default::default()
        };
        save_rmule_toml_atomic(&dir.path().join("rmule.toml"), &config).unwrap();
        let child = Command::new(DAEMON)
            .arg("--endpoint")
            .arg(&endpoint)
            .arg("--config-dir")
            .arg(dir.path())
            .stdin(Stdio::null())
            .spawn()
            .unwrap();
        let client = IpcClient::new(endpoint.clone());
        let mut daemon = Self {
            child,
            client,
            endpoint,
            dir,
        };
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if matches!(
                daemon.client.call(RpcRequest::Ping),
                Ok(RpcResponse::Pong { .. })
            ) {
                break;
            }
            assert_eq!(
                daemon.child.try_wait().unwrap(),
                None,
                "daemon exited at startup"
            );
            assert!(Instant::now() < deadline, "daemon failed to become ready");
            std::thread::sleep(Duration::from_millis(20));
        }
        for s in daemon.state().servers {
            daemon
                .client
                .call(RpcRequest::RemoveServer { id: s.id })
                .unwrap();
        }
        daemon
    }

    fn call(&self, request: RpcRequest) -> DaemonSnapshot {
        match self.client.call(request).unwrap() {
            RpcResponse::State {
                snapshot,
                is_error: false,
                ..
            } => *snapshot,
            response => panic!("unexpected response: {response:?}"),
        }
    }

    fn stop(&mut self) {
        assert!(matches!(
            self.client.call(RpcRequest::Shutdown).unwrap(),
            RpcResponse::Ack { .. }
        ));
        self.close();
    }

    fn state(&self) -> DaemonSnapshot {
        match self.client.call(RpcRequest::GetState).unwrap() {
            RpcResponse::State { snapshot, .. } => *snapshot,
            response => panic!("unexpected response: {response:?}"),
        }
    }

    fn command(&self, binary: &str) -> Command {
        let mut command = Command::new(binary);
        command.arg("--endpoint").arg(&self.endpoint);
        command
    }

    fn close(&mut self) {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                assert!(status.success());
                return;
            }
            assert!(Instant::now() < deadline, "daemon did not stop");
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        if self.child.try_wait().ok().flatten().is_none() {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

fn invoke(command: &mut Command, args: &[&str], input: Option<&str>) -> Output {
    command.args(args);
    if let Some(input) = input {
        let mut child = command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(input.as_bytes())
            .unwrap();
        child.wait_with_output().unwrap()
    } else {
        command.output().unwrap()
    }
}

fn check(output: Output, success: bool, expected: &str) -> String {
    let stream = if success {
        &output.stdout
    } else {
        &output.stderr
    };
    let actual = String::from_utf8_lossy(stream);
    assert_eq!(output.status.success(), success, "{output:?}");
    assert!(
        actual.contains(expected),
        "expected {expected:?} in {output:?}"
    );
    actual.into_owned()
}

#[test]
fn commands_control_a_real_daemon() {
    let mut daemon = Daemon::start();
    let cli = |args: &[&str], success, expected| {
        check(
            invoke(&mut daemon.command(CLI), args, None),
            success,
            expected,
        )
    };
    cli(&["--help"], true, "USAGE");
    cli(&["status"], true, "No transfers in queue");
    cli(&["not-a-command"], false, "Unknown command");
    cli(&["add", "invalid"], false, "No valid ed2k");
    cli(&["remove", "abc"], false, "Usage:");
    let servers = daemon.dir.path().join("staticservers.dat");
    std::fs::write(
        &servers,
        "127.0.0.1:23450,2,Local fixture server
",
    )
    .unwrap();
    cli(
        &["import", servers.to_str().unwrap()],
        true,
        "Imported 1 servers",
    );
    cli(&["servers"], true, "Local fixture server");
    cli(&["add", LINK], true, "coverage-fixture.bin");
    cli(&["search", "local", "coverage-fixture"], true, "[Q]");
    cli(&["download", "99"], false, "No search result");
    cli(&["download", "0"], true, "coverage-fixture.bin");

    let id = daemon.state().downloads[0].id.to_string();
    cli(&["pause", &id], true, "Paused");
    cli(&["transfers"], true, "coverage-fixture.bin");
    let console =
        format!("\nh\ns\nss\nsk\nd nope\np nope\np {id}\nsl coverage\nd 99\nt\nw\nc\nunknown\nq\n");
    let transcript = check(
        invoke(&mut daemon.command(CLI), &["console"], Some(&console)),
        true,
        "Exited console UI",
    );
    for expected in [
        "Search Global Servers",
        "Usage: d",
        "Usage: p",
        "Paused",
        "coverage-fixture.bin",
        "No search result",
        "Unknown command 'unknown'",
    ] {
        assert!(
            transcript.contains(expected),
            "missing {expected:?} in transcript"
        );
    }
    cli(&["resume", &id], true, "coverage-fixture.bin");
    cli(&["remove", &id], true, "No transfers in queue");
    cli(&["stop"], true, "shutting down");
    daemon.close();
}

#[test]
fn daemon_modes_and_mcp_share_transfer_state() {
    let mut daemon = Daemon::start();
    let daemon_command = |args: &[&str], success, expected| {
        check(
            invoke(&mut daemon.command(DAEMON), args, None),
            success,
            expected,
        )
    };
    daemon_command(&["--help"], true, "USAGE");
    daemon_command(&["--bad-option"], false, "Unknown argument");
    daemon_command(&["--status"], true, "transfers: 0");
    daemon_command(&["--search", "local", "missing"], true, "0 result(s)");
    daemon_command(&["--download", "0"], false, "No search result");
    daemon_command(&["--add", LINK], true, "coverage-fixture.bin");
    daemon_command(
        &["--search", "library", "coverage-fixture"],
        true,
        "1 result(s)",
    );
    daemon_command(&["--download", "0"], true, "coverage-fixture.bin");
    let download = daemon.state().downloads[0].id;
    let names = [
        ("rmule_status", json!({})),
        ("rmule_transfers", json!({"action":"pause","id":download})),
        (
            "rmule_search",
            json!({"scope":"local","query":"coverage-fixture","limit":1}),
        ),
        ("rmule_download", json!({"index":0})),
        ("rmule_download", json!({"ed2k_link": LINK})),
        ("rmule_transfers", json!({"action":"remove","id":download})),
        ("rmule_transfers", json!({})),
        ("rmule_download", json!({"index":99})),
    ];
    let input = names.into_iter().enumerate().map(|(id, (name, arguments))| {
        json!({"jsonrpc":"2.0","id":id,"method":"tools/call","params":{"name":name,"arguments":arguments}}).to_string()
    }).collect::<Vec<_>>().join("\n");
    let output = check(
        invoke(&mut daemon.command(DAEMON), &["--mcp"], Some(&input)),
        true,
        "coverage-fixture.bin",
    );
    let results: Vec<Value> = output
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap()["result"].clone())
        .collect();
    assert_eq!(results.len(), 8);
    let payload = |i: usize| {
        serde_json::from_str::<Value>(results[i]["content"][0]["text"].as_str().unwrap()).unwrap()
    };
    assert_eq!(payload(0)["transfers_count"], 1);
    assert_eq!(payload(1)["transfers"][0]["status"], "Paused");
    assert_eq!(payload(2)["total_results"], 1);
    assert_eq!(payload(3)["download_id"], download);
    assert_eq!(payload(4)["transfers_count"], 1);
    assert_eq!(payload(5)["transfers"], json!([]));
    assert_eq!(payload(6)["transfers"], json!([]));
    assert_eq!(results[7]["isError"], true);

    daemon_command(&["--stop"], true, "shutting down");
    daemon.close();
}

#[test]
fn rpc_catalog_mutations_survive_a_save_and_reload() {
    use rmule::ipc::protocol::DownloadAction;
    use rmule::model::{Priority, SearchScope};
    use std::net::Ipv4Addr;

    let mut daemon = Daemon::start();
    let call = |req| daemon.call(req);
    let files = daemon.dir.path();
    let payload = files.join("example.txt");
    std::fs::write(&payload, b"local fixture").unwrap();
    let snapshot = call(RpcRequest::AddLocalSharedFile {
        path: payload.display().to_string(),
    });
    assert_eq!(snapshot.shared_files[0].file_size, 13);
    let share_id = snapshot.shared_files[0].id;
    let snapshot = call(RpcRequest::StartSearch {
        query: "example".into(),
        scope: SearchScope::LocalLibrary,
        file_type: "All".into(),
    });
    let search = &snapshot.searches[0];
    assert_eq!(search.results[0].file_name, "example.txt");
    assert_eq!(search.progress, 100);
    let download = &call(RpcRequest::StartDownloadFromSearch {
        file_name: search.results[0].file_name.clone(),
        file_size: search.results[0].file_size,
        file_hash: search.results[0].file_hash,
        file_type: search.results[0].file_type.clone(),
        sources: 1,
    })
    .downloads[0];
    assert_eq!(download.status.label(), "Paused");
    let id = download.id;
    let snapshot = call(RpcRequest::DownloadAction {
        id,
        action: DownloadAction::SetPriority(Priority::High),
    });
    assert_eq!(snapshot.downloads[0].priority, Priority::High);
    let snapshot = call(RpcRequest::DownloadAction {
        id,
        action: DownloadAction::CyclePriority,
    });
    assert_eq!(snapshot.downloads[0].priority, Priority::High.cycle());
    let snapshot = call(RpcRequest::SetDownloadCategory {
        download_id: id,
        category: 8,
    });
    assert_eq!(snapshot.downloads[0].category, 8);
    assert_eq!(
        call(RpcRequest::DropUnreachableSources { download_id: id }).downloads[0].sources_active,
        0
    );
    assert!(
        call(RpcRequest::DropDownloadSource {
            download_id: id,
            peer_address: "127.0.0.1:1234".into()
        })
        .downloads[0]
            .active_peers
            .is_empty()
    );
    let snapshot = call(RpcRequest::SaveAllRmdl);
    let meta = snapshot.downloads[0].source_met_path.as_ref().unwrap();
    let archive = files.join("archive");
    std::fs::create_dir(&archive).unwrap();
    std::fs::copy(meta, archive.join(meta.file_name().unwrap())).unwrap();
    assert!(
        call(RpcRequest::DownloadAction {
            id,
            action: DownloadAction::Remove
        })
        .downloads
        .is_empty()
    );
    let load = || {
        call(RpcRequest::LoadRmdlDir {
            dir: archive.display().to_string(),
        })
    };
    let reloaded = load();
    assert_eq!(reloaded.downloads[0].category, 8);
    assert_eq!(load().downloads.len(), 1);
    assert!(
        call(RpcRequest::ClearCompletedDownloads)
            .downloads
            .iter()
            .any(|task| task.id == reloaded.downloads[0].id)
    );

    let ip = Ipv4Addr::LOCALHOST;
    let snapshot = call(RpcRequest::AddFriend {
        name: " ".into(),
        ip,
        port: 4662,
    });
    let friend = &snapshot.friends[0];
    assert!(friend.name.contains("127.0.0.1"));
    let id = friend.id;
    assert_eq!(
        call(RpcRequest::AddFriend {
            name: "duplicate".into(),
            ip,
            port: 4662
        })
        .friends
        .len(),
        1
    );
    assert!(call(RpcRequest::ToggleFriendSlot { id }).friends[0].has_friend_slot);
    let snapshot = call(RpcRequest::SendFriendMessage {
        id,
        text: "hello from local test".into(),
    });
    assert_eq!(
        snapshot.friends[0].messages[0].text,
        "hello from local test"
    );

    assert!(
        call(RpcRequest::StopSearch {
            search_id: search.id
        })
        .searches[0]
            .status_text
            .starts_with("Stopped")
    );
    assert!(
        call(RpcRequest::CloseSearch {
            search_id: search.id
        })
        .searches
        .is_empty()
    );
    for query in ["example", "none"] {
        call(RpcRequest::StartSearch {
            query: query.into(),
            scope: SearchScope::LocalLibrary,
            file_type: "All".into(),
        });
    }
    assert!(call(RpcRequest::CloseAllSearches).searches.is_empty());
    assert!(
        call(RpcRequest::RemoveSharedFile { id: share_id })
            .shared_files
            .is_empty()
    );
    assert_eq!(std::fs::read(payload).unwrap(), b"local fixture");

    let defaults = call(RpcRequest::RestoreDefaultServers).servers.len();
    assert!(defaults > 0);
    assert_eq!(
        call(RpcRequest::RestoreDefaultServers).servers.len(),
        defaults
    );
    let request = RpcRequest::ProbeServer { id: u64::MAX };
    assert!(matches!(
        daemon.client.call(request).unwrap(),
        RpcResponse::State { is_error: true, .. }
    ));
    daemon.stop();
}

fn ed2k_frame(opcode: u8, payload: &[u8]) -> Vec<u8> {
    let mut frame = vec![0xe3];
    frame.extend_from_slice(&(payload.len() as u32 + 1).to_le_bytes());
    frame.push(opcode);
    frame.extend_from_slice(payload);
    frame
}

fn read_ed2k_frame(stream: &mut std::net::TcpStream) -> std::io::Result<Vec<u8>> {
    use std::io::Read;
    let mut header = [0u8; 5];
    stream.read_exact(&mut header)?;
    assert_eq!(header[0], 0xe3);
    let len = u32::from_le_bytes(header[1..].try_into().unwrap()) as usize;
    assert!((1..=128 * 1024).contains(&len));
    let mut body = vec![0u8; len];
    stream.read_exact(&mut body)?;
    Ok(body)
}

fn ed2k_search_entry(hash: [u8; 16], len: u32) -> Vec<u8> {
    let mut entry = hash.to_vec();
    entry.extend_from_slice(&[0, 0, 0, 0, 0, 0, 2, 0, 0, 0]);
    entry.extend_from_slice(&[0x02, 1, 0, 0x01, 11, 0]);
    entry.extend_from_slice(b"fixture.bin");
    entry.extend_from_slice(&[0x03, 1, 0, 0x02]);
    entry.extend_from_slice(&len.to_le_bytes());
    entry
}

#[test]
fn ed2k_daemons_download_verify_and_share_a_file_from_loopback() {
    assert_ed2k_search_download(SearchScope::GlobalServers);
}

#[test]
fn ed2k_local_server_search_downloads_file_from_loopback() {
    assert_ed2k_search_download(SearchScope::LocalServer);
}

#[test]
#[ignore = "requires a real eD2K server and a seeded file"]
fn ed2k_live_local_server_search_downloads_file() {
    use rmule::ed2k::{Ed2kLink, compute_ed2k_hash_file, parse_ed2k_link};
    use rmule::model::{ConnectionState, DownloadStatus};
    use std::net::{Ipv4Addr, SocketAddrV4, TcpListener};

    let server: SocketAddrV4 = std::env::var("RMULE_LIVE_ED2K_SERVER")
        .expect("set RMULE_LIVE_ED2K_SERVER to a reachable IPv4:port")
        .parse()
        .expect("RMULE_LIVE_ED2K_SERVER must be an IPv4:port");
    let query = std::env::var("RMULE_LIVE_ED2K_QUERY")
        .expect("set RMULE_LIVE_ED2K_QUERY to a query that finds the seeded file");
    let link = std::env::var("RMULE_LIVE_ED2K_LINK")
        .expect("set RMULE_LIVE_ED2K_LINK to the expected file's eD2K link");
    let Some(Ed2kLink::File { hash, size, .. }) = parse_ed2k_link(&link) else {
        panic!("RMULE_LIVE_ED2K_LINK must be a file link");
    };
    let timeout = std::env::var("RMULE_LIVE_ED2K_TIMEOUT_SECS").map_or(120, |value| {
        value.parse().expect("timeout must be in seconds")
    });
    assert!(timeout > 0 && size > 0 && !query.trim().is_empty());

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let upload_port = listener.local_addr().unwrap().port();
    drop(listener);
    let mut daemon = Daemon::with_upload_port(upload_port);
    let mut config = daemon.state().config;
    config.connect_ed2k = true;
    config.add_downloads_paused = false;
    daemon.call(RpcRequest::UpdateConfig {
        config: Box::new(config),
    });
    let added = daemon.call(RpcRequest::AddServer {
        name: server.to_string(),
        ip: *server.ip(),
        port: server.port(),
    });
    let response = daemon
        .client
        .call(RpcRequest::ToggleConnectAll {
            preferred_server_id: Some(added.servers[0].id),
        })
        .expect("connect to the real eD2K server");
    match response {
        RpcResponse::State {
            snapshot,
            is_error: false,
            ..
        } => {
            assert_eq!(snapshot.ed2k_state, ConnectionState::Connected);
        }
        RpcResponse::State { message, .. } => {
            panic!(
                "could not log in to {server}: {}",
                message.unwrap_or_default()
            );
        }
        RpcResponse::Error { message } => panic!("could not log in to {server}: {message}"),
        _ => panic!("unexpected RPC response while connecting to {server}"),
    }

    let started = daemon.call(RpcRequest::StartSearch {
        query,
        scope: SearchScope::LocalServer,
        file_type: "All".into(),
    });
    let search_id = started.searches[0].id;
    let search_start = Instant::now();
    let selected = loop {
        let state = daemon.state();
        let search = state
            .searches
            .iter()
            .find(|search| search.id == search_id)
            .unwrap();
        if !search.in_progress {
            let expected = rmule::model::encode_hex_upper(&hash);
            break search
                .results
                .iter()
                .find(|entry| entry.file_hash == hash && entry.file_size == size)
                .unwrap_or_else(|| {
                    panic!(
                        "server {server} did not return {expected}: {}",
                        search.status_text
                    )
                })
                .clone();
        }
        assert!(
            search_start.elapsed() < Duration::from_secs(15),
            "search did not finish"
        );
        std::thread::sleep(Duration::from_millis(100));
    };
    eprintln!(
        "Found {} ({} bytes, {} reported sources) on {server}",
        selected.file_name, size, selected.sources
    );
    let added = daemon.call(RpcRequest::StartDownloadFromSearch {
        file_name: selected.file_name,
        file_size: selected.file_size,
        file_hash: selected.file_hash,
        file_type: selected.file_type,
        sources: selected.sources,
    });
    let id = added.downloads[0].id;
    let download_start = Instant::now();
    let complete = loop {
        let current = daemon.state();
        let task = current.downloads.iter().find(|task| task.id == id).unwrap();
        if task.status == DownloadStatus::Complete {
            break current;
        }
        if let DownloadStatus::Error(error) = &task.status {
            panic!("live download failed: {error}");
        }
        if download_start.elapsed() >= Duration::from_secs(timeout) {
            let recent: Vec<_> = current
                .logs
                .iter()
                .rev()
                .take(6)
                .map(|log| log.message.as_str())
                .collect();
            panic!(
                "live download timed out after {timeout}s at {}/{} bytes ({:?}): {recent:?}",
                task.completed_bytes, size, task.status
            );
        }
        std::thread::sleep(Duration::from_millis(250));
    };
    let share = complete
        .shared_files
        .iter()
        .find(|file| file.file_hash == hash)
        .unwrap();
    let path = share.file_path.as_ref().unwrap();
    let (actual_hash, _, actual_size) = compute_ed2k_hash_file(path).unwrap();
    assert_eq!((actual_hash, actual_size), (hash, size));
    daemon.stop();
}

fn assert_ed2k_search_download(scope: SearchScope) {
    use rmule::ipc::protocol::DownloadAction;
    use rmule::model::{ConnectionState, DownloadStatus};
    use std::net::{Ipv4Addr, TcpListener, UdpSocket};

    let host = Ipv4Addr::LOCALHOST;
    let upload_probe = TcpListener::bind((host, 0)).unwrap();
    let upload_port = upload_probe.local_addr().unwrap().port();
    drop(upload_probe);
    let mut uploader = Daemon::with_upload_port(upload_port);
    let content = b"example content for local end-to-end transfer".repeat(1800);
    let source = uploader.dir.path().join("fixture.bin");
    std::fs::write(&source, &content).unwrap();
    let snapshot = uploader.call(RpcRequest::AddLocalSharedFile {
        path: source.display().to_string(),
    });
    let share = &snapshot.shared_files[0];
    let hash = share.file_hash;
    assert_eq!(hash, rmule::ed2k::md4_digest(&content));

    let (listener, udp) = (0..64)
        .find_map(|_| {
            let udp = UdpSocket::bind((host, 0)).unwrap();
            let port = udp.local_addr().unwrap().port().checked_sub(4)?;
            TcpListener::bind((host, port))
                .ok()
                .map(|listener| (listener, udp))
        })
        .expect("paired TCP and UDP ports");
    let ed2k_port = listener.local_addr().unwrap().port();
    let len = content.len() as u32;
    let udp_server = std::thread::spawn(move || {
        udp.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        let mut req = [0u8; 512];
        if scope == SearchScope::GlobalServers {
            let (n, client) = udp.recv_from(&mut req).unwrap();
            assert_eq!(req[..2], [0xe3, 0x98]);
            assert!(req[..n].ends_with(b"fixture"));
            let mut reply = vec![0xe3, 0x99];
            reply.extend(ed2k_search_entry(hash, len));
            udp.send_to(&reply, client).unwrap();
            udp.send_to(&reply, client).unwrap();
        }
        let (n, client) = udp.recv_from(&mut req).unwrap();
        assert!(matches!(req[1], 0x9a | 0x94));
        assert_eq!(&req[2..18], &hash);
        assert!(n >= 18);
        let mut sources = vec![0xe3, 0x9b];
        sources.extend_from_slice(&hash);
        sources.extend_from_slice(&[1, 127, 0, 0, 1]);
        sources.extend_from_slice(&upload_port.to_le_bytes());
        if scope == SearchScope::GlobalServers {
            udp.send_to(&sources, client).unwrap();
        }
    });
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(12)))
            .unwrap();
        assert_eq!(read_ed2k_frame(&mut stream).unwrap()[0], 0x01);
        let mut login = ed2k_frame(0x40, &[127, 0, 0, 1, 0, 0, 0, 0]);
        login.extend(ed2k_frame(0x34, &[2, 0, 0, 0, 1, 0, 0, 0]));
        stream.write_all(&login).unwrap();
        if scope == SearchScope::LocalServer {
            let request = read_ed2k_frame(&mut stream).unwrap();
            assert_eq!(request[0], 0x16);
            assert!(request.ends_with(b"fixture"));
            let mut results = 1u32.to_le_bytes().to_vec();
            results.extend(ed2k_search_entry(hash, len));
            stream.write_all(&ed2k_frame(0x33, &results)).unwrap();
        }
        let ask = read_ed2k_frame(&mut stream).unwrap();
        assert_eq!(ask[0], 0x19);
        assert_eq!(&ask[1..17], &hash);

        let mut sources = hash.to_vec();
        sources.extend_from_slice(&[1, 127, 0, 0, 1]);
        sources.extend_from_slice(&upload_port.to_le_bytes());
        let mut batch = ed2k_frame(0x42, &sources);
        batch.extend(ed2k_frame(0x34, &[3, 0, 0, 0, 2, 0, 0, 0]));
        batch.extend(ed2k_frame(0x40, &[128, 0, 0, 1, 0, 0, 0, 0]));
        batch.extend(ed2k_frame(0x38, b"\x07\x00fixture"));
        stream.write_all(&batch).unwrap();
        assert!(
            read_ed2k_frame(&mut stream).is_err(),
            "server connection should close on shutdown"
        );
    });

    let mut downloader = Daemon::start();
    let mut config = downloader.state().config;
    config.connect_ed2k = true;
    downloader.call(RpcRequest::UpdateConfig {
        config: Box::new(config),
    });
    let added = downloader.call(RpcRequest::AddServer {
        name: " ".into(),
        ip: host,
        port: ed2k_port,
    });
    let id = added.servers[0].id;
    let connected = downloader.call(RpcRequest::ToggleConnectAll {
        preferred_server_id: Some(id),
    });
    assert_eq!(connected.ed2k_state, ConnectionState::Connected);

    let started = downloader.call(RpcRequest::StartSearch {
        query: "fixture".into(),
        scope,
        file_type: "All".into(),
    });
    let search_id = started.searches[0].id;
    let deadline = Instant::now() + Duration::from_secs(8);
    let result = loop {
        let mut snap = downloader.state();
        let session = snap.searches.pop().unwrap();
        if !session.in_progress {
            assert_eq!(session.results.len(), 1);
            break session.results.into_iter().next().unwrap();
        }
        assert!(Instant::now() < deadline, "{scope:?} search did not finish");
        std::thread::sleep(Duration::from_millis(40));
    };
    assert_eq!(result.file_hash, hash);
    assert_eq!(result.file_name, "fixture.bin");
    assert_eq!(result.file_size, u64::from(len));
    downloader.call(RpcRequest::CloseSearch { search_id });
    let added = downloader.call(RpcRequest::StartDownloadFromSearch {
        file_name: result.file_name,
        file_size: result.file_size,
        file_hash: result.file_hash,
        file_type: result.file_type,
        sources: result.sources,
    });
    let id = added.downloads[0].id;
    downloader.call(RpcRequest::DownloadAction {
        id,
        action: DownloadAction::Resume,
    });

    let deadline = Instant::now() + Duration::from_secs(10);
    let complete = loop {
        let current = downloader.state();
        if current.downloads[0].status == DownloadStatus::Complete {
            break current;
        }
        assert!(
            Instant::now() < deadline,
            "download never completed: {:?} {:?}",
            current.downloads,
            current.logs
        );
        std::thread::sleep(Duration::from_millis(40));
    };
    assert_eq!(complete.servers[0].users, 3);
    assert_eq!(complete.shared_files[0].file_hash, hash);
    assert_eq!(complete.downloads[0].completed_bytes, content.len() as u64);
    assert!(
        complete.downloads[0]
            .active_peers
            .iter()
            .any(|peer| peer.remote_file_name == "fixture.bin")
    );
    let destination = complete.shared_files[0].file_path.as_ref().unwrap();
    assert_eq!(std::fs::read(destination).unwrap(), content);
    assert!(
        downloader
            .call(RpcRequest::ClearCompletedDownloads)
            .downloads
            .is_empty()
    );
    let disconnected = downloader.call(RpcRequest::ToggleConnectAll {
        preferred_server_id: None,
    });
    assert_eq!(disconnected.ed2k_state, ConnectionState::Disconnected);
    downloader.stop();
    uploader.stop();
    server.join().unwrap();
    udp_server.join().unwrap();
}

#[test]
fn url_updates_merge_servers_and_kad_nodes_and_report_bad_responses() {
    use rmule::{emule, model::KadNode};
    use std::io::{BufRead, BufReader};
    use std::net::{Ipv4Addr, TcpListener};

    let mut daemon = Daemon::start();
    let fixture_nodes = [KadNode {
        kad_id: [0x74; 16],
        ip: Ipv4Addr::new(203, 0, 113, 30),
        udp_port: 4672,
        tcp_port: 4662,
        kad_version: 8,
        udp_key: 0,
        udp_key_ip: Ipv4Addr::UNSPECIFIED,
        verified: false,
    }];
    let nodes = emule::nodes_dat::write_nodes_dat_v2(&fixture_nodes).unwrap();
    let servers =
        emule::staticservers::parse_staticservers_dat("127.0.0.1:17101,2,Fixture server", 1);
    let servers = emule::server_met::write_server_met(&servers).unwrap();
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let http = std::thread::spawn(move || {
        for (path, body) in [
            ("/server.met", servers.as_slice()),
            ("/server.met", servers.as_slice()),
            ("/nodes.dat", nodes.as_slice()),
            ("/broken/nodes.dat", b"bad"),
            ("/broken/server.met", b"bad"),
        ] {
            let (mut client, _) = listener.accept().unwrap();
            client
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            let mut reader = BufReader::new(&mut client);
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
            write!(
                client,
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
                body.len()
            )
            .unwrap();
            client.write_all(body).unwrap();
        }
    });

    let update = |path: &str| RpcRequest::UpdateFromUrl {
        url: format!("{url}{path}"),
    };
    assert_eq!(
        daemon.call(update("/server.met")).servers[0].name,
        "Fixture server"
    );
    assert_eq!(daemon.call(update("/server.met")).servers.len(), 1);
    assert!(
        daemon
            .call(update("/nodes.dat"))
            .kad_nodes
            .iter()
            .any(|node| node.kad_id == [0x74; 16])
    );
    for file in ["nodes.dat", "server.met"] {
        let response = daemon
            .client
            .call(update(&format!("/broken/{file}")))
            .unwrap();
        assert!(matches!(response, RpcResponse::Error { message } if message.contains(file)));
    }
    let bad_url = RpcRequest::UpdateFromUrl {
        url: "https://127.0.0.1/".into(),
    };
    assert!(
        matches!(daemon.client.call(bad_url).unwrap(), RpcResponse::Error { message } if message.contains("HTTP fetch failed"))
    );
    daemon.stop();
    http.join().unwrap();
}

#[test]
fn disk_guard_leaves_downloads_paused_and_reports_the_failure() {
    use rmule::ipc::protocol::DownloadAction;
    use rmule::model::DownloadStatus;

    let mut daemon = Daemon::start();
    let mut config = daemon.state().config;
    std::fs::create_dir_all(&config.temp_dir).unwrap();
    std::fs::create_dir_all(&config.incoming_dir).unwrap();
    config.min_free_disk_mb = 1_000_000_000_000;
    config.check_disk_space = true;
    config.add_downloads_paused = false;
    daemon.call(RpcRequest::UpdateConfig {
        config: Box::new(config),
    });

    let response = daemon
        .client
        .call(RpcRequest::AddEd2kLinks { text: LINK.into() })
        .unwrap();
    let RpcResponse::State {
        snapshot,
        is_error: true,
        ..
    } = response
    else {
        panic!("low-disk add did not report failure: {response:?}");
    };
    let download = &snapshot.downloads[0];
    assert_eq!(download.status, DownloadStatus::Paused);
    assert!(snapshot.disk_space_warning.is_some());
    let response = daemon
        .client
        .call(RpcRequest::DownloadAction {
            id: download.id,
            action: DownloadAction::Resume,
        })
        .unwrap();
    assert!(
        matches!(response, RpcResponse::State { snapshot, is_error: true, .. }
        if snapshot.downloads[0].status == DownloadStatus::Paused)
    );

    let response = daemon
        .client
        .call(RpcRequest::StartDownloadFromSearch {
            file_name: "another.bin".into(),
            file_size: 3,
            file_hash: [7; 16],
            file_type: String::new(),
            sources: 1,
        })
        .unwrap();
    assert!(
        matches!(response, RpcResponse::State { snapshot, is_error: true, .. }
        if snapshot.downloads.len() == 1)
    );
    assert!(
        std::fs::read_dir(&snapshot.config.temp_dir)
            .unwrap()
            .next()
            .is_none()
    );
    daemon.stop();
}

#[test]
fn ed2k_server_and_list_links_deduplicate_without_connecting() {
    let mut daemon = Daemon::start();
    const LINKS: &str = concat!(
        "ed2k://|server|127.0.0.1|4600|/\n",
        "ed2k://|server|127.0.0.1|4600|/\n",
        "ed2k://|server|bad.example|4600|/\n",
        "ed2k://|serverlist|http://fixture.invalid/server.met|/\n",
        "ed2k://|nodeslist|http://fixture.invalid/nodes.dat|/\n",
        "ed2k://|serverlist|http://fixture.invalid/server.met|/\n",
    );
    let snap = daemon.call(RpcRequest::AddEd2kLinks { text: LINKS.into() });
    assert_eq!(snap.servers.len(), 1);
    assert_eq!(snap.servers[0].address(), "127.0.0.1:4600");
    for url in [
        "http://fixture.invalid/server.met",
        "http://fixture.invalid/nodes.dat",
    ] {
        assert_eq!(
            snap.server_urls
                .iter()
                .filter(|entry| *entry == url)
                .count(),
            1
        );
    }
    assert!(!snap.servers[0].connected);
    assert!(snap.downloads.is_empty());
    daemon.stop();
}
