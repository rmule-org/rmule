use super::client::IpcClient;
use super::protocol::{DownloadAction, RpcRequest, RpcResponse};
use super::server::DaemonServer;
use crate::rmule::model::DownloadStatus;
use std::time::{Duration, Instant};

#[test]
fn test_generate_demo_emule_preserves_rpc_command() {
    let wire = serde_json::json!({ "cmd": "generate_demo_amule" });
    assert_eq!(
        serde_json::to_value(RpcRequest::GenerateDemoEmule).unwrap(),
        wire
    );
    assert!(matches!(
        serde_json::from_value::<RpcRequest>(wire).unwrap(),
        RpcRequest::GenerateDemoEmule
    ));
}

#[test]
fn test_update_config_preserves_rpc_wire_shape() {
    let config = crate::rmule::model::RMuleConfig::default();
    let wire = serde_json::json!({ "cmd": "update_config", "config": config });
    let request = serde_json::from_value::<RpcRequest>(wire.clone()).unwrap();
    assert!(matches!(&request, RpcRequest::UpdateConfig { config: decoded } if **decoded == config));
    assert_eq!(serde_json::to_value(request).unwrap(), wire);
}

#[test]
fn test_import_preserves_distinct_dynamic_servers_and_hashless_friends() {
    use crate::rmule::emule::{ImportedEmuleData, staticservers::parse_staticservers_dat};
    use crate::rmule::ipc::server::DaemonState;
    use crate::rmule::model::FriendEntry;
    use std::net::Ipv4Addr;

    let tmp = tempfile::tempdir().unwrap();
    let mut state = DaemonState::new(tmp.path().to_path_buf());
    let make_import = || ImportedEmuleData {
        servers: parse_staticservers_dat("alpha.example:4661,0,Alpha\nbeta.example:4661,0,Beta\nALPHA.EXAMPLE:4661,0,Duplicate", 1),
        friends: [("Alice", 1), ("Bob", 2), ("Alice again", 1)]
            .into_iter()
            .map(|(name, host)| FriendEntry {
                id: 0,
                name: name.to_owned(),
                user_hash: [0; 16],
                last_ip: Some(Ipv4Addr::new(203, 0, 113, host)),
                last_port: 4662,
                last_seen: 0,
                last_chatted: 0,
                has_friend_slot: false,
                messages: Vec::new(),
            })
            .collect(),
        ..Default::default()
    };

    let initial_servers = state.servers.len();
    state.apply_imported(make_import());
    state.apply_imported(make_import());
    assert_eq!(state.servers.len(), initial_servers + 2);
    assert_eq!(state.friends.len(), 2);
    assert_eq!(state.friends[0].name, "Alice");
    assert_eq!(state.friends[1].name, "Bob");
}

#[test]
fn test_historical_share_is_published_only_after_download_completes() {
    use crate::rmule::{emule, storage::rmdf::RmdlSnapshot};
    let dir = tempfile::tempdir().unwrap();
    emule::generate_sample_emule_dir(dir.path()).unwrap();
    let mut state = super::server::DaemonState::new(dir.path().join("cfg"));
    let imported = emule::import_single_file(&dir.path().join("Temp/001.part.met"), 1);
    let snap = RmdlSnapshot::from_download_item(&imported.downloads[0], false);
    state.register_completed_share(&snap, dir.path().join("historical.bin"));
    state.shared_files[0].file_path = None;
    state.persist_state_best_effort();

    let mut state = super::server::DaemonState::new(dir.path().join("cfg"));
    let existing_id = state.shared_files[0].id;
    assert!(state.publishable_shared_files().is_empty());

    let path = dir.path().join("downloaded.bin");
    std::fs::write(&path, b"download").unwrap();
    state.register_completed_share(&snap, path.clone());
    let files = state.publishable_shared_files();
    assert_eq!(files.len(), 1);
    assert_eq!(files[0].id, existing_id);
    assert_eq!(files[0].file_path.as_ref(), Some(&path));
}

#[test]
fn test_daemon_ipc_full_lifecycle_and_reconnect_persistence() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let endpoint = tmp.path().join("test_rmuled.sock");
    let config_dir = tmp.path().join("cfg");
    std::fs::create_dir_all(&config_dir).expect("create cfg dir");
    std::fs::write(
        config_dir.join("rmule.toml"),
        format!(
            "temp_dir = {:?}\nincoming_dir = {:?}\ntcp_port = 0\n",
            tmp.path().join("temp").display().to_string(),
            tmp.path().join("incoming").display().to_string()
        ),
    )
    .expect("write isolated rmule.toml");

    let server = DaemonServer::new(endpoint.clone(), config_dir);
    let handle = std::thread::spawn(move || {
        if let Err(e) = server.run_forever() {
            eprintln!("DAEMON_RUN_ERR: {e:?}");
        }
    });

    let client = IpcClient::new(endpoint.clone());
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        match client.call(RpcRequest::Ping) {
            Ok(RpcResponse::Pong { pid, .. }) => {
                assert!(pid > 0);
                break;
            }
            Err(e) if Instant::now() >= deadline => {
                panic!("daemon did not start in time: {e:?}");
            }
            _ => std::thread::sleep(Duration::from_millis(20)),
        }
    }

    // 1. Generate & import demo aMule/eMule profile via IPC
    let resp = client
        .call(RpcRequest::GenerateDemoEmule)
        .expect("generate demo");
    let first_dl_id = match resp {
        RpcResponse::State { snapshot, is_error, .. } => {
            assert!(!is_error);
            assert!(snapshot.servers.len() >= 10); // built-in defaults + imported
            assert_eq!(snapshot.downloads.len(), 3);
            assert!(snapshot.shared_files.is_empty());
            assert!(snapshot.kad_nodes.len() >= 200); // built-in nodes.dat + imported
            assert_eq!(snapshot.credits.len(), 3);
            assert!(snapshot.aich_hashsets.is_empty());
            assert_eq!(snapshot.cancelled_hashes.len(), 2);
            assert!(snapshot.identity.is_some());
            snapshot.downloads[0].id
        }
        other => panic!("unexpected response: {other:?}"),
    };

    // 2. Pause a download & convert all tasks to native RMDF v1.2 (.rmdl)
    let _ = client
        .call(RpcRequest::DownloadAction {
            id: first_dl_id,
            action: DownloadAction::Pause,
        })
        .expect("pause");
    let save_resp = client.call(RpcRequest::SaveAllRmdl).expect("save rmdl");
    match save_resp {
        RpcResponse::State { snapshot, is_error, .. } => {
            assert!(!is_error);
            assert!(snapshot.downloads.iter().all(|d| d.is_native_rmdl));
        }
        other => panic!("unexpected save response: {other:?}"),
    }

    // 3. Simulate GPUI frontend closing and a fresh client reconnecting -> state is preserved!
    let client2 = IpcClient::new(endpoint.clone());
    match client2.call(RpcRequest::GetState).expect("get state") {
        RpcResponse::State { snapshot, .. } => {
            let dl = snapshot
                .downloads
                .iter()
                .find(|d| d.id == first_dl_id)
                .expect("dl preserved");
            assert_eq!(dl.status, DownloadStatus::Paused);
            assert!(dl.is_native_rmdl);
        }
        other => panic!("unexpected state: {other:?}"),
    }

    // 4. Gracefully shut down daemon
    match client2.call(RpcRequest::Shutdown).expect("shutdown") {
        RpcResponse::Ack { .. } => {}
        other => panic!("unexpected shutdown response: {other:?}"),
    }

    handle.join().expect("daemon thread exit");
}

#[test]
fn test_server_stats_refresh_returns_before_network_response() {
    use super::server::DaemonState;
    use std::net::{Ipv4Addr, UdpSocket};

    let tmp = tempfile::tempdir().unwrap();
    let endpoint = tmp.path().join("stats.sock");
    let config_dir = tmp.path().join("cfg");
    let udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    udp.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let mut state = DaemonState::new(config_dir.clone());
    state.config.tcp_port = 0;
    state.config.temp_dir = tmp.path().join("temp").display().to_string();
    state.config.incoming_dir = tmp.path().join("incoming").display().to_string();
    state.servers.truncate(1);
    state.servers[0].ip = Ipv4Addr::LOCALHOST;
    state.servers[0].port = udp.local_addr().unwrap().port() - 4;
    state.servers[0].users = 0;
    state.persist_state_best_effort();
    state.persist_config_best_effort();

    let server = DaemonServer::new(endpoint.clone(), config_dir);
    let handle = std::thread::spawn(move || server.run_forever());
    let client = IpcClient::new(endpoint);
    let deadline = Instant::now() + Duration::from_secs(3);
    while client.call(RpcRequest::Ping).is_err() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(20));
    }

    assert!(matches!(client.call(RpcRequest::RefreshServerStats).unwrap(),
        RpcResponse::State { message: Some(message), .. } if message.starts_with("Started")));
    let mut packet = [0u8; 32];
    let (len, peer) = udp.recv_from(&mut packet).unwrap();
    assert_eq!(len, 6);
    assert_eq!(packet[..2], [0xE3, 0x96]);
    assert!(matches!(client.call(RpcRequest::RefreshServerStats).unwrap(),
        RpcResponse::State { message: Some(message), .. } if message.contains("already in progress")));
    assert!(matches!(client.call(RpcRequest::Ping).unwrap(), RpcResponse::Pong { .. }));

    let mut response = [0xE3, 0x97, 0, 0, 0, 0, 21, 0, 0, 0, 42, 0, 0, 0];
    response[2..6].copy_from_slice(&packet[2..6]);
    udp.send_to(&response, peer).unwrap();
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        match client.call(RpcRequest::GetState).unwrap() {
            RpcResponse::State { snapshot, .. } if snapshot.servers[0].users == 21 => {
                assert_eq!(snapshot.servers[0].files, 42);
                break;
            }
            _ => assert!(Instant::now() < deadline, "refresh result was not published"),
        }
        std::thread::sleep(Duration::from_millis(20));
    }

    client.call(RpcRequest::Shutdown).unwrap();
    handle.join().unwrap().unwrap();
}

#[test]
fn test_remote_tcp_rpc_auth_and_control() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let endpoint = tmp.path().join("remote_test_rmuled.sock");
    let config_dir = tmp.path().join("cfg");
    std::fs::create_dir_all(&config_dir).expect("create cfg dir");
    std::fs::write(
        config_dir.join("rmule.toml"),
        format!(
            "temp_dir = {:?}\nincoming_dir = {:?}\ntcp_port = 0\n",
            tmp.path().join("temp").display().to_string(),
            tmp.path().join("incoming").display().to_string()
        ),
    )
    .expect("write isolated rmule.toml");

    let probe_listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind ephemeral");
    let tcp_port = probe_listener.local_addr().unwrap().port();
    drop(probe_listener);

    let server = DaemonServer::new(endpoint.clone(), config_dir)
        .with_remote_listen(format!("127.0.0.1:{tcp_port}"), "topsecret42".to_string());
    let handle = std::thread::spawn(move || {
        let _ = server.run_forever();
    });

    let good_client = IpcClient::remote("127.0.0.1", tcp_port, "topsecret42");
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        match good_client.call(RpcRequest::Ping) {
            Ok(RpcResponse::Pong { pid, .. }) => {
                assert!(pid > 0);
                break;
            }
            Err(e) if Instant::now() >= deadline => {
                panic!("remote TCP RPC did not start in time: {e:?}");
            }
            _ => std::thread::sleep(Duration::from_millis(25)),
        }
    }

    // Wrong password must be rejected
    let bad_client = IpcClient::remote("127.0.0.1", tcp_port, "wrongpass");
    match bad_client.call(RpcRequest::GetState).expect("bad auth reply") {
        RpcResponse::Error { message } => {
            assert!(message.contains("Unauthorized"));
        }
        other => panic!("expected auth error, got {other:?}"),
    }

    // Valid password gets full state and can cleanly shut down remote daemon
    match good_client.call(RpcRequest::GetState).expect("good state") {
        RpcResponse::State { snapshot, .. } => {
            assert!(snapshot.servers.len() >= 10);
            assert!(snapshot.kad_nodes.len() >= 200);
        }
        other => panic!("expected State, got {other:?}"),
    }

    match good_client.call(RpcRequest::Shutdown).expect("shutdown") {
        RpcResponse::Ack { .. } => {}
        other => panic!("expected Ack, got {other:?}"),
    }
    let _ = handle.join();
}

#[test]
fn test_add_ed2k_link_auto_starts_download_and_respects_paused_config() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let config_dir = tmp.path().join("cfg");
    let temp_dir = tmp.path().join("temp");
    let incoming_dir = tmp.path().join("incoming");
    let endpoint = tmp.path().join("rmuled_ed2k_test.sock");

    let server = DaemonServer::new(endpoint.clone(), config_dir);
    let handle = std::thread::spawn(move || {
        let _ = server.run_forever();
    });

    let client = IpcClient::new(endpoint);
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        if client.call(RpcRequest::Ping).is_ok() {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }

    // Point daemon temp/incoming dirs to tempdir and remove default servers so test stays offline
    let mut cfg = match client.call(RpcRequest::GetState).expect("state") {
        RpcResponse::State { snapshot, .. } => {
            for s in &snapshot.servers {
                let _ = client.call(RpcRequest::RemoveServer { id: s.id });
            }
            snapshot.config
        }
        other => panic!("expected State, got {other:?}"),
    };
    cfg.temp_dir = temp_dir.display().to_string();
    cfg.incoming_dir = incoming_dir.display().to_string();
    cfg.add_downloads_paused = false;
    cfg.new_downloads_auto_priority = true;
    client
        .call(RpcRequest::UpdateConfig { config: Box::new(cfg.clone()) })
        .expect("update cfg");

    // 1. Adding an ed2k link with add_downloads_paused=false starts the worker & creates .rmdl
    let hash_hex = "0123456789ABCDEF0123456789ABCDEF";
    let link1 = format!("ed2k://|file|auto_start.bin|4096|{hash_hex}|/");
    match client
        .call(RpcRequest::AddEd2kLinks { text: link1 })
        .expect("add link1")
    {
        RpcResponse::State { snapshot, .. } => {
            let dl = snapshot
                .downloads
                .iter()
                .find(|d| d.file_name == "auto_start.bin")
                .expect("download added");
            assert_eq!(dl.priority, crate::rmule::model::Priority::Auto);
            assert!(matches!(
                dl.status,
                DownloadStatus::Downloading | DownloadStatus::Waiting
            ));
        }
        other => panic!("expected State, got {other:?}"),
    }

    let rmdl1 = temp_dir.join(format!("{hash_hex}.rmdl"));
    let wait_rmdl = Instant::now() + Duration::from_secs(3);
    while Instant::now() < wait_rmdl && !rmdl1.is_file() {
        std::thread::sleep(Duration::from_millis(25));
    }
    assert!(
        rmdl1.is_file(),
        "download worker should have spawned and persisted {rmdl1:?}"
    );

    // 2. With add_downloads_paused=true, added link stays Paused and does not spawn a worker
    cfg.add_downloads_paused = true;
    client
        .call(RpcRequest::UpdateConfig { config: Box::new(cfg) })
        .expect("update paused cfg");
    let hash2 = "FEDCBA9876543210FEDCBA9876543210";
    let link2 = format!("ed2k://|file|paused_start.bin|4096|{hash2}|/");
    match client
        .call(RpcRequest::AddEd2kLinks { text: link2 })
        .expect("add link2")
    {
        RpcResponse::State { snapshot, .. } => {
            let dl = snapshot
                .downloads
                .iter()
                .find(|d| d.file_name == "paused_start.bin")
                .expect("paused download added");
            assert_eq!(dl.status, DownloadStatus::Paused);
        }
        other => panic!("expected State, got {other:?}"),
    }
    assert!(!temp_dir.join(format!("{hash2}.rmdl")).exists());

    let _ = client.call(RpcRequest::Shutdown);
    let _ = handle.join();
}

#[test]
fn test_legacy_payload_survives_native_save_and_reload() {
    use crate::rmule::{config, emule, model::RMuleConfig};
    let dir = tempfile::tempdir().unwrap();
    let config_dir = dir.path().join("cfg");
    let temp_dir = dir.path().join("native");
    let legacy_dir = dir.path().join("legacy");
    emule::generate_sample_emule_dir(&legacy_dir).unwrap();
    let cfg = RMuleConfig {
        temp_dir: temp_dir.display().to_string(),
        ..Default::default()
    };
    config::save_rmule_toml_atomic(&config_dir.join("rmule.toml"), &cfg).unwrap();
    let part_path = legacy_dir.join("Temp/001.part");
    std::fs::write(&part_path, b"payload").unwrap();
    let mut imported = emule::import_single_file(&legacy_dir.join("Temp/001.part.met"), 1);
    let download = &mut imported.downloads[0];
    download.status = DownloadStatus::Paused;
    download.bitmap.as_mut().unwrap().add_downloaded_range(0, 7);
    let digest = crate::rmule::model::encode_hex_upper(&download.file_hash);
    let mut state = super::server::DaemonState::new(config_dir.clone());
    state.apply_imported(imported);
    assert!(!state.save_all_rmdl().1);
    assert_eq!(std::fs::read(temp_dir.join(format!("{digest}.rmpart"))).unwrap(), b"payload");
    assert_eq!(std::fs::read(&part_path).unwrap(), b"payload");
    let reloaded = super::server::DaemonState::new(config_dir);
    assert_eq!(reloaded.downloads[0].completed_bytes, 7);
}

#[test]
fn test_daemon_auto_resumes_active_rmdl_downloads_on_startup() {
    use crate::rmule::config as rmule_config;
    use crate::rmule::model::{Priority, RMuleConfig};
    use crate::rmule::storage::bitmap::TransferBitmap;
    use crate::rmule::storage::rmdf::{RmdlSnapshot, save_rmdl_atomic};

    let tmp = tempfile::tempdir().expect("tempdir");
    let config_dir = tmp.path().join("cfg");
    let temp_dir = tmp.path().join("temp");
    let incoming_dir = tmp.path().join("incoming");
    std::fs::create_dir_all(&config_dir).expect("create cfg");
    std::fs::create_dir_all(&temp_dir).expect("create temp");

    // Pre-write rmule.toml pointing TempDir/IncomingDir to tempdir
    let cfg = RMuleConfig {
        temp_dir: temp_dir.display().to_string(),
        incoming_dir: incoming_dir.display().to_string(),
        tcp_port: 0,
        ..Default::default()
    };
    std::fs::write(
        config_dir.join("rmule.toml"),
        rmule_config::format_rmule_toml(&cfg),
    )
    .expect("write rmule.toml");

    let make_snap = |name: &str, hash_byte: u8, status: DownloadStatus| RmdlSnapshot {
        flags: 0,
        status,
        priority: Priority::Auto,
        category: 0,
        file_size: 8192,
        ed2k_md4: [hash_byte; 16],
        created_at: 1000,
        updated_at: 1000,
        last_seen_complete: 0,
        transferred_bytes: 0,
        file_name: name.to_string(),
        target_dir: temp_dir.display().to_string(),
        file_type: "Any".to_string(),
        part_file_alias: None,
        aich_hash: None,
        blake3_root: None,
        ed2k_part_hashes: Vec::new(),
        blake3_chunk_hashes: Vec::new(),
        bitmap: TransferBitmap::new(8192),
        cached_peers: Vec::new(),
        raw_tags: Vec::new(),
    };

    let mut active_snap = make_snap("resume_me.bin", 0xAA, DownloadStatus::Downloading);
    active_snap.bitmap.mark_chunk_verified(0);
    let paused_snap = make_snap("stay_paused.bin", 0xBB, DownloadStatus::Paused);
    let mut short_snap = make_snap("truncated.bin", 0xCC, DownloadStatus::Paused);
    short_snap.bitmap.mark_chunk_verified(0);
    let mut rescued_snap = make_snap("crash_tail.bin", 0xDD, DownloadStatus::Paused);
    let payload = [0xA5; 8192];
    rescued_snap.ed2k_md4 = crate::rmule::ed2k::md4_digest(&payload);
    for (snap, bytes) in [(&short_snap, &payload[..4096]), (&rescued_snap, &payload[..])] {
        std::fs::write(temp_dir.join(snap.rmpart_file_name()), bytes).expect("write part data");
        save_rmdl_atomic(&temp_dir.join(snap.rmdl_file_name()), snap).expect("save rmdl");
    }
    save_rmdl_atomic(&temp_dir.join(active_snap.rmdl_file_name()), &active_snap)
        .expect("save active rmdl");
    save_rmdl_atomic(&temp_dir.join(paused_snap.rmdl_file_name()), &paused_snap)
        .expect("save paused rmdl");

    let endpoint = tmp.path().join("rmuled_resume_test.sock");
    let server = DaemonServer::new(endpoint.clone(), config_dir);
    let handle = std::thread::spawn(move || {
        let _ = server.run_forever();
    });

    let client = IpcClient::new(endpoint);
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        if client.call(RpcRequest::Ping).is_ok() {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }

    // Active task's worker must auto-spawn and open/create its .rmpart file
    let active_part = temp_dir.join(active_snap.rmpart_file_name());
    let wait_part = Instant::now() + Duration::from_secs(3);
    while Instant::now() < wait_part && !active_part.is_file() {
        std::thread::sleep(Duration::from_millis(25));
    }
    assert!(
        active_part.is_file(),
        "auto-resumed worker should have opened/created {active_part:?}"
    );
    // Paused task must remain Paused and not spawn a worker
    assert!(!temp_dir.join(paused_snap.rmpart_file_name()).exists());

    match client.call(RpcRequest::GetState).expect("state") {
        RpcResponse::State { snapshot, .. } => {
            let p = snapshot
                .downloads
                .iter()
                .find(|d| d.file_name == "stay_paused.bin")
                .expect("paused item");
            assert_eq!(p.status, DownloadStatus::Paused);
            for (name, bytes, verified) in [
                ("resume_me.bin", 0, 0),
                ("truncated.bin", 4096, 0),
                ("crash_tail.bin", 8192, 1),
            ] {
                let item = snapshot.downloads.iter().find(|d| d.file_name == name).unwrap();
                assert_eq!(item.completed_bytes, bytes, "{name}");
                assert_eq!(item.bitmap.as_ref().unwrap().verified_chunk_count(), verified, "{name}");
            }
        }
        other => panic!("expected State, got {other:?}"),
    }

    let _ = client.call(RpcRequest::Shutdown);
    let _ = handle.join();
}

#[test]
fn test_discovery_does_not_overwrite_paused_download() {
    use std::sync::atomic::AtomicBool;
    let dir = tempfile::tempdir().unwrap();
    crate::rmule::emule::generate_sample_emule_dir(dir.path()).unwrap();
    let mut state = super::server::DaemonState::new(dir.path().join("cfg"));
    state.apply_imported(crate::rmule::emule::import_single_file(
        &dir.path().join("Temp/001.part.met"), 1,
    ));
    let dl = state.downloads.last_mut().unwrap();
    dl.status = DownloadStatus::Paused;
    let id = dl.id;
    assert!(!state.apply_discovered_sources(id, 0, &AtomicBool::new(false), &AtomicBool::new(false)));
    assert_eq!(state.downloads.last().unwrap().status, DownloadStatus::Paused);
}

#[test]
fn test_source_reask_backoff_and_20_minute_cap() {
    use crate::rmule::ipc::server::compute_source_reask_delay;

    assert_eq!(compute_source_reask_delay(true, 0), Duration::from_secs(3));
    assert_eq!(compute_source_reask_delay(true, 10), Duration::from_secs(3));
    assert_eq!(compute_source_reask_delay(false, 1), Duration::from_secs(30));
    assert_eq!(compute_source_reask_delay(false, 2), Duration::from_secs(60));
    assert_eq!(compute_source_reask_delay(false, 3), Duration::from_secs(120));
    assert_eq!(compute_source_reask_delay(false, 4), Duration::from_secs(240));
    assert_eq!(compute_source_reask_delay(false, 5), Duration::from_secs(480));
    assert_eq!(compute_source_reask_delay(false, 6), Duration::from_secs(960));
    assert_eq!(compute_source_reask_delay(false, 7), Duration::from_secs(1200));
    assert_eq!(compute_source_reask_delay(false, 99), Duration::from_secs(1200));
}

#[test]
fn test_daemon_persists_servers_friends_cancelled_and_kad_across_restart() {
    use std::net::Ipv4Addr;

    let tmp = tempfile::tempdir().expect("tempdir");
    let config_dir = tmp.path().join("cfg");
    let endpoint = tmp.path().join("rmuled_persist_test.sock");

    // 1. Start daemon #1, mutate servers, friends, and cancelled_hashes, then shut down
    {
        let server = DaemonServer::new(endpoint.clone(), config_dir.clone());
        let handle = std::thread::spawn(move || {
            let _ = server.run_forever();
        });
        let client = IpcClient::new(endpoint.clone());
        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline && client.call(RpcRequest::Ping).is_err() {
            std::thread::sleep(Duration::from_millis(20));
        }

        client
            .call(RpcRequest::AddServer {
                name: "Custom Persist Server".to_string(),
                ip: Ipv4Addr::new(198, 51, 100, 42),
                port: 4661,
            })
            .expect("add server");
        client
            .call(RpcRequest::AddFriend {
                name: "Alice".to_string(),
                ip: Ipv4Addr::new(203, 0, 113, 9),
                port: 4662,
            })
            .expect("add friend");

        // Add a paused download and remove it so its hash is recorded in cancelled_hashes
        let mut cfg = match client.call(RpcRequest::GetState).expect("state") {
            RpcResponse::State { snapshot, .. } => snapshot.config,
            other => panic!("expected State, got {other:?}"),
        };
        cfg.temp_dir = tmp.path().join("temp").display().to_string();
        cfg.add_downloads_paused = true;
        client
            .call(RpcRequest::UpdateConfig { config: Box::new(cfg) })
            .expect("update cfg");
        let hash_hex = "11223344556677889900AABBCCDDEEFF";
        let dl_id = match client
            .call(RpcRequest::AddEd2kLinks {
                text: format!("ed2k://|file|cancel_me.bin|1024|{hash_hex}|/"),
            })
            .expect("add link")
        {
            RpcResponse::State { snapshot, .. } => snapshot
                .downloads
                .iter()
                .find(|d| d.file_name == "cancel_me.bin")
                .expect("dl")
                .id,
            other => panic!("expected State, got {other:?}"),
        };
        client
            .call(RpcRequest::DownloadAction {
                id: dl_id,
                action: DownloadAction::Remove,
            })
            .expect("cancel dl");

        client.call(RpcRequest::Shutdown).expect("shutdown 1");
        let _ = handle.join();
    }

    for file in ["server.cbor", "friends.cbor", "cancelled.cbor"] {
        assert!(config_dir.join(file).is_file());
    }
    assert!(!config_dir.join("rmule_state.json").exists());

    // 2. Start daemon #2 on the same config_dir and verify everything survived
    {
        let server = DaemonServer::new(endpoint.clone(), config_dir);
        let handle = std::thread::spawn(move || {
            let _ = server.run_forever();
        });
        let client = IpcClient::new(endpoint);
        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline && client.call(RpcRequest::Ping).is_err() {
            std::thread::sleep(Duration::from_millis(20));
        }

        match client.call(RpcRequest::GetState).expect("state 2") {
            RpcResponse::State { snapshot, .. } => {
                assert!(
                    snapshot
                        .servers
                        .iter()
                        .any(|s| s.name == "Custom Persist Server"
                            && s.ip == Ipv4Addr::new(198, 51, 100, 42)),
                    "custom server must survive restart"
                );
                assert!(
                    snapshot.friends.iter().any(|f| f.name == "Alice"),
                    "friend must survive restart"
                );
                assert!(
                    !snapshot.cancelled_hashes.is_empty(),
                    "cancelled_hashes must survive restart"
                );
                assert!(!snapshot.kad_nodes.is_empty());
            }
            other => panic!("expected State, got {other:?}"),
        }

        client.call(RpcRequest::Shutdown).expect("shutdown 2");
        let _ = handle.join();
    }
}

#[test]
fn test_remote_rpc_rejects_oversized_line_and_locks_out_bruteforce() {
    use std::io::{BufRead, BufReader, Write};
    use std::net::{TcpListener, TcpStream};

    let tmp = tempfile::tempdir().expect("tempdir");
    let config_dir = tmp.path().join("cfg");
    let endpoint = tmp.path().join("rmuled_sec_test.sock");

    let probe = TcpListener::bind("127.0.0.1:0").expect("ephemeral port");
    let port = probe.local_addr().unwrap().port();
    drop(probe);

    let server = DaemonServer::new(endpoint.clone(), config_dir)
        .with_remote_listen(format!("127.0.0.1:{port}"), "correct-secret".to_string());
    let handle = std::thread::spawn(move || {
        let _ = server.run_forever();
    });

    let good_client = IpcClient::remote("127.0.0.1", port, "correct-secret");
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline && good_client.call(RpcRequest::Ping).is_err() {
        std::thread::sleep(Duration::from_millis(20));
    }

    // 1. Oversized (> 1 MiB) line without newline must be rejected cleanly
    {
        let mut s = TcpStream::connect(("127.0.0.1", port)).expect("connect");
        let junk = vec![b'A'; super::server::MAX_RPC_LINE_BYTES + 1];
        s.write_all(&junk).expect("send oversized RPC");
        let mut resp = String::new();
        let mut reader = BufReader::new(s);
        reader.read_line(&mut resp).expect("read oversized error");
        assert!(
            resp.contains("exceeds maximum allowed size"),
            "unexpected oversized response: {resp}"
        );
    }

    // 2. Five wrong passwords trigger temporary per-IP lockout
    let bad_client = IpcClient::remote("127.0.0.1", port, "wrong-password");
    for _ in 0..5 {
        match bad_client.call(RpcRequest::Ping).expect("bad auth reply") {
            RpcResponse::Error { message } => assert!(message.contains("Unauthorized")),
            other => panic!("expected Unauthorized error, got {other:?}"),
        }
    }
    // 6th attempt (even with valid password from same IP) is locked out
    match good_client.call(RpcRequest::Ping).expect("lockout reply") {
        RpcResponse::Error { message } => assert!(
            message.contains("Too many failed authentication attempts"),
            "unexpected lockout message: {message}"
        ),
        other => panic!("expected lockout error, got {other:?}"),
    }

    // Local IPC socket is unaffected and can shut down the daemon cleanly
    let local_client = IpcClient::new(endpoint);
    local_client.call(RpcRequest::Shutdown).expect("shutdown");
    let _ = handle.join();
}

#[test]
fn test_inbound_p2p_connection_cap_and_slot_release() {
    use super::server;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    assert_eq!(server::effective_inbound_p2p_limit(0), 64);
    assert_eq!(server::effective_inbound_p2p_limit(12), 12);
    assert_eq!(server::effective_inbound_p2p_limit(5000), 256);

    let active = Arc::new(AtomicUsize::new(0));
    let g1 = server::try_acquire_conn_slot(&active, 2).expect("slot 1");
    let g2 = server::try_acquire_conn_slot(&active, 2).expect("slot 2");
    assert!(
        server::try_acquire_conn_slot(&active, 2).is_none(),
        "3rd connection must be rejected when cap is 2"
    );
    assert_eq!(active.load(Ordering::Acquire), 2);

    drop(g1);
    assert_eq!(active.load(Ordering::Acquire), 1);
    let g3 = server::try_acquire_conn_slot(&active, 2).expect("slot freed after drop");
    assert_eq!(active.load(Ordering::Acquire), 2);
    drop(g2);
    drop(g3);
    assert_eq!(active.load(Ordering::Acquire), 0);
}

#[test]
fn test_source_discovery_respects_ed2k_setting() {
    let dir = tempfile::tempdir().unwrap();
    let mut state = super::server::DaemonState::new(dir.path().to_owned());
    assert!(!super::server::source_discovery_servers(&state).is_empty());
    state.config.connect_ed2k = false;
    assert!(super::server::source_discovery_servers(&state).is_empty());
}

#[test]
fn test_ipfilter_enforcement_level_and_dedup() {
    use crate::rmule::model::{IpFilterRule, dedup_ip_filter_rules, is_ip_blocked};
    use std::net::Ipv4Addr;

    let mut rules = vec![
        IpFilterRule {
            start_ip: Ipv4Addr::new(10, 0, 0, 1),
            end_ip: Ipv4Addr::new(10, 0, 0, 10),
            level: 0,
            description: "Blocked range".into(),
        },
        IpFilterRule {
            start_ip: Ipv4Addr::new(10, 0, 0, 1),
            end_ip: Ipv4Addr::new(10, 0, 0, 10),
            level: 0,
            description: "Duplicate".into(),
        },
        IpFilterRule {
            start_ip: Ipv4Addr::new(192, 168, 1, 1),
            end_ip: Ipv4Addr::new(192, 168, 1, 255),
            level: 200,
            description: "Above filter level".into(),
        },
    ];
    dedup_ip_filter_rules(&mut rules);
    assert_eq!(rules.len(), 2);

    assert!(is_ip_blocked(&rules, Ipv4Addr::new(10, 0, 0, 5), 127));
    assert!(!is_ip_blocked(&rules, Ipv4Addr::new(10, 0, 0, 11), 127));
    assert!(!is_ip_blocked(&rules, Ipv4Addr::new(192, 168, 1, 50), 127));
    assert!(is_ip_blocked(&rules, Ipv4Addr::new(192, 168, 1, 50), 201));

    let tmp = tempfile::tempdir().expect("tempdir");
    let mut st = super::server::DaemonState::new(tmp.path().to_path_buf());
    st.ip_filter_rules = rules;
    st.config.ip_filter_enabled = true;
    st.config.ip_filter_servers = true;
    st.config.ip_filter_level = 127;
    assert!(st.is_peer_ip_blocked(Ipv4Addr::new(10, 0, 0, 5)));
    assert!(st.is_server_ip_blocked(Ipv4Addr::new(10, 0, 0, 5)));

    st.config.ip_filter_servers = false;
    assert!(st.is_peer_ip_blocked(Ipv4Addr::new(10, 0, 0, 5)));
    assert!(!st.is_server_ip_blocked(Ipv4Addr::new(10, 0, 0, 5)));

    st.config.ip_filter_enabled = false;
    assert!(!st.is_peer_ip_blocked(Ipv4Addr::new(10, 0, 0, 5)));
}

#[test]
fn test_rpc_get_state_if_changed_skips_unchanged_snapshot() {
    use std::net::Ipv4Addr;

    let tmp = tempfile::tempdir().expect("tempdir");
    let endpoint = tmp.path().join("rev_test.sock");
    let config_dir = tmp.path().join("cfg");
    std::fs::create_dir_all(&config_dir).expect("create cfg dir");
    std::fs::write(
        config_dir.join("rmule.toml"),
        format!(
            "temp_dir = {:?}\nincoming_dir = {:?}\ntcp_port = 0\n",
            tmp.path().join("temp").display().to_string(),
            tmp.path().join("incoming").display().to_string()
        ),
    )
    .expect("write rmule.toml");

    let server = DaemonServer::new(endpoint.clone(), config_dir);
    let handle = std::thread::spawn(move || {
        let _ = server.run_forever();
    });

    let client = IpcClient::new(endpoint);
    let deadline = Instant::now() + Duration::from_secs(3);
    while client.call(RpcRequest::Ping).is_err() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(20));
    }

    let rev1 = match client.call(RpcRequest::GetState).expect("initial state") {
        RpcResponse::State { snapshot, .. } => {
            assert!(snapshot.state_rev >= 1);
            snapshot.state_rev
        }
        other => panic!("expected State, got {other:?}"),
    };

    // Unchanged revision returns lightweight Unchanged response without snapshot
    match client
        .call(RpcRequest::GetStateIfChanged { since_rev: rev1 })
        .expect("unchanged call")
    {
        RpcResponse::Unchanged { state_rev } => assert_eq!(state_rev, rev1),
        other => panic!("expected Unchanged, got {other:?}"),
    }

    // Statistics are published by the background sampler without an RPC mutation.
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let response = client.call(RpcRequest::GetStateIfChanged { since_rev: rev1 }).unwrap();
        if let RpcResponse::State { snapshot, .. } = response {
            assert!(!snapshot.stat_history.is_empty());
            break;
        }
        assert!(Instant::now() < deadline, "background changes must advance the revision");
        std::thread::sleep(Duration::from_millis(20));
    }

    // Mutating request advances state_rev
    client
        .call(RpcRequest::AddServer {
            name: "RevTestServer".into(),
            ip: Ipv4Addr::new(198, 51, 100, 9),
            port: 4661,
        })
        .expect("add server");

    match client
        .call(RpcRequest::GetStateIfChanged { since_rev: rev1 })
        .expect("changed call")
    {
        RpcResponse::State { snapshot, .. } => {
            assert!(snapshot.state_rev > rev1);
            assert!(snapshot.servers.iter().any(|s| s.name == "RevTestServer"));
        }
        other => panic!("expected State after mutation, got {other:?}"),
    }

    client.call(RpcRequest::Shutdown).expect("shutdown");
    let _ = handle.join();
}

#[test]
fn test_bound_found_sources_and_prune_search_sessions() {
    use crate::rmule::model::{SearchScope, SearchSession};
    use std::collections::HashMap;
    use std::net::Ipv4Addr;

    // 1. found_sources caps both total hashes and peers per hash
    let mut map: HashMap<[u8; 16], Vec<(Ipv4Addr, u16)>> = HashMap::new();
    for i in 0..(super::server::MAX_FOUND_SOURCE_HASHES + 20) {
        let mut h = [0u8; 16];
        h[0..4].copy_from_slice(&(i as u32).to_le_bytes());
        super::server::insert_bounded_sources(&mut map, h, &[(Ipv4Addr::new(1, 2, 3, 4), 4662)]);
    }
    assert_eq!(map.len(), super::server::MAX_FOUND_SOURCE_HASHES);

    let big_hash = [0xFFu8; 16];
    let many_peers: Vec<(Ipv4Addr, u16)> = (0..(super::server::MAX_SOURCES_PER_HASH + 50))
        .map(|i| (Ipv4Addr::new(10, 0, (i / 256) as u8, (i % 256) as u8), 4662))
        .collect();
    let count = super::server::insert_bounded_sources(&mut map, big_hash, &many_peers);
    assert_eq!(count as usize, super::server::MAX_SOURCES_PER_HASH);

    // 2. prune_search_sessions evicts oldest completed sessions first
    let mut sessions = vec![
        SearchSession {
            id: 1,
            query: "active".into(),
            scope: SearchScope::GlobalServers,
            file_type: "All".into(),
            progress: 50,
            in_progress: true,
            status_text: String::new(),
            results: Vec::new(),
        },
        SearchSession {
            id: 2,
            query: "done-old".into(),
            scope: SearchScope::LocalLibrary,
            file_type: "All".into(),
            progress: 100,
            in_progress: false,
            status_text: String::new(),
            results: Vec::new(),
        },
        SearchSession {
            id: 3,
            query: "done-new".into(),
            scope: SearchScope::LocalLibrary,
            file_type: "All".into(),
            progress: 100,
            in_progress: false,
            status_text: String::new(),
            results: Vec::new(),
        },
    ];
    let evicted = super::server::prune_search_sessions(&mut sessions, 2);
    assert_eq!(evicted, vec![2]);
    assert_eq!(sessions.iter().map(|s| s.id).collect::<Vec<_>>(), vec![1, 3]);
}

#[test]
fn test_concurrent_ensure_server_connected_establishes_single_session() {
    use crate::rmule::model::{Priority, ServerEntry};
    use std::collections::HashMap;
    use std::io::{Read, Write};
    use std::net::{Ipv4Addr, TcpListener};
    use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
    use std::sync::{Arc, Barrier, Mutex};

    // Mock eD2K server that delays 60ms before replying OP_IDCHANGE + OP_SERVERSTATUS
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock ed2k server");
    let srv_port = listener.local_addr().unwrap().port();
    let accepted_count = Arc::new(AtomicUsize::new(0));
    let stop_srv = Arc::new(AtomicBool::new(false));
    let accepted_bg = accepted_count.clone();
    let stop_bg = stop_srv.clone();
    let _ = listener.set_nonblocking(true);

    let srv_handle = std::thread::spawn(move || {
        let mut live_conns = Vec::new();
        while !stop_bg.load(Ordering::Acquire) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    accepted_bg.fetch_add(1, Ordering::AcqRel);
                    let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
                    let mut buf = [0u8; 512];
                    let _ = stream.read(&mut buf);
                    std::thread::sleep(Duration::from_millis(60));
                    // OP_IDCHANGE (0x40): HighID 0x02000001
                    let mut reply = Vec::new();
                    reply.extend_from_slice(&[0xE3, 0x05, 0x00, 0x00, 0x00, 0x40, 0x01, 0x00, 0x00, 0x02]);
                    // OP_SERVERSTATUS (0x34): 100 users, 500 files
                    reply.extend_from_slice(&[0xE3, 0x09, 0x00, 0x00, 0x00, 0x34]);
                    reply.extend_from_slice(&100u32.to_le_bytes());
                    reply.extend_from_slice(&500u32.to_le_bytes());
                    let _ = stream.write_all(&reply);
                    live_conns.push(stream);
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });

    let tmp = tempfile::tempdir().expect("tempdir");
    let mut state = super::server::DaemonState::new(tmp.path().to_path_buf());
    state.servers = vec![ServerEntry {
        id: 1,
        name: "MockLocal".into(),
        description: String::new(),
        ip: Ipv4Addr::LOCALHOST,
        port: srv_port,
        dyn_ip: None,
        users: 100,
        max_users: 1000,
        low_id_users: 0,
        files: 500,
        soft_files: 0,
        hard_files: 0,
        ping_ms: Some(1),
        fail_count: 0,
        priority: Priority::Normal,
        version: String::new(),
        is_static: true,
        connected: false,
        udp_flags: 0,
        aux_ports: None,
    }];
    let rt = Arc::new(super::server::DaemonRuntime {
        state: Arc::new(Mutex::new(state)),
        shutdown: Arc::new(AtomicBool::new(false)),
        session_gen: Arc::new(AtomicU64::new(0)),
        server_tx: Arc::new(Mutex::new(None)),
        local_search_queue: Mutex::new(super::server::LocalSearchQueue::default()),
        search_cancels: Arc::new(Mutex::new(HashMap::new())),
        download_cancels: Arc::new(Mutex::new(HashMap::new())),
        download_locks: Arc::new(Mutex::new(HashMap::new())),
        found_sources: Arc::new(Mutex::new(HashMap::new())),
        download_rate_limiter: crate::rmule::network::DownloadRateLimiter::default(),
        upload_ctrl: Arc::new(crate::rmule::network::UploadController::new(4)),
        server_connect_lock: Mutex::new(()),
    });

    // 4 concurrent workers call ensure_server_connected_for_work simultaneously
    let barrier = Arc::new(Barrier::new(4));
    let mut handles = Vec::new();
    for _ in 0..4 {
        let rt_c = rt.clone();
        let b_c = barrier.clone();
        handles.push(std::thread::spawn(move || {
            b_c.wait();
            super::server::ensure_server_connected_for_work(&rt_c)
        }));
    }
    for h in handles {
        assert!(h.join().unwrap(), "all workers should observe connected server");
    }

    assert_eq!(
        rt.session_gen.load(Ordering::Acquire),
        1,
        "concurrent callers must not bump session_gen more than once"
    );
    assert_eq!(
        accepted_count.load(Ordering::Acquire),
        1,
        "only one TCP connection should be established"
    );

    rt.shutdown.store(true, Ordering::Release);
    stop_srv.store(true, Ordering::Release);
    let _ = srv_handle.join();
}

#[test]
fn test_tcp_searches_keep_replies_on_their_own_session() {
    use crate::rmule::model::SearchScope;
    use std::io::{Read, Write};
    use std::net::{Ipv4Addr, TcpListener, TcpStream};

    fn read_frame(stream: &mut TcpStream, opcode: u8) -> Vec<u8> {
        let mut header = [0; 5];
        stream.read_exact(&mut header).unwrap();
        assert_eq!(header[0], 0xE3);
        let len = u32::from_le_bytes(header[1..].try_into().unwrap()) as usize;
        assert!((1..=512).contains(&len));
        let mut body = vec![0; len];
        stream.read_exact(&mut body).unwrap();
        assert_eq!(body[0], opcode);
        body
    }
    fn reply(stream: &mut TcpStream, name: u8) {
        let mut payload = vec![1, 0, 0, 0];
        payload.extend_from_slice(&[name; 16]);
        payload.extend_from_slice(&[0; 6]);
        payload.extend_from_slice(&[2, 0, 0, 0, 0x91, 0x01, name, 0x89, 0x02, 1]);
        let mut frame = vec![0xE3];
        frame.extend_from_slice(&((payload.len() + 1) as u32).to_le_bytes());
        frame.push(0x33);
        frame.extend_from_slice(&payload);
        stream.write_all(&frame).unwrap();
    }

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let accept = || {
        let deadline = Instant::now() + Duration::from_secs(3);
        let mut stream = loop {
            match listener.accept() {
                Ok((stream, _)) => break stream,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock && Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(e) => panic!("accept eD2K session: {e}"),
            }
        };
        stream.set_nonblocking(false).unwrap();
        stream.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        read_frame(&mut stream, 0x01);
        stream.write_all(&[
            0xE3, 5, 0, 0, 0, 0x40, 1, 0, 0, 2,
            0xE3, 9, 0, 0, 0, 0x34, 1, 0, 0, 0, 2, 0, 0, 0,
        ]).unwrap();
        stream
    };

    let tmp = tempfile::tempdir().unwrap();
    let endpoint = tmp.path().join("search.sock");
    let config = tmp.path().join("cfg");
    let mut state = super::server::DaemonState::new(config.clone());
    state.config.tcp_port = 0;
    state.config.temp_dir = tmp.path().join("temp").display().to_string();
    state.servers.truncate(1);
    state.servers[0].ip = Ipv4Addr::LOCALHOST;
    state.servers[0].port = listener.local_addr().unwrap().port();
    state.persist_state_best_effort();
    state.persist_config_best_effort();
    let server = DaemonServer::new(endpoint.clone(), config);
    let handle = std::thread::spawn(move || server.run_forever());
    let client = IpcClient::new(endpoint);
    let deadline = Instant::now() + Duration::from_secs(3);
    while client.call(RpcRequest::Ping).is_err() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(20));
    }
    let search = |query: &str| {
        let RpcResponse::State { snapshot, .. } = client.call(RpcRequest::StartSearch {
            query: query.to_owned(), file_type: "All".to_owned(), scope: SearchScope::LocalServer,
        }).unwrap() else { panic!("expected search state") };
        snapshot.searches.iter().find(|s| s.query == query).unwrap().id
    };

    let first = search("a");
    let mut stream = accept();
    assert_eq!(read_frame(&mut stream, 0x16).last(), Some(&b'a'));
    let second = search("b");
    stream.set_read_timeout(Some(Duration::from_millis(150))).unwrap();
    let mut byte = [0];
    let err = stream.read(&mut byte).unwrap_err();
    assert!(matches!(err.kind(), std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock));
    stream.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    reply(&mut stream, b'a');
    assert_eq!(read_frame(&mut stream, 0x16).last(), Some(&b'b'));
    client.call(RpcRequest::StopSearch { search_id: second }).unwrap();

    let third = search("c");
    assert_eq!(stream.read(&mut byte).unwrap(), 0);
    let mut next_stream = accept();
    assert_eq!(read_frame(&mut next_stream, 0x16).last(), Some(&b'c'));
    reply(&mut next_stream, b'c');

    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        let RpcResponse::State { snapshot, .. } = client.call(RpcRequest::GetState).unwrap()
        else { panic!("expected search state") };
        let session = |id| snapshot.searches.iter().find(|s| s.id == id).unwrap();
        if !session(third).in_progress {
            assert_eq!(session(first).results[0].file_name, "a");
            assert!(session(second).results.is_empty());
            assert_eq!(session(third).results[0].file_name, "c");
            break;
        }
        assert!(Instant::now() < deadline, "search did not finish");
        std::thread::sleep(Duration::from_millis(20));
    }
    client.call(RpcRequest::Shutdown).unwrap();
    handle.join().unwrap().unwrap();
}

#[test]
fn test_remove_download_waits_for_worker_and_prevents_resurrection() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let endpoint = tmp.path().join("rm_resurrect.sock");
    let config_dir = tmp.path().join("cfg");
    let temp_dir = tmp.path().join("temp");
    let incoming_dir = tmp.path().join("incoming");
    std::fs::create_dir_all(&config_dir).expect("create cfg dir");
    std::fs::write(
        config_dir.join("rmule.toml"),
        format!(
            "temp_dir = {:?}\nincoming_dir = {:?}\ntcp_port = 0\n",
            temp_dir.display().to_string(),
            incoming_dir.display().to_string()
        ),
    )
    .expect("write rmule.toml");

    let server = DaemonServer::new(endpoint.clone(), config_dir.clone());
    let handle = std::thread::spawn(move || {
        let _ = server.run_forever();
    });

    let client = IpcClient::new(endpoint);
    let deadline = Instant::now() + Duration::from_secs(3);
    while client.call(RpcRequest::Ping).is_err() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(20));
    }

    let hash_hex = "0123456789ABCDEF0123456789ABCDEF";
    let link = format!("ed2k://|file|delete_race.bin|1048576|{hash_hex}|/");
    let dl_id = match client
        .call(RpcRequest::AddEd2kLinks { text: link })
        .expect("add link")
    {
        RpcResponse::State { snapshot, .. } => snapshot.downloads[0].id,
        other => panic!("expected State, got {other:?}"),
    };

    // Give worker a moment to open PartStore, then remove the download while worker is active
    std::thread::sleep(Duration::from_millis(120));
    client
        .call(RpcRequest::DownloadAction {
            id: dl_id,
            action: DownloadAction::Remove,
        })
        .expect("remove download");

    // Neither .rmdl nor .rmpart may exist after Remove completes
    assert!(!temp_dir.join(format!("{hash_hex}.rmdl")).exists());
    assert!(!temp_dir.join(format!("{hash_hex}.rmpart")).exists());

    client.call(RpcRequest::Shutdown).expect("shutdown");
    let _ = handle.join();

    // Even after daemon shutdown, temp_dir must remain clean (no resurrection on restart)
    let (loaded, _) = crate::rmule::storage::rmdf::load_rmdl_directory(&temp_dir);
    assert!(loaded.is_empty(), "removed download must not resurrect");
}

#[test]
fn test_local_listener_instance_lock_prevents_concurrent_bind() {
    use super::transport::LocalListener;

    let tmp = tempfile::tempdir().expect("tempdir");
    let endpoint = tmp.path().join("singleton_rmuled.sock");

    let first = LocalListener::bind(&endpoint).expect("first bind succeeds");
    let second_err = LocalListener::bind(&endpoint)
        .err()
        .expect("second bind must fail while first holds instance lock");
    assert_eq!(second_err.kind(), std::io::ErrorKind::AddrInUse);

    drop(first);
    let third = LocalListener::bind(&endpoint).expect("re-bind succeeds after release");
    drop(third);
}

#[test]
fn test_clear_completed_removes_snapshot_without_removing_payload() {
    use crate::rmule::model::DownloadStatus;
    let dir = tempfile::tempdir().unwrap();
    let legacy = dir.path().join("legacy");
    crate::rmule::emule::generate_sample_emule_dir(&legacy).unwrap();
    let mut imported = crate::rmule::emule::import_emule_directory(&legacy, 1);
    imported.downloads.truncate(1);
    imported.downloads[0].status = DownloadStatus::Complete;
    let config_dir = dir.path().join("config");
    let cfg = crate::rmule::model::RMuleConfig {
        temp_dir: dir.path().join("temp").display().to_string(),
        ..Default::default()
    };
    crate::rmule::config::save_rmule_toml_atomic(&config_dir.join("rmule.toml"), &cfg).unwrap();
    let mut state = super::server::DaemonState::new(config_dir.clone());
    state.apply_imported(imported);
    assert!(!state.save_all_rmdl().1);
    let mut state = super::server::DaemonState::new(config_dir.clone());
    assert_eq!(state.downloads.len(), 1);
    let payload = dir.path().join(format!("{}.rmdl", crate::rmule::model::encode_hex_upper(&state.downloads[0].file_hash)));
    std::fs::write(&payload, b"complete").unwrap();
    state.downloads[0].source_met_path = Some(payload.clone());
    assert_eq!(state.clear_completed_downloads(), (1, Vec::new()));
    assert!(super::server::DaemonState::new(config_dir).downloads.is_empty());
    assert_eq!(std::fs::read(payload).unwrap(), b"complete");
}

#[test]
fn test_remote_rpc_redacts_passwords_and_blocks_host_paths() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let endpoint = tmp.path().join("redact_rmuled.sock");
    let config_dir = tmp.path().join("cfg");
    std::fs::create_dir_all(&config_dir).expect("create cfg dir");
    std::fs::write(
        config_dir.join("rmule.toml"),
        format!(
            "temp_dir = {:?}\nincoming_dir = {:?}\ntcp_port = 0\nproxy_password = \"my-proxy-secret\"\n",
            tmp.path().join("temp").display().to_string(),
            tmp.path().join("incoming").display().to_string()
        ),
    )
    .expect("write rmule.toml");

    let probe = std::net::TcpListener::bind("127.0.0.1:0").expect("pick free port");
    let port = probe.local_addr().unwrap().port();
    drop(probe);

    let server = DaemonServer::new(endpoint.clone(), config_dir)
        .with_remote_listen(format!("127.0.0.1:{port}"), "my-ec-secret".to_string());
    let handle = std::thread::spawn(move || {
        let _ = server.run_forever();
    });

    let remote = IpcClient::remote("127.0.0.1", port, "my-ec-secret");
    let deadline = Instant::now() + Duration::from_secs(3);
    while remote.call(RpcRequest::Ping).is_err() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(20));
    }

    // Remote GetState must redact ec_password and proxy_password
    match remote.call(RpcRequest::GetState).expect("remote GetState") {
        RpcResponse::State { snapshot, .. } => {
            assert!(snapshot.config.ec_password.is_empty());
            assert!(snapshot.config.proxy_password.is_empty());
        }
        other => panic!("expected State, got {other:?}"),
    }

    // Remote AddLocalSharedFile must be rejected
    match remote
        .call(RpcRequest::AddLocalSharedFile {
            path: "/etc/passwd".into(),
        })
        .expect("remote add local")
    {
        RpcResponse::Error { message } => assert!(message.contains("remote RPC")),
        other => panic!("expected Error blocking remote path, got {other:?}"),
    }

    let local = IpcClient::new(endpoint);
    local.call(RpcRequest::Shutdown).expect("shutdown");
    let _ = handle.join();
}

#[test]
fn test_daemon_cbor_state_loads_independently_and_ignores_json() {
    use super::server::DaemonState;

    let tmp = tempfile::tempdir().expect("tempdir");
    let dir = tmp.path().to_path_buf();
    let mut state = DaemonState::new(dir.clone());
    state.cancelled_hashes.push([0x7b; 16]);
    state.persist_state_best_effort();

    std::fs::write(dir.join("nodes.cbor"), b"corrupt").expect("corrupt nodes");
    std::fs::write(
        dir.join("rmule_state.json"),
        serde_json::to_vec(&serde_json::json!({"cancelled_hashes": vec![[0x15; 16]]}))
            .expect("encode legacy snapshot"),
    )
    .expect("write legacy snapshot");

    let state = DaemonState::new(dir.clone());
    assert_eq!(state.cancelled_hashes, [[0x7b; 16]]);
    assert!(!state.kad_nodes.is_empty());
    assert!(state.logs.iter().any(|log| log.message.contains("nodes.cbor")));

    std::fs::remove_file(dir.join("cancelled.cbor")).expect("remove native snapshot");
    assert!(DaemonState::new(dir).cancelled_hashes.is_empty());
}

#[test]
fn test_invalid_config_is_preserved_on_save() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("rmule.toml");
    let invalid = b"nick = [";
    std::fs::write(&path, invalid).unwrap();

    let state = super::server::DaemonState::new(dir.path().to_owned());
    assert!(state.logs.iter().any(|log| log.message.contains("Could not load rmule.toml")));
    state.persist_config_best_effort();

    assert_eq!(std::fs::read(path).unwrap(), invalid);
}
