use super::*;
use crate::rmule::config;
use crate::rmule::ed2k;
use crate::rmule::model::{ChunkState, encode_hex_upper};
use std::io::Cursor;

#[test]
fn test_rfc1320_md4_vectors() {
    assert_eq!(
        encode_hex_upper(&ed2k::md4_digest(b"")),
        "31D6CFE0D16AE931B73C59D7E0C089C0"
    );
    assert_eq!(
        encode_hex_upper(&ed2k::md4_digest(b"a")),
        "BDE52CB31DE33E46245E05FBDBD6FB24"
    );
    assert_eq!(
        encode_hex_upper(&ed2k::md4_digest(b"abc")),
        "A448017AAF21D8525FC10AE87AA6729D"
    );
    assert_eq!(
        encode_hex_upper(&ed2k::md4_digest(b"message digest")),
        "D9130A8164549FE818874806E1C7014B"
    );
    assert_eq!(
        encode_hex_upper(&ed2k::md4_digest(b"abcdefghijklmnopqrstuvwxyz")),
        "D79E1C308AA5BBCDEEA8ED63DF412DA9"
    );
}

#[test]
fn test_ed2k_link_parsing_and_formatting() {
    let raw = "ed2k://|file|Ubuntu%2024.04.iso|104857600|31D6CFE0D16AE931B73C59D7E0C089C0|h=ABCDEF123456|/";
    let parsed = ed2k::parse_ed2k_link(raw).expect("valid file link");
    match parsed {
        ed2k::Ed2kLink::File {
            name,
            size,
            hash,
            aich_hash,
            ..
        } => {
            assert_eq!(name, "Ubuntu 24.04.iso");
            assert_eq!(size, 104_857_600);
            assert_eq!(encode_hex_upper(&hash), "31D6CFE0D16AE931B73C59D7E0C089C0");
            assert_eq!(aich_hash.as_deref(), Some("ABCDEF123456"));
            let formatted = ed2k::format_file_link(&name, size, &hash, aich_hash.as_deref());
            assert_eq!(formatted, raw);
        }
        other => panic!("unexpected variant: {other:?}"),
    }

    let srv = ed2k::parse_ed2k_link("ed2k://|server|5.45.85.226|6584|/").expect("server link");
    assert_eq!(
        srv,
        ed2k::Ed2kLink::Server {
            ip: "5.45.85.226".to_string(),
            port: 6584
        }
    );
}

#[test]
fn test_ed2k_link_handles_unicode_filenames_and_rejects_non_hex_digests() {
    let hash = "31D6CFE0D16AE931B73C59D7E0C089C0";
    let link = format!("ed2k://|file|资料.txt|1|{hash}|/");
    assert!(matches!(ed2k::parse_ed2k_link(&link), Some(ed2k::Ed2kLink::File { name, .. }) if name == "资料.txt"));
    let invalid_hash = format!("aé{}", "0".repeat(29));
    assert!(ed2k::parse_ed2k_link(&format!("ed2k://|file|资料.txt|1|{invalid_hash}|/")).is_none());
}

#[test]
fn test_import_canceled_met_wire_format_and_legacy_name() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("canceled.met");
    let mut bytes = vec![0x21, 0x02, 0x00, 0x00, 0x00];
    bytes.extend_from_slice(&[0xAA; 16]);
    bytes.extend_from_slice(&[0xBB; 16]);
    fs::write(&path, &bytes).unwrap();
    let old_path = tmp.path().join("cancelled.met");
    let mut legacy = vec![0x22, 1, 0, 0, 0];
    legacy.extend_from_slice(&[0xCC; 16]);
    legacy.push(0);
    fs::write(&old_path, legacy).unwrap();

    let imported = import_emule_directory(tmp.path(), 1);
    assert_eq!(imported.cancelled_hashes, [[0xAA; 16], [0xBB; 16]]);
    assert_eq!(import_single_file(&path, 1).cancelled_hashes, imported.cancelled_hashes);
    assert_eq!(import_single_file(&old_path, 1).cancelled_hashes, [[0xCC; 16]]);
    fs::write(&path, &bytes[..bytes.len() - 1]).unwrap();
    assert!(!import_single_file(&path, 1).report.warnings.is_empty());
}

#[test]
fn test_import_uses_legacy_temp_dir_for_lookup_only() {
    let tmp = tempfile::tempdir().unwrap();
    generate_sample_emule_dir(tmp.path()).unwrap();
    let custom_path = tmp.path().join("Legacy downloads");
    fs::rename(tmp.path().join("Temp"), &custom_path).unwrap();
    let config_path = tmp.path().join("amule.conf");
    let config = "[eMule]\nTempDir=Legacy downloads\nNick=Legacy Nick\n";
    fs::write(&config_path, config).unwrap();

    let imported = import_emule_directory(tmp.path(), 1);
    assert_eq!(imported.downloads.len(), 3);
    assert!(imported.downloads.iter().all(|item| {
        item.source_met_path.as_ref().is_some_and(|path| path.starts_with(&custom_path))
    }));
    assert!(imported.config.is_none());
    assert_eq!(fs::read_to_string(config_path).unwrap(), config);
}

#[test]
fn test_import_non_utf8_ipfilter_in_directory_and_single_file() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("ipfilter.dat");
    fs::write(&path, b"203.0.113.0 - 203.0.113.255 , 127 , caf\xE9\n").unwrap();
    let mut utf16 = vec![0xFF, 0xFE];
    utf16.extend("192.0.2.0 - 192.0.2.255 , 10 , 测试\n".encode_utf16().flat_map(u16::to_le_bytes));
    let static_path = tmp.path().join("ipfilter_static.dat");
    fs::write(&static_path, utf16).unwrap();

    let dir = import_emule_directory(tmp.path(), 1);
    assert_eq!(dir.report.ip_filter_rules_imported, 2);
    assert_eq!(dir.ip_filter_rules[0].description, "café");
    assert_eq!(dir.ip_filter_rules[1].description, "测试");
    assert_eq!(import_single_file(&path, 1).ip_filter_rules[0].description, "café");
    assert_eq!(import_single_file(&static_path, 1).ip_filter_rules[0].description, "测试");
}

#[test]
fn test_ed2k_chunk_hash_single_and_multi() {
    let data = b"hello ed2k hashing";
    let (root, parts, size) = ed2k::compute_ed2k_hash_reader(Cursor::new(data)).unwrap();
    assert_eq!(size, data.len() as u64);
    assert!(parts.is_empty());
    assert_eq!(root, ed2k::md4_digest(data));
}

#[test]
fn test_rmule_conf_roundtrip() {
    let cfg = RMuleConfig {
        nick: "rMule Native".to_string(),
        tcp_port: 5662,
        udp_port: 5672,
        ..RMuleConfig::default()
    };
    let text = config::format_rmule_conf(&cfg);
    assert!(text.contains("[rMule]"));
    let parsed = config::parse_ini_conf(&text);
    assert_eq!(parsed.nick, "rMule Native");
    assert_eq!(parsed.tcp_port, 5662);
    assert_eq!(parsed.udp_port, 5672);
}

#[test]
fn test_sample_emule_directory_full_roundtrip() {
    let tmp = tempfile::tempdir().expect("tempdir");
    generate_sample_emule_dir(tmp.path()).expect("generate sample eMule dir");

    let imported = import_emule_directory(tmp.path(), 100);
    assert!(
        imported.report.warnings.is_empty(),
        "{:?}",
        imported.report.warnings
    );
    assert!(!imported.report.config_loaded);
    assert!(imported.report.identity_loaded);
    assert_eq!(imported.servers.len(), 6); // 4 from server.met + 2 from staticservers.dat
    assert_eq!(imported.report.static_servers_imported, 2);
    assert_eq!(imported.downloads.len(), 3);
    assert_eq!(imported.kad_nodes.len(), 12);
    assert_eq!(imported.credits.len(), 3);
    assert!(imported.credits[0].score_ratio() > 1.0);
    assert_eq!(imported.cancelled_hashes.len(), 2);
    assert_eq!(imported.friends.len(), 2);
    assert_eq!(imported.shared_dirs.len(), 2);
    assert_eq!(imported.server_urls.len(), 2);
    assert_eq!(imported.ip_filter_rules.len(), 4);
    let ident = imported.identity.as_ref().unwrap();
    assert!(ident.has_rsa_private_key);
    assert_eq!(ident.rsa_key_bytes, 256);
    assert!(imported.config.is_none());

    assert_eq!(imported.servers[0].name, "eMule Security");
    assert_eq!(imported.servers[0].ip, Ipv4Addr::new(5, 45, 85, 226));
    assert_eq!(imported.servers[0].port, 6584);
    assert_eq!(imported.servers[0].users, 142_850);
    assert_eq!(imported.servers[0].files, 21_450_320);

    let dl1 = &imported.downloads[0];
    assert_eq!(dl1.file_name, "Ubuntu-24.04-Desktop-Minimal-Archive.iso");
    assert_eq!(dl1.gaps.len(), 3);
    let chunks = dl1.chunk_states();
    assert_eq!(chunks.len(), 15);
    assert_eq!(chunks[0], ChunkState::Complete);
    assert_eq!(chunks[3], ChunkState::Missing);
    assert_eq!(chunks[8], ChunkState::Partial);
    assert!(dl1.progress() > 0.5 && dl1.progress() < 0.8);

    let single_srv = import_single_file(&tmp.path().join("server.met"), 1);
    assert_eq!(single_srv.servers.len(), 4);

    let single_part = import_single_file(&tmp.path().join("Temp/002.part.met"), 1);
    assert_eq!(single_part.downloads.len(), 1);
    assert_eq!(
        single_part.downloads[0].file_name,
        "Bach_Goldberg_Variations_FLAC_24bit.tar.gz"
    );

    let single_nodes = import_single_file(&tmp.path().join("nodes.dat"), 1);
    assert_eq!(single_nodes.kad_nodes.len(), 12);
    assert!(single_nodes.kad_nodes[0].verified);
}

#[test]
fn single_file_imports_keep_the_corresponding_profile_records() {
    let dir = tempfile::tempdir().unwrap();
    generate_sample_emule_dir(dir.path()).unwrap();
    let profile = import_emule_directory(dir.path(), 1);
    let single = |name| import_single_file(&dir.path().join(name), 1);

    assert_eq!(
        single("staticservers.dat").report.static_servers_imported,
        2
    );
    assert_eq!(single("clients.met").credits.len(), profile.credits.len());
    assert_eq!(single("emfriends.met").friends.len(), profile.friends.len());
    assert_eq!(single("shareddir.dat").shared_dirs, profile.shared_dirs);
    assert_eq!(single("addresses.dat").server_urls, profile.server_urls);
    assert_eq!(
        single("canceled.met").cancelled_hashes,
        profile.cancelled_hashes
    );
    assert_eq!(
        single("preferences.dat").identity.unwrap().user_hash,
        profile.identity.unwrap().user_hash
    );
    assert!(single("cryptkey.dat").identity.is_none());
    assert!(single("amule.conf").report.warnings[0].contains("rmule.toml"));

    let legacy = single("Temp/001.part.met");
    let snap =
        crate::rmule::storage::rmdf::RmdlSnapshot::from_download_item(&legacy.downloads[0], true);
    let path = dir.path().join(snap.rmdl_file_name());
    crate::rmule::storage::rmdf::save_rmdl_atomic(&path, &snap).unwrap();
    let native = import_single_file(&path, 99);
    assert!(native.downloads[0].is_native_rmdl);
    assert_eq!(native.downloads[0].id, 99);
    assert_eq!(native.downloads[0].file_hash, legacy.downloads[0].file_hash);
    assert_eq!(
        native.downloads[0].completed_bytes,
        legacy.downloads[0].completed_bytes
    );
}

#[test]
fn single_file_import_reports_corrupt_and_missing_metadata() {
    let dir = tempfile::tempdir().unwrap();
    for name in [
        "clients.met",
        "server.met",
        "emfriends.met",
        "nodes.dat",
        "broken.part.met",
    ] {
        let path = dir.path().join(name);
        let missing = import_single_file(&path, 1);
        assert_eq!(missing.report.total_items(), 0);
        assert!(missing.report.warnings[0].contains("Read error"), "{name}");
        std::fs::write(&path, [0xff]).unwrap();
        let malformed = import_single_file(&path, 1);
        assert_eq!(malformed.report.total_items(), 0);
        assert!(
            malformed.report.warnings[0].contains("Failed to parse"),
            "{name}"
        );
    }
    let invalid = dir.path().join("bad.rmdl");
    std::fs::write(&invalid, b"invalid").unwrap();
    assert!(!import_single_file(&invalid, 1).report.warnings.is_empty());
    let invalid = dir.path().join("preferences.dat");
    std::fs::write(&invalid, b"\0").unwrap();
    assert!(import_single_file(&invalid, 1).identity.is_none());
}

#[test]
fn link_list_import_handles_files_servers_and_list_urls_together() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("list.txt");
    std::fs::write(
        &path,
        concat!(
            "# test list\n",
            "ed2k://|file|name.txt|3|A448017AAF21D8525FC10AE87AA6729D|/\n",
            "ed2k://|file|empty.bin|0|31D6CFE0D16AE931B73C59D7E0C089C0|/\n",
            "ed2k://|server|127.0.0.1|4661|/\n",
            "ed2k://|server|unresolved.example|4661|/\n",
            "ed2k://|serverlist|http://fixture.invalid/server.met|/\n",
            "ed2k://|nodeslist|http://fixture.invalid/nodes.dat|/\n",
        ),
    )
    .unwrap();
    let imported = import_single_file(&path, 12);
    assert_eq!(imported.report.files_processed, ["list.txt"]);
    assert_eq!(imported.report.ed2k_links_imported, 2);
    assert_eq!(imported.downloads[0].id, 12);
    assert_eq!(imported.downloads[0].file_name, "name.txt");
    assert!(imported.downloads[1].gaps.is_empty());
    assert_eq!(imported.servers.len(), 1);
    assert_eq!(imported.servers[0].id, 14);
    assert_eq!(imported.server_urls.len(), 2);

    std::fs::write(&path, "not an ed2k list").unwrap();
    assert!(import_single_file(&path, 1).report.warnings[0].contains("Unrecognized"));
}

#[test]
fn test_ipfilter_padded_octets() {
    let text = "001.002.003.004 - 001.002.003.255 , 000 , Bogon Test\n";
    let rules = config::parse_ipfilter_dat(text);
    assert_eq!(rules.len(), 1);
    assert_eq!(rules[0].start_ip, Ipv4Addr::new(1, 2, 3, 4));
    assert_eq!(rules[0].end_ip, Ipv4Addr::new(1, 2, 3, 255));
    assert_eq!(rules[0].description, "Bogon Test");
}

#[test]
fn test_compact_tags_and_part_met_bak_fallback() {
    let compact_bytes = [0x80 | tag::TAGTYPE_STR1, 0x01, b'X'];
    let mut cur = Cursor::new(compact_bytes.as_slice());
    let parsed_tag = tag::read_tag(&mut cur).expect("compact tag");
    assert_eq!(parsed_tag.key.as_id(), Some(0x01));
    assert_eq!(parsed_tag.value.as_str(), Some("X"));

    let tmp = tempfile::tempdir().expect("tempdir");
    generate_sample_emule_dir(tmp.path()).expect("generate sample");
    let primary = tmp.path().join("Temp/001.part.met");
    let backup = tmp.path().join("Temp/001.part.met.bak");
    std::fs::copy(&primary, &backup).expect("copy backup");
    std::fs::write(&primary, b"corrupted").expect("corrupt primary");

    let imported = import_emule_directory(tmp.path(), 1);
    assert_eq!(imported.downloads.len(), 3);
    assert!(
        imported
            .downloads
            .iter()
            .any(|d| d.file_name == "Ubuntu-24.04-Desktop-Minimal-Archive.iso")
    );
}

#[test]
fn test_nodes_dat_v0_legacy_format() {
    let mut buf = Vec::new();
    buf.extend_from_slice(&1u32.to_le_bytes());
    buf.extend_from_slice(&[0xABu8; 16]);
    buf.extend_from_slice(&u32::from(Ipv4Addr::new(10, 20, 30, 40)).to_le_bytes());
    buf.extend_from_slice(&4672u16.to_le_bytes());
    buf.extend_from_slice(&4662u16.to_le_bytes());
    buf.push(1);

    let (ver, nodes) = nodes_dat::parse_nodes_dat(&buf).expect("parse v0 nodes.dat");
    assert_eq!(ver, 0);
    assert_eq!(nodes.len(), 1);
    assert_eq!(nodes[0].ip, Ipv4Addr::new(10, 20, 30, 40));
    assert_eq!(nodes[0].udp_port, 4672);
    assert_eq!(nodes[0].tcp_port, 4662);
}

#[test]
fn test_known_databases_are_skipped_on_directory_and_single_file_import() {
    let dir = tempfile::tempdir().unwrap();
    let known = [
        0x0E, 1, 0, 0, 0, // version and file count
        0, 0, 0, 0, // modified timestamp
        1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, // MD4 hash
        0, 0, // part hash count
        0, 0, 0, 0, // tag count
    ];
    let mut known2 = vec![0x02];
    known2.extend_from_slice(&[0x11; 20]);
    known2.extend_from_slice(&0u32.to_le_bytes());

    for (name, bytes) in [
        ("known.met", known.as_slice()),
        ("known2.met", known2.as_slice()),
        ("known2_64.met", known2.as_slice()),
    ] {
        let path = dir.path().join(name);
        std::fs::write(&path, bytes).unwrap();
        let single = import_single_file(&path, 1);
        assert_eq!(single.report.total_items(), 0);
        assert!(single.report.files_processed.is_empty());
        assert_eq!(single.report.warnings.len(), 1);
        assert_eq!(std::fs::read(path).unwrap(), bytes);
    }

    let directory = import_emule_directory(dir.path(), 1);
    assert_eq!(directory.report.total_items(), 0);
    assert!(directory.report.files_processed.is_empty());
    assert!(directory.report.warnings.is_empty());
}

#[test]
fn test_emule_spec_byte_vectors_tags_and_identity() {
    assert_eq!(part_met::FT_DLPRIORITY, 0x18);
    assert_eq!(part_met::FT_LASTSEENCOMPLETE, 0x05);

    // Real preferences.dat version byte = 0x14; cryptkey.dat alone must NOT synthesize zero user_hash
    let mut prefs = vec![0x14u8];
    prefs.extend_from_slice(&[0x5Au8; 16]);
    let ident = identity::parse_identity(Some(&prefs), Some(&[0x30u8; 64]))
        .expect("parse identity")
        .expect("Some identity");
    assert_eq!(ident.user_hash, [0x5Au8; 16]);
    assert!(ident.has_rsa_private_key);
    assert!(
        identity::parse_identity(None, Some(&[0x30u8; 64]))
            .expect("cryptkey only")
            .is_none()
    );
}
