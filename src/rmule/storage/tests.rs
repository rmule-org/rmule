use super::bitmap::{ED2K_BLOCK_SIZE, RmdfChunkState, TransferBitmap};
use super::crc32c::crc32c;
use super::part_store::PartStore;
use super::rmdf::{
    CachedPeer, RmdfError, RmdlSnapshot, decode_rmdl, encode_rmdl, load_rmdl, load_rmdl_directory,
    save_rmdl_atomic,
};
use crate::rmule::emule;
use crate::rmule::ed2k;
use crate::rmule::model::{DownloadStatus, ED2K_CHUNK_SIZE, GapRange, Priority};
use std::io::Cursor;
use std::net::Ipv4Addr;

#[test]
fn test_crc32c_iscsi_standard_vector() {
    // RFC 3720 / Castagnoli check value for "123456789" is 0xE3069283
    assert_eq!(crc32c(b"123456789"), 0xE306_9283);
}

#[test]
fn test_bitmap_large_file_compact_footprint() {
    // 10 GiB file should use < 8 KiB total for chunk + block bitmaps
    let size_10gib = 10u64 * 1024 * 1024 * 1024;
    let bm = TransferBitmap::new(size_10gib);
    assert_eq!(bm.chunk_count, 1104);
    assert!(bm.chunk_bits.len() + bm.block_bits.len() < 8 * 1024);
}

#[test]
fn test_bitmap_emule_gaps_lossless_roundtrip_non_aligned() {
    let file_size = ED2K_CHUNK_SIZE * 2 + 500_000;
    // Arbitrary non-180KiB-aligned aMule gaps
    let orig_gaps = vec![
        GapRange {
            start: 12_345,
            end: 300_000,
        },
        GapRange {
            start: ED2K_CHUNK_SIZE + 50_000,
            end: ED2K_CHUNK_SIZE + 1_234_567,
        },
        GapRange {
            start: file_size - 777,
            end: file_size,
        },
    ];

    let bm = TransferBitmap::from_emule_gaps(file_size, &orig_gaps);
    assert!(!bm.residual_spans.is_empty());

    let missing: u64 = orig_gaps.iter().map(|g| g.end - g.start).sum();
    assert_eq!(bm.completed_bytes(), file_size - missing);

    let roundtrip_gaps = bm.to_emule_gaps();
    assert_eq!(roundtrip_gaps, orig_gaps);

    // Completing the remaining missing intervals should collapse all residual spans to 0!
    let mut filled = bm;
    for g in &orig_gaps {
        filled.add_downloaded_range(g.start, g.end);
    }
    assert!(filled.residual_spans.is_empty());
    assert_eq!(filled.completed_bytes(), file_size);
    assert_eq!(filled.completed_block_count(), filled.block_count);
    assert_eq!(filled.chunk_state(0), RmdfChunkState::Unverified);
    assert_eq!(filled.chunk_state(1), RmdfChunkState::Unverified);
    assert_eq!(filled.chunk_state(2), RmdfChunkState::Unverified);
}

#[test]
fn test_rmdl_encode_decode_and_corruption_detection() {
    let mut bm = TransferBitmap::new(ED2K_CHUNK_SIZE * 3 + 123_456);
    bm.mark_chunk_verified(0);
    bm.mark_block_done(53);
    bm.add_downloaded_range(ED2K_CHUNK_SIZE * 2 + 100, ED2K_CHUNK_SIZE * 2 + 50_000);

    let snap = RmdlSnapshot {
        flags: 0,
        status: DownloadStatus::Downloading,
        priority: Priority::High,
        category: 2,
        file_size: bm.file_size,
        ed2k_md4: ed2k::md4_digest(b"rmdf-test-file"),
        created_at: 1_700_000_000,
        updated_at: 1_700_000_500,
        last_seen_complete: 1_700_000_400,
        transferred_bytes: 12_345_678,
        file_name: "Linux-Distro-2026.iso".to_string(),
        target_dir: "/tmp/incoming".to_string(),
        file_type: "Iso".to_string(),
        part_file_alias: Some("001.part".to_string()),
        aich_hash: Some("AICHROOT123456".to_string()),
        blake3_root: Some([0x5Au8; 32]),
        ed2k_part_hashes: vec![[1u8; 16], [2u8; 16], [3u8; 16], [4u8; 16]],
        blake3_chunk_hashes: vec![[9u8; 32]; 4],
        bitmap: bm,
        cached_peers: vec![CachedPeer {
            ip: Ipv4Addr::new(91, 208, 184, 143),
            port: 4662,
            flags: 1,
            last_seen: 1_700_000_450,
        }],
        raw_tags: vec![("origin".to_string(), "test".to_string())],
    };

    let bytes = encode_rmdl(&snap).expect("encode rmdl");
    let decoded = decode_rmdl(&bytes).expect("decode rmdl");
    assert_eq!(decoded.file_name, snap.file_name);
    assert_eq!(decoded.ed2k_md4, snap.ed2k_md4);
    assert_eq!(decoded.bitmap, snap.bitmap);
    assert_eq!(decoded.cached_peers, snap.cached_peers);
    assert_eq!(decoded.blake3_root, snap.blake3_root);
    assert_eq!(decoded.ed2k_part_hashes, snap.ed2k_part_hashes);

    // Flip 1 bit -> CRC32C must catch corruption immediately
    let mut corrupted = bytes.clone();
    corrupted[10] ^= 0x01;
    let err = decode_rmdl(&corrupted).unwrap_err();
    assert!(matches!(err, RmdfError::ChecksumMismatch(_, _, _)));
}

#[test]
fn test_atomic_save_and_stale_tmp_cleanup() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let snap = RmdlSnapshot {
        flags: 0,
        status: DownloadStatus::Waiting,
        priority: Priority::Normal,
        category: 0,
        file_size: 500_000,
        ed2k_md4: ed2k::md4_digest(b"atomic-save"),
        created_at: 100,
        updated_at: 100,
        last_seen_complete: 0,
        transferred_bytes: 0,
        file_name: "sample.bin".to_string(),
        target_dir: String::new(),
        file_type: "Any".to_string(),
        part_file_alias: None,
        aich_hash: None,
        blake3_root: None,
        ed2k_part_hashes: Vec::new(),
        blake3_chunk_hashes: Vec::new(),
        bitmap: TransferBitmap::new(500_000),
        cached_peers: Vec::new(),
        raw_tags: Vec::new(),
    };

    let rmdl_path = tmp.path().join(snap.rmdl_file_name());
    save_rmdl_atomic(&rmdl_path, &snap).expect("atomic save");
    // Simulate a stale .rmdl.tmp left behind after sudden power loss
    let stale_tmp = tmp.path().join("DEADBEEF.rmdl.tmp");
    std::fs::write(&stale_tmp, b"partial-junk").expect("write stale tmp");

    let (loaded, warnings) = load_rmdl_directory(tmp.path());
    assert!(warnings.is_empty(), "{warnings:?}");
    assert_eq!(loaded.len(), 1);
    assert_eq!(loaded[0].1.file_name, "sample.bin");
    assert!(!stale_tmp.exists(), "stale .rmdl.tmp should be cleaned up");
}

#[test]
fn test_part_store_write_verify_rescue_and_finalize() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let temp_dir = tmp.path().join("Temp");
    let incoming_dir = tmp.path().join("Incoming");

    // Create a 400 KiB payload (3 eD2K blocks inside 1 chunk)
    let payload: Vec<u8> = (0..(ED2K_BLOCK_SIZE as usize * 2 + 30_000))
        .map(|i| (i.wrapping_mul(31) & 0xFF) as u8)
        .collect();
    let (root_md4, part_hashes, file_size) =
        ed2k::compute_ed2k_hash_reader(Cursor::new(&payload)).expect("ed2k hash");

    let mut snap = RmdlSnapshot {
        flags: 0,
        status: DownloadStatus::Downloading,
        priority: Priority::Normal,
        category: 0,
        file_size,
        ed2k_md4: root_md4,
        created_at: 1000,
        updated_at: 1000,
        last_seen_complete: 0,
        transferred_bytes: 0,
        file_name: "verified_output.bin".to_string(),
        target_dir: incoming_dir.display().to_string(),
        file_type: "Any".to_string(),
        part_file_alias: None,
        aich_hash: None,
        blake3_root: None,
        ed2k_part_hashes: part_hashes,
        blake3_chunk_hashes: Vec::new(),
        bitmap: TransferBitmap::new(file_size),
        cached_peers: Vec::new(),
        raw_tags: Vec::new(),
    };

    let mut store = PartStore::open(&temp_dir, &snap).expect("open PartStore");
    // Write block 0 and flush durably
    store
        .write_block(0, &payload[..ED2K_BLOCK_SIZE as usize], &mut snap)
        .expect("write block 0");
    store.flush_durable(&mut snap).expect("flush durable");

    // Simulate power loss after writing blocks 1 & 2 to .rmpart WITHOUT saving .rmdl!
    let stale_snap = load_rmdl(store.rmdl_path()).expect("load older .rmdl");
    store
        .write_block(
            1,
            &payload[ED2K_BLOCK_SIZE as usize..(ED2K_BLOCK_SIZE as usize * 2)],
            &mut snap,
        )
        .expect("write block 1");
    store
        .write_block(2, &payload[(ED2K_BLOCK_SIZE as usize * 2)..], &mut snap)
        .expect("write block 2");
    store.flush_data_only().expect("flush data to .rmpart");

    // Re-open with stale_snap (bitmap thinks only block 0 exists) and run crash-tail rescue!
    let mut recovered_snap = stale_snap;
    assert_eq!(recovered_snap.bitmap.completed_block_count(), 1);
    let rescued = store
        .rescue_completed_chunks(&mut recovered_snap)
        .expect("rescue chunks");
    assert_eq!(rescued, 1);
    assert_eq!(recovered_snap.bitmap.chunk_state(0), RmdfChunkState::Verified);
    assert_eq!(recovered_snap.bitmap.completed_bytes(), file_size);

    // Finalize into IncomingDir
    let final_path = store
        .finalize(&mut recovered_snap, &incoming_dir)
        .expect("finalize");
    assert_eq!(final_path, incoming_dir.join("verified_output.bin"));
    assert_eq!(std::fs::read(&final_path).expect("read final"), payload);
    assert!(!temp_dir.join(recovered_snap.rmdl_file_name()).exists());
    assert!(!temp_dir.join(recovered_snap.rmpart_file_name()).exists());
}

#[test]
fn test_complete_bitmap_still_needs_a_multichunk_hashset() {
    let dir = tempfile::tempdir().unwrap();
    emule::generate_sample_emule_dir(dir.path()).unwrap();
    let imported = emule::import_emule_directory(dir.path(), 1);
    let mut snap = RmdlSnapshot::from_download_item(&imported.downloads[0], true);
    snap.file_size = crate::rmule::model::ED2K_CHUNK_SIZE + 1;
    snap.bitmap = TransferBitmap::new(snap.file_size);
    snap.bitmap.add_downloaded_range(0, snap.file_size);
    snap.ed2k_part_hashes.clear();
    assert!(snap.needs_ed2k_hashset());
    assert!(!snap.ready_for_verification());

    snap.ed2k_part_hashes = vec![[1; 16], [2; 16]];
    assert!(snap.ready_for_verification());
}

#[test]
fn test_emule_part_met_migration_to_native_rmdl() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let emule_dir = tmp.path().join("emule_old");
    let rmule_temp = tmp.path().join("rmule_temp");

    emule::generate_sample_emule_dir(&emule_dir).expect("gen sample emule");
    let imported = emule::import_emule_directory(&emule_dir, 1);
    assert_eq!(imported.downloads.len(), 3);

    for dl in &imported.downloads {
        let snap = RmdlSnapshot::from_download_item(dl, true);
        let dest = rmule_temp.join(snap.rmdl_file_name());
        save_rmdl_atomic(&dest, &snap).expect("save migrated rmdl");
    }

    let (reloaded, warnings) = load_rmdl_directory(&rmule_temp);
    assert!(warnings.is_empty(), "{warnings:?}");
    assert_eq!(reloaded.len(), 3);

    for (_, snap) in reloaded {
        let orig = imported
            .downloads
            .iter()
            .find(|d| d.file_hash == snap.ed2k_md4)
            .expect("matching migrated task");
        assert_eq!(snap.file_name, orig.file_name);
        assert_eq!(snap.file_size, orig.file_size);
        assert_eq!(snap.bitmap.completed_bytes(), orig.completed_bytes);
        assert_eq!(snap.bitmap.to_emule_gaps(), orig.gaps);
    }
}

#[test]
fn test_part_store_timed_and_chunk_durable_flush() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let temp_dir = tmp.path().join("temp");
    let data = vec![0x42u8; 400_000];
    let hash = ed2k::md4_digest(&data);
    let mut snap = RmdlSnapshot {
        flags: 0,
        status: DownloadStatus::Downloading,
        priority: Priority::Normal,
        category: 0,
        file_size: data.len() as u64,
        ed2k_md4: hash,
        created_at: 1000,
        updated_at: 1000,
        last_seen_complete: 0,
        transferred_bytes: 0,
        file_name: "timed_flush.bin".to_string(),
        target_dir: temp_dir.display().to_string(),
        file_type: "Any".to_string(),
        part_file_alias: None,
        aich_hash: None,
        blake3_root: None,
        ed2k_part_hashes: Vec::new(),
        blake3_chunk_hashes: Vec::new(),
        bitmap: TransferBitmap::new(data.len() as u64),
        cached_peers: Vec::new(),
        raw_tags: Vec::new(),
    };
    let mut store = PartStore::open(&temp_dir, &snap).expect("open store");
    store.set_durable_flush_interval(std::time::Duration::from_millis(40));

    // Not dirty -> no flush
    assert!(!store.maybe_flush_durable(&mut snap).expect("no-op flush"));

    // Write partial slice -> not yet elapsed 40ms -> deferred in memory
    store
        .write_slice(0, &data[..16_384], &mut snap)
        .expect("write slice");
    assert!(store.is_dirty());
    assert!(!store.maybe_flush_durable(&mut snap).expect("deferred flush"));

    // Wait past 40ms -> timed durable flush fires automatically
    std::thread::sleep(std::time::Duration::from_millis(55));
    assert!(store.maybe_flush_durable(&mut snap).expect("timed flush"));
    assert!(!store.is_dirty());
    assert!(store.rmdl_path().is_file());

    // Complete the entire single chunk -> chunk-boundary durable flush fires immediately even before 40ms
    store.set_durable_flush_interval(std::time::Duration::from_secs(60));
    store
        .write_slice(16_384, &data[16_384..], &mut snap)
        .expect("write remainder");
    assert!(store.maybe_flush_durable(&mut snap).expect("chunk-boundary flush"));
    assert!(!store.is_dirty());
}

#[test]
fn test_disk_space_guard_threshold() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let free = crate::rmule::storage::platform::available_disk_space_bytes(tmp.path())
        .expect("available disk space");
    assert!(free > 0);
    // 1 MiB threshold should pass on any normal volume
    assert!(crate::rmule::storage::platform::check_disk_space_guard(tmp.path(), 1).is_ok());
    // Absurdly huge threshold (1 billion MiB ~ 1 PiB) must trip the guard
    let err = crate::rmule::storage::platform::check_disk_space_guard(tmp.path(), 1_000_000_000)
        .expect_err("expected disk guard to trip");
    assert!(err.contains("Disk space protection active"));
}

#[test]
fn test_sanitize_file_name_windows_reserved_and_edge_cases() {
    use crate::rmule::storage::part_store::sanitize_file_name;

    assert_eq!(sanitize_file_name("CON"), "_CON");
    assert_eq!(sanitize_file_name("nul.txt"), "_nul.txt");
    assert_eq!(sanitize_file_name("COM1.bin"), "_COM1.bin");
    assert_eq!(sanitize_file_name("LPT9"), "_LPT9");
    assert_eq!(sanitize_file_name("report.pdf...  "), "report.pdf");
    assert_eq!(sanitize_file_name(".."), "rmule_download.bin");
    assert_eq!(sanitize_file_name("a/b\\c:d\x07.txt"), "a_b_c_d_.txt");

    let long_name = format!("{}.mkv", "测".repeat(100));
    let sanitized = sanitize_file_name(&long_name);
    assert!(sanitized.len() <= 255);
    assert!(sanitized.ends_with(".mkv"));
}

#[test]
fn test_finalize_preserves_existing_file_with_numeric_suffix() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let temp_dir = tmp.path().join("temp");
    let incoming_dir = tmp.path().join("incoming");
    std::fs::create_dir_all(&incoming_dir).expect("create incoming");

    // Pre-existing file with the same name must never be overwritten
    let existing = incoming_dir.join("movie.mkv");
    std::fs::write(&existing, b"original-user-file").expect("write existing");

    let make_snap = |payload: &[u8]| RmdlSnapshot {
        flags: 0,
        status: DownloadStatus::Downloading,
        priority: Priority::Normal,
        category: 0,
        file_size: payload.len() as u64,
        ed2k_md4: ed2k::md4_digest(payload),
        created_at: 1000,
        updated_at: 1000,
        last_seen_complete: 0,
        transferred_bytes: 0,
        file_name: "movie.mkv".to_string(),
        target_dir: temp_dir.display().to_string(),
        file_type: "Video".to_string(),
        part_file_alias: None,
        aich_hash: None,
        blake3_root: None,
        ed2k_part_hashes: Vec::new(),
        blake3_chunk_hashes: Vec::new(),
        bitmap: TransferBitmap::new(payload.len() as u64),
        cached_peers: Vec::new(),
        raw_tags: Vec::new(),
    };

    let payload1 = b"new-download-1";
    let mut snap1 = make_snap(payload1);
    let mut store1 = PartStore::open(&temp_dir, &snap1).expect("open store1");
    store1.write_slice(0, payload1, &mut snap1).expect("write1");
    let final1 = store1.finalize(&mut snap1, &incoming_dir).expect("finalize1");
    assert_eq!(final1, incoming_dir.join("movie(1).mkv"));
    assert_eq!(std::fs::read(&existing).unwrap(), b"original-user-file");
    assert_eq!(std::fs::read(&final1).unwrap(), payload1);

    let payload2 = b"new-download-2";
    let mut snap2 = make_snap(payload2);
    let mut store2 = PartStore::open(&temp_dir, &snap2).expect("open store2");
    store2.write_slice(0, payload2, &mut snap2).expect("write2");
    let final2 = store2.finalize(&mut snap2, &incoming_dir).expect("finalize2");
    assert_eq!(final2, incoming_dir.join("movie(2).mkv"));
    assert_eq!(std::fs::read(&final2).unwrap(), payload2);
}

#[test]
fn test_sha1_nist_vectors_and_aich_root_verification() {
    use crate::rmule::storage::part_store::{decode_base32_20, sha1_digest};

    // FIPS 180-4 SHA-1 standard test vectors
    assert_eq!(
        sha1_digest(b""),
        [
            0xda, 0x39, 0xa3, 0xee, 0x5e, 0x6b, 0x4b, 0x0d, 0x32, 0x55, 0xbf, 0xef, 0x95, 0x60,
            0x18, 0x90, 0xaf, 0xd8, 0x07, 0x09
        ]
    );
    assert_eq!(
        sha1_digest(b"abc"),
        [
            0xa9, 0x99, 0x3e, 0x36, 0x47, 0x06, 0x81, 0x6a, 0xba, 0x3e, 0x25, 0x71, 0x78, 0x50,
            0xc2, 0x6c, 0x9c, 0xd0, 0xd8, 0x9d
        ]
    );

    // Base32 encode helper for verification
    let to_b32 = |bytes: &[u8; 20]| -> String {
        const ALPH: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
        let mut out = String::with_capacity(32);
        let mut acc: u32 = 0;
        let mut bits: u32 = 0;
        for &b in bytes {
            acc = (acc << 8) | u32::from(b);
            bits += 8;
            while bits >= 5 {
                bits -= 5;
                out.push(ALPH[((acc >> bits) & 0x1F) as usize] as char);
            }
        }
        out
    };

    // Multi-block file (2 blocks: 184,320 + 1,000 bytes)
    let tmp = tempfile::tempdir().expect("tempdir");
    let temp_dir = tmp.path().join("temp");
    let mut data = vec![0x33u8; 184_320];
    data.extend_from_slice(&vec![0x77u8; 1000]);

    let h_left = sha1_digest(&data[..184_320]);
    let h_right = sha1_digest(&data[184_320..]);
    let mut pair = [0u8; 40];
    pair[0..20].copy_from_slice(&h_left);
    pair[20..40].copy_from_slice(&h_right);
    let expected_root = sha1_digest(&pair);
    let expected_b32 = to_b32(&expected_root);
    assert_eq!(decode_base32_20(&expected_b32), Some(expected_root));

    let mut snap = RmdlSnapshot {
        flags: 0,
        status: DownloadStatus::Downloading,
        priority: Priority::Normal,
        category: 0,
        file_size: data.len() as u64,
        ed2k_md4: ed2k::md4_digest(&data),
        created_at: 1000,
        updated_at: 1000,
        last_seen_complete: 0,
        transferred_bytes: 0,
        file_name: "aich_test.bin".to_string(),
        target_dir: temp_dir.display().to_string(),
        file_type: "Any".to_string(),
        part_file_alias: None,
        aich_hash: Some(expected_b32),
        blake3_root: None,
        ed2k_part_hashes: Vec::new(),
        blake3_chunk_hashes: Vec::new(),
        bitmap: TransferBitmap::new(data.len() as u64),
        cached_peers: Vec::new(),
        raw_tags: Vec::new(),
    };
    let mut store = PartStore::open(&temp_dir, &snap).expect("open store");
    store.write_slice(0, &data, &mut snap).expect("write");
    assert_eq!(store.verify_aich_root(&snap).expect("verify ok"), Some(true));

    // Tamper with expected AICH hash -> mismatch detected
    snap.aich_hash = Some("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_string());
    assert_eq!(store.verify_aich_root(&snap).expect("verify mismatch"), Some(false));
}

#[test]
fn test_concurrent_save_rmdl_atomic_uses_unique_tmp_and_cleans_stale() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let dest = tmp.path().join("ABCDEF0123456789ABCDEF0123456789.rmdl");
    let stale_pid_tmp = tmp
        .path()
        .join("ABCDEF0123456789ABCDEF0123456789.rmdl.99999.42.tmp");
    std::fs::write(&stale_pid_tmp, b"partial-write").expect("write stale tmp");

    let snap = RmdlSnapshot {
        flags: 0,
        status: DownloadStatus::Downloading,
        priority: Priority::Normal,
        category: 0,
        file_size: 4096,
        ed2k_md4: [0xAB; 16],
        created_at: 1000,
        updated_at: 1000,
        last_seen_complete: 0,
        transferred_bytes: 1024,
        file_name: "concurrent.bin".to_string(),
        target_dir: tmp.path().display().to_string(),
        file_type: "Any".to_string(),
        part_file_alias: None,
        aich_hash: None,
        blake3_root: None,
        ed2k_part_hashes: Vec::new(),
        blake3_chunk_hashes: Vec::new(),
        bitmap: TransferBitmap::new(4096),
        cached_peers: Vec::new(),
        raw_tags: Vec::new(),
    };

    let mut handles = Vec::new();
    for _ in 0..4 {
        let p = dest.clone();
        let s = snap.clone();
        handles.push(std::thread::spawn(move || {
            for _ in 0..8 {
                save_rmdl_atomic(&p, &s).expect("concurrent atomic save");
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }

    let (loaded, warnings) = load_rmdl_directory(tmp.path());
    assert!(warnings.is_empty(), "{warnings:?}");
    assert_eq!(loaded.len(), 1);
    assert!(!stale_pid_tmp.exists(), "stale .rmdl.<pid>.<seq>.tmp must be cleaned");
}

#[test]
fn test_part_store_coalesce_preserves_trailing_bytes_on_same_offset_shorter_write() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let temp_dir = tmp.path().join("temp");
    let mut expected = vec![0x11u8; 1000];
    expected[..200].fill(0x22);
    expected[300..500].fill(0x33);

    let mut snap = RmdlSnapshot {
        flags: 0,
        status: DownloadStatus::Downloading,
        priority: Priority::Normal,
        category: 0,
        file_size: 1000,
        ed2k_md4: ed2k::md4_digest(&expected),
        created_at: 1000,
        updated_at: 1000,
        last_seen_complete: 0,
        transferred_bytes: 0,
        file_name: "overlap.bin".to_string(),
        target_dir: temp_dir.display().to_string(),
        file_type: "Any".to_string(),
        part_file_alias: None,
        aich_hash: None,
        blake3_root: None,
        ed2k_part_hashes: Vec::new(),
        blake3_chunk_hashes: Vec::new(),
        bitmap: TransferBitmap::new(1000),
        cached_peers: Vec::new(),
        raw_tags: Vec::new(),
    };

    let mut store = PartStore::open(&temp_dir, &snap).expect("open store");
    // 1. Write 0..1000 buffered in memory
    store.write_slice(0, &vec![0x11u8; 1000], &mut snap).expect("write full");
    // 2. Shorter write at exact same offset 0..200 must NOT clobber 200..1000
    store.write_slice(0, &vec![0x22u8; 200], &mut snap).expect("write shorter same offset");
    // 3. Interior overlapping write 300..500 must preserve surrounding bytes
    store.write_slice(300, &vec![0x33u8; 200], &mut snap).expect("write interior");

    assert!(store.verify_chunk(0, &mut snap).expect("verify chunk"));
    let final_path = store
        .finalize(&mut snap, &tmp.path().join("incoming"))
        .expect("finalize");
    assert_eq!(std::fs::read(final_path).unwrap(), expected);
}

#[test]
fn test_part_store_retries_buffered_writes_after_io_failure() {
    let tmp = tempfile::tempdir().unwrap();
    let data = b"buffered part data";
    let mut snap = RmdlSnapshot {
        flags: 0,
        status: DownloadStatus::Downloading,
        priority: Priority::Normal,
        category: 0,
        file_size: data.len() as u64,
        ed2k_md4: ed2k::md4_digest(data),
        created_at: 0,
        updated_at: 0,
        last_seen_complete: 0,
        transferred_bytes: 0,
        file_name: "retry.bin".into(),
        target_dir: String::new(),
        file_type: "Any".into(),
        part_file_alias: None,
        aich_hash: None,
        blake3_root: None,
        ed2k_part_hashes: Vec::new(),
        blake3_chunk_hashes: Vec::new(),
        bitmap: TransferBitmap::new(data.len() as u64),
        cached_peers: Vec::new(),
        raw_tags: Vec::new(),
    };
    let mut store = PartStore::open(tmp.path(), &snap).unwrap();
    store.flush_durable(&mut snap).unwrap();
    store.replace_file_for_test(std::fs::File::open(store.part_path()).unwrap());
    store.write_slice(0, data, &mut snap).unwrap();
    assert!(store.flush_durable(&mut snap).is_err());
    assert_eq!(load_rmdl(store.rmdl_path()).unwrap().bitmap.completed_bytes(), 0);

    let writable = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(store.part_path())
        .unwrap();
    store.replace_file_for_test(writable);
    store.flush_durable(&mut snap).unwrap();
    assert_eq!(std::fs::read(store.part_path()).unwrap(), data);
    assert_eq!(load_rmdl(store.rmdl_path()).unwrap().bitmap.completed_bytes(), data.len() as u64);
}

#[test]
fn test_part_store_refuses_to_overwrite_verified_chunk() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let temp_dir = tmp.path().join("temp");
    let payload = vec![0x55u8; 2048];
    let mut snap = RmdlSnapshot {
        flags: 0,
        status: DownloadStatus::Downloading,
        priority: Priority::Normal,
        category: 0,
        file_size: payload.len() as u64,
        ed2k_md4: ed2k::md4_digest(&payload),
        created_at: 1000,
        updated_at: 1000,
        last_seen_complete: 0,
        transferred_bytes: 0,
        file_name: "verified_guard.bin".to_string(),
        target_dir: temp_dir.display().to_string(),
        file_type: "Any".to_string(),
        part_file_alias: None,
        aich_hash: None,
        blake3_root: None,
        ed2k_part_hashes: Vec::new(),
        blake3_chunk_hashes: Vec::new(),
        bitmap: TransferBitmap::new(payload.len() as u64),
        cached_peers: Vec::new(),
        raw_tags: Vec::new(),
    };
    let mut store = PartStore::open(&temp_dir, &snap).expect("open store");
    store.write_slice(0, &payload, &mut snap).expect("write");
    assert!(store.verify_chunk(0, &mut snap).expect("verify"));

    // Subsequent write into the verified chunk must be rejected
    let err = store.write_slice(0, &[0xFF; 16], &mut snap);
    assert!(err.is_err(), "overwriting a verified chunk must fail");
}

#[test]
fn test_verify_chunk_exact_9728000_byte_file() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let temp_dir = tmp.path().join("temp");
    let data = vec![0xA5u8; crate::rmule::model::ED2K_CHUNK_SIZE as usize];
    let (root_hash, _part_hashes, size) =
        ed2k::compute_ed2k_hash_reader(std::io::Cursor::new(&data)).expect("ed2k hash");
    assert_eq!(size, 9_728_000);

    // Even without ed2k_part_hashes populated, exact 9,728,000-byte file must verify via root = MD4(chunk_0 || MD4(""))
    let mut snap = RmdlSnapshot {
        flags: 0,
        status: DownloadStatus::Downloading,
        priority: Priority::Normal,
        category: 0,
        file_size: size,
        ed2k_md4: root_hash,
        created_at: 1000,
        updated_at: 1000,
        last_seen_complete: 0,
        transferred_bytes: 0,
        file_name: "exact_chunk.bin".to_string(),
        target_dir: temp_dir.display().to_string(),
        file_type: "Any".to_string(),
        part_file_alias: None,
        aich_hash: None,
        blake3_root: None,
        ed2k_part_hashes: Vec::new(),
        blake3_chunk_hashes: Vec::new(),
        bitmap: TransferBitmap::new(size),
        cached_peers: Vec::new(),
        raw_tags: Vec::new(),
    };
    let mut store = PartStore::open(&temp_dir, &snap).expect("open store");
    store.write_slice(0, &data, &mut snap).expect("write");
    assert!(
        store.verify_chunk(0, &mut snap).expect("verify exact chunk"),
        "exact 9,728,000-byte file must pass MD4 verification"
    );
}

#[test]
fn test_rmdl_rejects_oversized_geometry_before_alloc() {
    // Craft a valid-CRC header+footer with malicious file_size = u64::MAX and block_size = 1
    let mut buf = vec![0u8; 68];
    buf[0x00..0x08].copy_from_slice(b"RMDL\x01\x02\r\n");
    buf[0x08..0x0A].copy_from_slice(&0x0102u16.to_le_bytes()); // version
    buf[0x0C..0x10].copy_from_slice(&1u32.to_le_bytes()); // chunk_size = 1
    buf[0x10..0x14].copy_from_slice(&1u32.to_le_bytes()); // block_size = 1
    buf[0x18..0x20].copy_from_slice(&u64::MAX.to_le_bytes()); // file_size
    let hcrc = crate::rmule::storage::crc32c::crc32c(&buf[0x00..0x3C]);
    buf[0x3C..0x40].copy_from_slice(&hcrc.to_le_bytes());
    let fcrc = crate::rmule::storage::crc32c::crc32c(&buf[0x00..0x40]);
    buf[0x40..0x44].copy_from_slice(&fcrc.to_le_bytes());

    let err = decode_rmdl(&buf).expect_err("must reject malicious geometry without OOM");
    assert!(format!("{err}").contains("geometry"), "unexpected err: {err}");
}

#[test]
fn test_rmdl_checks_directory_arithmetic_before_native_width_conversion() {
    let mut bytes = [0u8; 92];
    bytes[..8].copy_from_slice(b"RMDL\x01\x02\r\n");
    bytes[8..10].copy_from_slice(&0x0102u16.to_le_bytes());
    bytes[64..66].copy_from_slice(&0xFFFFu16.to_le_bytes());
    let update_checksums = |bytes: &mut [u8]| {
        let header_crc = crc32c(&bytes[..60]);
        bytes[60..64].copy_from_slice(&header_crc.to_le_bytes());
        let footer_crc = crc32c(&bytes[..88]);
        bytes[88..].copy_from_slice(&footer_crc.to_le_bytes());
    };

    bytes[56..60].copy_from_slice(&(1u32 << 29).to_le_bytes());
    update_checksums(&mut bytes);
    assert!(matches!(decode_rmdl(&bytes), Err(RmdfError::Corrupted(msg)) if msg.contains("directory")));

    bytes[56..60].copy_from_slice(&1u32.to_le_bytes());
    bytes[72..80].copy_from_slice(&((1u64 << 32) + 88).to_le_bytes());
    update_checksums(&mut bytes);
    assert!(matches!(decode_rmdl(&bytes), Err(RmdfError::Corrupted(msg)) if msg.contains("out of bounds")));
}
