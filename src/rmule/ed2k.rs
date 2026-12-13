use crate::rmule::model::{ED2K_CHUNK_SIZE, decode_hex_16, encode_hex_upper};
use std::fs::File;
use std::io::{self, Read};
use std::net::Ipv4Addr;
use std::path::Path;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Ed2kLink {
    File {
        name: String,
        size: u64,
        hash: [u8; 16],
        aich_hash: Option<String>,
        part_hashes: Vec<[u8; 16]>,
        sources: Vec<(Ipv4Addr, u16)>,
    },
    Server {
        ip: String,
        port: u16,
    },
    ServerList {
        url: String,
    },
    NodesList {
        url: String,
    },
}

/// Parses an `ed2k://|...|/` link (file, server, serverlist, nodeslist).
pub fn parse_ed2k_link(raw: &str) -> Option<Ed2kLink> {
    let trimmed = raw.trim();
    let rest = trimmed
        .strip_prefix("ed2k://")
        .or_else(|| trimmed.strip_prefix("ED2K://"))?;
    let parts: Vec<&str> = rest.split('|').collect();
    if parts.len() < 4 {
        return None;
    }

    match parts[1].to_ascii_lowercase().as_str() {
        "file" => {
            if parts.len() < 5 {
                return None;
            }
            let name = urlencoding::decode(parts[2])
                .map(|c| c.into_owned())
                .unwrap_or_else(|_| parts[2].to_string());
            let size: u64 = parts[3].parse().ok()?;
            let hash = decode_hex_16(parts[4])?;

            let mut aich_hash = None;
            let mut part_hashes = Vec::new();
            let mut sources = Vec::new();

            for &opt in &parts[5..] {
                if opt.is_empty() || opt == "/" {
                    continue;
                }
                if let Some(h) = opt.strip_prefix("h=").or_else(|| opt.strip_prefix("H=")) {
                    aich_hash = Some(h.to_string());
                } else if let Some(p) = opt.strip_prefix("p=").or_else(|| opt.strip_prefix("P=")) {
                    for chunk_hex in p.split(':') {
                        if let Some(ch) = decode_hex_16(chunk_hex) {
                            part_hashes.push(ch);
                        }
                    }
                } else if let Some(src_list) = opt.strip_prefix("sources,") {
                    for entry in src_list.split(',') {
                        if let Some((ip_s, port_s)) = entry.split_once(':')
                            && let (Ok(ip), Ok(port)) =
                                (ip_s.parse::<Ipv4Addr>(), port_s.parse::<u16>())
                        {
                            sources.push((ip, port));
                        }
                    }
                }
            }

            Some(Ed2kLink::File {
                name,
                size,
                hash,
                aich_hash,
                part_hashes,
                sources,
            })
        }
        "server" => {
            let ip = parts[2].to_string();
            let port: u16 = parts[3].parse().ok()?;
            Some(Ed2kLink::Server { ip, port })
        }
        "serverlist" => Some(Ed2kLink::ServerList {
            url: parts[2].to_string(),
        }),
        "nodeslist" => Some(Ed2kLink::NodesList {
            url: parts[2].to_string(),
        }),
        _ => None,
    }
}

pub fn parse_ed2k_links_from_text(text: &str) -> Vec<Ed2kLink> {
    let mut results = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some(link) = parse_ed2k_link(trimmed) {
            results.push(link);
        }
    }
    results
}

pub fn format_file_link(
    name: &str,
    size: u64,
    hash: &[u8; 16],
    aich_hash: Option<&str>,
) -> String {
    let encoded_name = urlencoding::encode(name);
    let hash_hex = encode_hex_upper(hash);
    if let Some(aich) = aich_hash
        && !aich.is_empty()
    {
        format!("ed2k://|file|{encoded_name}|{size}|{hash_hex}|h={aich}|/")
    } else {
        format!("ed2k://|file|{encoded_name}|{size}|{hash_hex}|/")
    }
}

/// Pure-Rust RFC 1320 MD4 implementation used by rMule for eD2K file & chunk hashing.
pub struct Md4 {
    state: [u32; 4],
    count: u64,
    buffer: [u8; 64],
    buf_len: usize,
}

impl Md4 {
    pub fn new() -> Self {
        Self {
            state: [0x6745_2301, 0xEFCD_AB89, 0x98BA_DCFE, 0x1032_5476],
            count: 0,
            buffer: [0u8; 64],
            buf_len: 0,
        }
    }

    pub fn update(&mut self, mut input: &[u8]) {
        self.count += input.len() as u64;
        if self.buf_len > 0 {
            let take = (64 - self.buf_len).min(input.len());
            self.buffer[self.buf_len..self.buf_len + take].copy_from_slice(&input[..take]);
            self.buf_len += take;
            input = &input[take..];
            if self.buf_len == 64 {
                let block = self.buffer;
                self.transform(&block);
                self.buf_len = 0;
            }
        }
        while input.len() >= 64 {
            let mut block = [0u8; 64];
            block.copy_from_slice(&input[..64]);
            self.transform(&block);
            input = &input[64..];
        }
        if !input.is_empty() {
            self.buffer[..input.len()].copy_from_slice(input);
            self.buf_len = input.len();
        }
    }

    pub fn finalize(mut self) -> [u8; 16] {
        let bit_len = self.count.wrapping_mul(8);
        let mut pad = [0u8; 72];
        pad[0] = 0x80;
        let pad_len = if self.buf_len < 56 {
            56 - self.buf_len
        } else {
            120 - self.buf_len
        };
        self.update(&pad[..pad_len]);
        self.update(&bit_len.to_le_bytes());

        let mut out = [0u8; 16];
        for (i, &w) in self.state.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&w.to_le_bytes());
        }
        out
    }

    fn transform(&mut self, block: &[u8; 64]) {
        let mut x = [0u32; 16];
        for (word, chunk) in x.iter_mut().zip(block.as_chunks::<4>().0) {
            *word = u32::from_le_bytes(*chunk);
        }

        let [mut a, mut b, mut c, mut d] = self.state;

        #[inline]
        fn f(x: u32, y: u32, z: u32) -> u32 {
            (x & y) | (!x & z)
        }
        #[inline]
        fn g(x: u32, y: u32, z: u32) -> u32 {
            (x & y) | (x & z) | (y & z)
        }
        #[inline]
        fn h(x: u32, y: u32, z: u32) -> u32 {
            x ^ y ^ z
        }
        #[inline]
        fn r1(a: u32, b: u32, c: u32, d: u32, xk: u32, s: u32) -> u32 {
            a.wrapping_add(f(b, c, d)).wrapping_add(xk).rotate_left(s)
        }
        #[inline]
        fn r2(a: u32, b: u32, c: u32, d: u32, xk: u32, s: u32) -> u32 {
            a.wrapping_add(g(b, c, d))
                .wrapping_add(xk)
                .wrapping_add(0x5A82_7999)
                .rotate_left(s)
        }
        #[inline]
        fn r3(a: u32, b: u32, c: u32, d: u32, xk: u32, s: u32) -> u32 {
            a.wrapping_add(h(b, c, d))
                .wrapping_add(xk)
                .wrapping_add(0x6ED9_EBA1)
                .rotate_left(s)
        }

        a = r1(a, b, c, d, x[0], 3);
        d = r1(d, a, b, c, x[1], 7);
        c = r1(c, d, a, b, x[2], 11);
        b = r1(b, c, d, a, x[3], 19);
        a = r1(a, b, c, d, x[4], 3);
        d = r1(d, a, b, c, x[5], 7);
        c = r1(c, d, a, b, x[6], 11);
        b = r1(b, c, d, a, x[7], 19);
        a = r1(a, b, c, d, x[8], 3);
        d = r1(d, a, b, c, x[9], 7);
        c = r1(c, d, a, b, x[10], 11);
        b = r1(b, c, d, a, x[11], 19);
        a = r1(a, b, c, d, x[12], 3);
        d = r1(d, a, b, c, x[13], 7);
        c = r1(c, d, a, b, x[14], 11);
        b = r1(b, c, d, a, x[15], 19);

        a = r2(a, b, c, d, x[0], 3);
        d = r2(d, a, b, c, x[4], 5);
        c = r2(c, d, a, b, x[8], 9);
        b = r2(b, c, d, a, x[12], 13);
        a = r2(a, b, c, d, x[1], 3);
        d = r2(d, a, b, c, x[5], 5);
        c = r2(c, d, a, b, x[9], 9);
        b = r2(b, c, d, a, x[13], 13);
        a = r2(a, b, c, d, x[2], 3);
        d = r2(d, a, b, c, x[6], 5);
        c = r2(c, d, a, b, x[10], 9);
        b = r2(b, c, d, a, x[14], 13);
        a = r2(a, b, c, d, x[3], 3);
        d = r2(d, a, b, c, x[7], 5);
        c = r2(c, d, a, b, x[11], 9);
        b = r2(b, c, d, a, x[15], 13);

        a = r3(a, b, c, d, x[0], 3);
        d = r3(d, a, b, c, x[8], 9);
        c = r3(c, d, a, b, x[4], 11);
        b = r3(b, c, d, a, x[12], 15);
        a = r3(a, b, c, d, x[2], 3);
        d = r3(d, a, b, c, x[10], 9);
        c = r3(c, d, a, b, x[6], 11);
        b = r3(b, c, d, a, x[14], 15);
        a = r3(a, b, c, d, x[1], 3);
        d = r3(d, a, b, c, x[9], 9);
        c = r3(c, d, a, b, x[5], 11);
        b = r3(b, c, d, a, x[13], 15);
        a = r3(a, b, c, d, x[3], 3);
        d = r3(d, a, b, c, x[11], 9);
        c = r3(c, d, a, b, x[7], 11);
        b = r3(b, c, d, a, x[15], 15);

        self.state[0] = self.state[0].wrapping_add(a);
        self.state[1] = self.state[1].wrapping_add(b);
        self.state[2] = self.state[2].wrapping_add(c);
        self.state[3] = self.state[3].wrapping_add(d);
    }
}

impl Default for Md4 {
    fn default() -> Self {
        Self::new()
    }
}

pub fn md4_digest(data: &[u8]) -> [u8; 16] {
    let mut h = Md4::new();
    h.update(data);
    h.finalize()
}

/// Computes the standard eD2K root hash and 9.28 MiB part hashes for a byte stream.
pub fn compute_ed2k_hash_reader<R: Read>(mut reader: R) -> io::Result<([u8; 16], Vec<[u8; 16]>, u64)> {
    let mut part_hashes: Vec<[u8; 16]> = Vec::new();
    let mut buf = vec![0u8; 64 * 1024];
    let mut total_size = 0u64;
    let mut chunk_remaining = ED2K_CHUNK_SIZE;
    let mut hasher = Md4::new();
    let mut chunk_has_data = false;

    loop {
        let to_read = (chunk_remaining as usize).min(buf.len());
        let n = reader.read(&mut buf[..to_read])?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total_size += n as u64;
        chunk_remaining -= n as u64;
        chunk_has_data = true;

        if chunk_remaining == 0 {
            part_hashes.push(hasher.finalize());
            hasher = Md4::new();
            chunk_remaining = ED2K_CHUNK_SIZE;
            chunk_has_data = false;
        }
    }

    if total_size == 0 {
        return Ok((md4_digest(&[]), Vec::new(), 0));
    }

    if chunk_has_data {
        part_hashes.push(hasher.finalize());
    } else if total_size.is_multiple_of(ED2K_CHUNK_SIZE) {
        part_hashes.push(md4_digest(&[]));
    }

    if part_hashes.len() == 1 {
        Ok((part_hashes[0], Vec::new(), total_size))
    } else {
        let mut root_hasher = Md4::new();
        for ph in &part_hashes {
            root_hasher.update(ph);
        }
        Ok((root_hasher.finalize(), part_hashes, total_size))
    }
}

pub fn compute_ed2k_hash_file(path: &Path) -> io::Result<([u8; 16], Vec<[u8; 16]>, u64)> {
    let file = File::open(path)?;
    compute_ed2k_hash_reader(file)
}

/// Verifies that a peer-supplied or loaded eD2K part hashset matches `expected_root`
/// for a file of `file_size` bytes.
///
/// Handles both standard multi-chunk files (`chunk_count` hashes) and exact multiples of
/// `ED2K_CHUNK_SIZE` (which include a trailing `MD4("")` hash in the root computation).
pub fn verify_ed2k_hashset(
    file_size: u64,
    expected_root: &[u8; 16],
    part_hashes: &[[u8; 16]],
) -> bool {
    if file_size == 0 {
        return *expected_root == md4_digest(&[]);
    }
    if file_size < ED2K_CHUNK_SIZE {
        return part_hashes.is_empty() || (part_hashes.len() == 1 && part_hashes[0] == *expected_root);
    }
    let chunk_count = file_size.div_ceil(ED2K_CHUNK_SIZE) as usize;
    let exact_multiple = file_size.is_multiple_of(ED2K_CHUNK_SIZE);

    let mut root_hasher = Md4::new();
    if exact_multiple {
        if part_hashes.len() == chunk_count + 1 {
            if part_hashes[chunk_count] != md4_digest(&[]) {
                return false;
            }
            for ph in part_hashes {
                root_hasher.update(ph);
            }
        } else if part_hashes.len() == chunk_count {
            for ph in part_hashes {
                root_hasher.update(ph);
            }
            root_hasher.update(&md4_digest(&[]));
        } else {
            return false;
        }
    } else {
        if part_hashes.len() != chunk_count {
            return false;
        }
        for ph in part_hashes {
            root_hasher.update(ph);
        }
    }
    root_hasher.finalize() == *expected_root
}

#[cfg(test)]
mod hashset_tests {
    use super::*;

    #[test]
    fn test_verify_ed2k_hashset_accepts_valid_and_rejects_forged_or_short() {
        // 2-chunk file (9,728,000 + 100 bytes)
        let data = vec![0x42u8; ED2K_CHUNK_SIZE as usize + 100];
        let (root, parts, size) =
            compute_ed2k_hash_reader(std::io::Cursor::new(&data)).expect("hash");
        assert_eq!(parts.len(), 2);
        assert!(verify_ed2k_hashset(size, &root, &parts));

        // Empty or truncated hashset must be rejected
        assert!(!verify_ed2k_hashset(size, &root, &[]));
        assert!(!verify_ed2k_hashset(size, &root, &parts[..1]));

        // Forged part hash must be rejected
        let mut forged = parts.clone();
        forged[0][0] ^= 0xFF;
        assert!(!verify_ed2k_hashset(size, &root, &forged));

        // Exact 9,728,000-byte file accepts both [h0, MD4("")] and [h0]
        let exact = vec![0x77u8; ED2K_CHUNK_SIZE as usize];
        let (exact_root, exact_parts, exact_size) =
            compute_ed2k_hash_reader(std::io::Cursor::new(&exact)).expect("exact hash");
        assert_eq!(exact_parts.len(), 2);
        assert!(verify_ed2k_hashset(exact_size, &exact_root, &exact_parts));
        assert!(verify_ed2k_hashset(exact_size, &exact_root, &exact_parts[..1]));
        assert!(!verify_ed2k_hashset(exact_size, &exact_root, &[]));
    }
}
