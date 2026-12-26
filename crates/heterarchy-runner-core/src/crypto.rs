//! Pure-Rust SHA-256, HMAC, unpadded URL-safe Base64, and canonical JSON hashing.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use serde_json::Value;

#[rustfmt::skip]
const SHA256_INIT: [u32; 8] = [
    0x6a09_e667, 0xbb67_ae85, 0x3c6e_f372, 0xa54f_f53a,
    0x510e_527f, 0x9b05_688c, 0x1f83_d9ab, 0x5be0_cd19,
];

#[rustfmt::skip]
const SHA256_K: [u32; 64] = [
    0x428a_2f98, 0x7137_4491, 0xb5c0_fbcf, 0xe9b5_dba5,
    0x3956_c25b, 0x59f1_11f1, 0x923f_82a4, 0xab1c_5ed5,
    0xd807_aa98, 0x1283_5b01, 0x2431_85be, 0x550c_7dc3,
    0x72be_5d74, 0x80de_b1fe, 0x9bdc_06a7, 0xc19b_f174,
    0xe49b_69c1, 0xefbe_4786, 0x0fc1_9dc6, 0x240c_a1cc,
    0x2de9_2c6f, 0x4a74_84aa, 0x5cb0_a9dc, 0x76f9_88da,
    0x983e_5152, 0xa831_c66d, 0xb003_27c8, 0xbf59_7fc7,
    0xc6e0_0bf3, 0xd5a7_9147, 0x06ca_6351, 0x1429_2967,
    0x27b7_0a85, 0x2e1b_2138, 0x4d2c_6dfc, 0x5338_0d13,
    0x650a_7354, 0x766a_0abb, 0x81c2_c92e, 0x9272_2c85,
    0xa2bf_e8a1, 0xa81a_664b, 0xc24b_8b70, 0xc76c_51a3,
    0xd192_e819, 0xd699_0624, 0xf40e_3585, 0x106a_a070,
    0x19a4_c116, 0x1e37_6c08, 0x2748_774c, 0x34b0_bcb5,
    0x391c_0cb3, 0x4ed8_aa4a, 0x5b9c_ca4f, 0x682e_6ff3,
    0x748f_82ee, 0x78a5_636f, 0x84c8_7814, 0x8cc7_0208,
    0x90be_fffa, 0xa450_6ceb, 0xbef9_a3f7, 0xc671_78f2,
];

const B64URL_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// Compute a FIPS 180-4 SHA-256 digest in pure Rust.
fn sha256(data: &[u8]) -> [u8; 32] {
    let mut state = SHA256_INIT;
    let (blocks, rest) = data.as_chunks::<64>();
    let mut tail = [0_u8; 128];
    tail[..rest.len()].copy_from_slice(rest);
    tail[rest.len()] = 0x80;
    let tail_len = if rest.len() < 56 { 64 } else { 128 };
    tail[tail_len - 8..tail_len].copy_from_slice(&(data.len() as u64 * 8).to_be_bytes());
    for block in blocks.iter().chain(tail[..tail_len].as_chunks::<64>().0) {
        compress_sha256_block(&mut state, block);
    }

    let mut out = [0_u8; 32];
    for (slot, word) in out.as_chunks_mut::<4>().0.iter_mut().zip(state) {
        *slot = word.to_be_bytes();
    }
    out
}

fn compress_sha256_block(state: &mut [u32; 8], block: &[u8; 64]) {
    let mut schedule = [0_u32; 64];
    for (slot, word) in schedule.iter_mut().zip(block.as_chunks::<4>().0) {
        *slot = u32::from_be_bytes(*word);
    }
    for idx in 16..64 {
        let prev15 = schedule[idx - 15];
        let prev2 = schedule[idx - 2];
        let s0 = prev15.rotate_right(7) ^ prev15.rotate_right(18) ^ (prev15 >> 3);
        let s1 = prev2.rotate_right(17) ^ prev2.rotate_right(19) ^ (prev2 >> 10);
        schedule[idx] = schedule[idx - 16]
            .wrapping_add(s0)
            .wrapping_add(schedule[idx - 7])
            .wrapping_add(s1);
    }

    let mut regs = *state;
    for (constant, word) in SHA256_K.into_iter().zip(schedule) {
        let [reg_a, reg_b, reg_c, reg_d, reg_e, reg_f, reg_g, reg_h] = regs;
        let s1 = reg_e.rotate_right(6) ^ reg_e.rotate_right(11) ^ reg_e.rotate_right(25);
        let choice = (reg_e & reg_f) ^ (!reg_e & reg_g);
        let temp1 = reg_h
            .wrapping_add(s1)
            .wrapping_add(choice)
            .wrapping_add(constant)
            .wrapping_add(word);
        let s0 = reg_a.rotate_right(2) ^ reg_a.rotate_right(13) ^ reg_a.rotate_right(22);
        let majority = (reg_a & reg_b) ^ (reg_a & reg_c) ^ (reg_b & reg_c);
        regs = [
            temp1.wrapping_add(s0).wrapping_add(majority),
            reg_a,
            reg_b,
            reg_c,
            reg_d.wrapping_add(temp1),
            reg_e,
            reg_f,
            reg_g,
        ];
    }
    for (acc, delta) in state.iter_mut().zip(regs) {
        *acc = acc.wrapping_add(delta);
    }
}

/// Compute lowercase hex-encoded SHA-256 digest of `data`.
#[must_use]
pub fn sha256_hex(data: &[u8]) -> String {
    encode_hex_lower(&sha256(data))
}

fn encode_hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

/// Compute RFC 2104 HMAC-SHA256 over `data` using `key`.
#[must_use]
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut normalized_key = [0_u8; 64];
    if key.len() > 64 {
        let hashed = sha256(key);
        normalized_key[..32].copy_from_slice(&hashed);
    } else {
        normalized_key[..key.len()].copy_from_slice(key);
    }

    let mut inner = Vec::with_capacity(64 + data.len());
    inner.extend(normalized_key.map(|byte| byte ^ 0x36));
    inner.extend_from_slice(data);

    let mut outer = [0_u8; 64 + 32];
    outer[..64].copy_from_slice(&normalized_key.map(|byte| byte ^ 0x5c));
    outer[64..].copy_from_slice(&sha256(&inner));
    sha256(&outer)
}

/// Constant-time slice equality check.
#[must_use]
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    let mut diff = a.len() ^ b.len();
    for (idx, &byte_a) in a.iter().enumerate() {
        let byte_b = b.get(idx).copied().unwrap_or(0);
        diff |= usize::from(byte_a ^ byte_b);
    }
    diff == 0
}

/// Encode bytes using unpadded URL-safe Base64 (RFC 4648 section 5).
#[must_use]
pub fn base64url_encode_nopad(input: &[u8]) -> String {
    let mut out = String::with_capacity((input.len() * 4).div_ceil(3));
    for chunk in input.chunks(3) {
        let mut group = [0_u8; 4];
        group[1..=chunk.len()].copy_from_slice(chunk);
        let combined = u32::from_be_bytes(group);
        for shift in [18, 12, 6, 0].into_iter().take(chunk.len() + 1) {
            out.push(char::from(
                B64URL_ALPHABET[((combined >> shift) & 0x3f) as usize],
            ));
        }
    }
    out
}

/// Decode unpadded URL-safe Base64 bytes (RFC 4648 section 5).
#[must_use]
pub fn base64url_decode_nopad(input: &str) -> Option<Vec<u8>> {
    let bytes = input.as_bytes();
    if bytes.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity((bytes.len() * 3) / 4);
    for chunk in bytes.chunks(4) {
        let v0 = decode_b64url_char(chunk[0])?;
        let v1 = decode_b64url_char(chunk[1])?;
        out.push((v0 << 2) | (v1 >> 4));
        if let Some(&c2) = chunk.get(2) {
            let v2 = decode_b64url_char(c2)?;
            out.push((v1 << 4) | (v2 >> 2));
            if let Some(&c3) = chunk.get(3) {
                let v3 = decode_b64url_char(c3)?;
                out.push((v2 << 6) | v3);
            }
        }
    }
    Some(out)
}

const fn decode_b64url_char(byte: u8) -> Option<u8> {
    match byte {
        b'A'..=b'Z' => Some(byte - b'A'),
        b'a'..=b'z' => Some(byte - b'a' + 26),
        b'0'..=b'9' => Some(byte - b'0' + 52),
        b'-' => Some(62),
        b'_' => Some(63),
        _ => None,
    }
}

/// Serialize JSON canonically with object keys sorted recursively at every level, whatever map
/// type `serde_json` was built with: tool schema pins hash these bytes.
#[must_use]
pub fn canonical_json_bytes(value: &Value) -> Vec<u8> {
    let mut out = Vec::with_capacity(128);
    write_canonical_json(value, &mut out);
    out
}

fn write_canonical_json(value: &Value, out: &mut Vec<u8>) {
    match value {
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {
            let _ = serde_json::to_writer(&mut *out, value);
        }
        Value::Array(items) => {
            out.push(b'[');
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(b',');
                }
                write_canonical_json(item, out);
            }
            out.push(b']');
        }
        Value::Object(map) => {
            let sorted: BTreeMap<&str, &Value> = map.iter().map(|(k, v)| (k.as_str(), v)).collect();
            out.push(b'{');
            for (idx, (key, val)) in sorted.iter().enumerate() {
                if idx > 0 {
                    out.push(b',');
                }
                let _ = serde_json::to_writer(&mut *out, key);
                out.push(b':');
                write_canonical_json(val, out);
            }
            out.push(b'}');
        }
    }
}

/// Compute lowercase SHA-256 hex digest over canonical JSON encoding of `value`.
#[must_use]
pub fn sha256_canonical_json_hex(value: &Value) -> String {
    sha256_hex(&canonical_json_bytes(value))
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn hashes_and_encodings_match_published_vectors() {
        // FIPS 180-2 appendix B.1 and B.2 (padding within one block and across two).
        for (input, digest) in [
            (
                "abc",
                "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            ),
            (
                "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
                "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
            ),
        ] {
            assert_eq!(sha256_hex(input.as_bytes()), digest);
        }
        // RFC 4231 test case 2.
        assert_eq!(
            encode_hex_lower(&hmac_sha256(b"Jefe", b"what do ya want for nothing?")),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
        // RFC 4648 section 10, plus the two URL-safe characters.
        for (bytes, encoded) in [
            (&b"f"[..], "Zg"),
            (b"fo", "Zm8"),
            (b"foo", "Zm9v"),
            (b"\xfb\xff", "-_8"),
        ] {
            assert_eq!(base64url_encode_nopad(bytes), encoded);
            assert_eq!(base64url_decode_nopad(encoded).as_deref(), Some(bytes));
        }
        assert!(base64url_decode_nopad("Zm9vY").is_none());
        assert!(base64url_decode_nopad("Zg==").is_none());
    }

    #[test]
    fn canonical_json_hash_ignores_key_order() {
        let a = json!({"type": "object", "properties": {"b": 2, "a": 1}, "required": ["a"]});
        let b = json!({"required": ["a"], "type": "object", "properties": {"a": 1, "b": 2}});
        assert_eq!(sha256_canonical_json_hex(&a), sha256_canonical_json_hex(&b));
    }
}
