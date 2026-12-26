//! Pure-Rust cryptographic primitives, canonical JSON schema hashing, tool verb
//! classification, role confinement, and gateway admin MCP blocklist helpers.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use serde_json::Value;

const SHA256_INIT: [u32; 8] = [
    0x6a09_e667,
    0xbb67_ae85,
    0x3c6e_f372,
    0xa54f_f53a,
    0x510e_527f,
    0x9b05_688c,
    0x1f83_d9ab,
    0x5be0_cd19,
];

const SHA256_K: [u32; 64] = [
    0x428a_2f98,
    0x7137_4491,
    0xb5c0_fbcf,
    0xe9b5_dba5,
    0x3956_c25b,
    0x59f1_11f1,
    0x923f_82a4,
    0xab1c_5ed5,
    0xd807_aa98,
    0x1283_5b01,
    0x2431_85be,
    0x550c_7dc3,
    0x72be_5d74,
    0x80de_b1fe,
    0x9bdc_06a7,
    0xc19b_f174,
    0xe49b_69c1,
    0xefbe_4786,
    0x0fc1_9dc6,
    0x240c_a1cc,
    0x2de9_2c6f,
    0x4a74_84aa,
    0x5cb0_a9dc,
    0x76f9_88da,
    0x983e_5152,
    0xa831_c66d,
    0xb003_27c8,
    0xbf59_7fc7,
    0xc6e0_0bf3,
    0xd5a7_9147,
    0x06ca_6351,
    0x1429_2967,
    0x27b7_0a85,
    0x2e1b_2138,
    0x4d2c_6dfc,
    0x5338_0d13,
    0x650a_7354,
    0x766a_0abb,
    0x81c2_c92e,
    0x9272_2c85,
    0xa2bf_e8a1,
    0xa81a_664b,
    0xc24b_8b70,
    0xc76c_51a3,
    0xd192_e819,
    0xd699_0624,
    0xf40e_3585,
    0x106a_a070,
    0x19a4_c116,
    0x1e37_6c08,
    0x2748_774c,
    0x34b0_bcb5,
    0x391c_0cb3,
    0x4ed8_aa4a,
    0x5b9c_ca4f,
    0x682e_6ff3,
    0x748f_82ee,
    0x78a5_636f,
    0x84c8_7814,
    0x8cc7_0208,
    0x90be_fffa,
    0xa450_6ceb,
    0xbef9_a3f7,
    0xc671_78f2,
];

const B64URL_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

const UNAMBIGUOUS_MUTATING_TOKENS: [&str; 53] = [
    "write", "create", "add", "insert", "put", "patch", "update", "upsert", "edit", "modify",
    "delete", "del", "remove", "rm", "drop", "purge", "truncate", "destroy", "exec", "execute",
    "eval", "invoke", "trigger", "place", "submit", "cancel", "abort", "kill", "stop", "start",
    "resume", "pause", "allocate", "transfer", "withdraw", "deposit", "register", "approve",
    "reject", "revoke", "commit", "push", "merge", "deploy", "publish", "send", "emit", "notify",
    "freeze", "reset", "repair", "move", "rename",
];

const EXTRA_MUTATING_FS_OPS: [&str; 7] = [
    "mkdir", "chmod", "chown", "sync", "reindex", "compact", "retry",
];

const FIRST_POSITION_MUTATING_TOKENS: [&str; 5] = ["open", "close", "set", "run", "post"];

/// Compute a FIPS 180-4 SHA-256 digest in pure Rust.
#[must_use]
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut state = SHA256_INIT;
    let bit_len = (data.len() as u64).saturating_mul(8);

    let full_blocks = data.len() / 64;
    for block_idx in 0..full_blocks {
        let start = block_idx * 64;
        if let Some(block) = data.get(start..start + 64) {
            compress_sha256_block(&mut state, block);
        }
    }

    let rem = data.get(full_blocks * 64..).unwrap_or(&[]);
    let mut tail = [0_u8; 128];
    if let Some(dest) = tail.get_mut(..rem.len()) {
        dest.copy_from_slice(rem);
    }
    if let Some(marker) = tail.get_mut(rem.len()) {
        *marker = 0x80;
    }
    let total_tail_len = if rem.len() + 1 + 8 <= 64 { 64 } else { 128 };
    if let Some(len_slot) = tail.get_mut(total_tail_len - 8..total_tail_len) {
        len_slot.copy_from_slice(&bit_len.to_be_bytes());
    }
    if let Some(first_block) = tail.get(..64) {
        compress_sha256_block(&mut state, first_block);
    }
    if total_tail_len == 128
        && let Some(second_block) = tail.get(64..128)
    {
        compress_sha256_block(&mut state, second_block);
    }

    let mut out = [0_u8; 32];
    for (idx, word) in state.iter().enumerate() {
        let offset = idx * 4;
        if let Some(slice) = out.get_mut(offset..offset + 4) {
            slice.copy_from_slice(&word.to_be_bytes());
        }
    }
    out
}

fn compress_sha256_block(state: &mut [u32; 8], block: &[u8]) {
    let mut schedule = [0_u32; 64];
    let (word_chunks, _) = block.as_chunks::<4>();
    for (idx, chunk) in word_chunks.iter().take(16).enumerate() {
        if let Some(slot) = schedule.get_mut(idx) {
            *slot = u32::from_be_bytes(*chunk);
        }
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

    let [
        mut reg_a,
        mut reg_b,
        mut reg_c,
        mut reg_d,
        mut reg_e,
        mut reg_f,
        mut reg_g,
        mut reg_h,
    ] = *state;
    for idx in 0..64 {
        let s1 = reg_e.rotate_right(6) ^ reg_e.rotate_right(11) ^ reg_e.rotate_right(25);
        let ch = (reg_e & reg_f) ^ ((!reg_e) & reg_g);
        let temp1 = reg_h
            .wrapping_add(s1)
            .wrapping_add(ch)
            .wrapping_add(SHA256_K[idx])
            .wrapping_add(schedule[idx]);
        let s0 = reg_a.rotate_right(2) ^ reg_a.rotate_right(13) ^ reg_a.rotate_right(22);
        let maj = (reg_a & reg_b) ^ (reg_a & reg_c) ^ (reg_b & reg_c);
        let temp2 = s0.wrapping_add(maj);

        reg_h = reg_g;
        reg_g = reg_f;
        reg_f = reg_e;
        reg_e = reg_d.wrapping_add(temp1);
        reg_d = reg_c;
        reg_c = reg_b;
        reg_b = reg_a;
        reg_a = temp1.wrapping_add(temp2);
    }

    let deltas = [reg_a, reg_b, reg_c, reg_d, reg_e, reg_f, reg_g, reg_h];
    for (acc, delta) in state.iter_mut().zip(deltas) {
        *acc = acc.wrapping_add(delta);
    }
}

/// Compute lowercase hex-encoded SHA-256 digest of `data`.
#[must_use]
pub fn sha256_hex(data: &[u8]) -> String {
    encode_hex_lower(&sha256(data))
}

/// Encode bytes as lowercase ASCII hex.
#[must_use]
pub fn encode_hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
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

    let mut ipad = [0x36_u8; 64];
    let mut opad = [0x5c_u8; 64];
    for idx in 0..64 {
        ipad[idx] ^= normalized_key[idx];
        opad[idx] ^= normalized_key[idx];
    }

    let mut inner = Vec::with_capacity(64 + data.len());
    inner.extend_from_slice(&ipad);
    inner.extend_from_slice(data);
    let inner_hash = sha256(&inner);

    let mut outer = [0_u8; 64 + 32];
    outer[..64].copy_from_slice(&opad);
    outer[64..].copy_from_slice(&inner_hash);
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
        let b0 = u32::from(chunk[0]);
        let b1 = u32::from(chunk.get(1).copied().unwrap_or(0));
        let b2 = u32::from(chunk.get(2).copied().unwrap_or(0));
        let combined = (b0 << 16) | (b1 << 8) | b2;
        out.push(char::from(
            B64URL_ALPHABET[((combined >> 18) & 0x3f) as usize],
        ));
        out.push(char::from(
            B64URL_ALPHABET[((combined >> 12) & 0x3f) as usize],
        ));
        if chunk.len() >= 2 {
            out.push(char::from(
                B64URL_ALPHABET[((combined >> 6) & 0x3f) as usize],
            ));
        }
        if chunk.len() == 3 {
            out.push(char::from(B64URL_ALPHABET[(combined & 0x3f) as usize]));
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

/// Serialize JSON canonically with object keys sorted recursively at every level.
#[must_use]
pub fn canonical_json_bytes(value: &Value) -> Vec<u8> {
    let mut out = Vec::with_capacity(128);
    write_canonical_json(value, &mut out);
    out
}

fn write_canonical_json(value: &Value, out: &mut Vec<u8>) {
    match value {
        Value::Null => out.extend_from_slice(b"null"),
        Value::Bool(flag) => out.extend_from_slice(if *flag { b"true" } else { b"false" }),
        Value::Number(_) | Value::String(_) => {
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

/// Classify whether an MCP tool name expresses a mutating action using normalized
/// delimiter and camelCase/PascalCase token decomposition.
#[must_use]
pub fn is_mutating_tool_name(name: &str) -> bool {
    let tokens = tokenize_tool_name(name);
    if tokens.is_empty() {
        return true;
    }
    if tokens
        .first()
        .is_some_and(|first| FIRST_POSITION_MUTATING_TOKENS.contains(&first.as_str()))
    {
        return true;
    }
    tokens.iter().any(|tok| {
        UNAMBIGUOUS_MUTATING_TOKENS.contains(&tok.as_str())
            || EXTRA_MUTATING_FS_OPS.contains(&tok.as_str())
    })
}

fn tokenize_tool_name(name: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let chars: Vec<char> = name.chars().collect();
    let mut current = String::new();

    for (idx, &ch) in chars.iter().enumerate() {
        if matches!(ch, '_' | '-' | '.' | '/' | ':') || ch.is_whitespace() {
            if !current.is_empty() {
                tokens.push(std::mem::take(&mut current));
            }
            continue;
        }
        if ch.is_ascii_uppercase() && !current.is_empty() {
            let prev = chars[idx - 1];
            let next_is_lower = chars.get(idx + 1).is_some_and(char::is_ascii_lowercase);
            if prev.is_ascii_lowercase()
                || prev.is_ascii_digit()
                || (prev.is_ascii_uppercase() && next_is_lower)
            {
                tokens.push(std::mem::take(&mut current));
            }
        }
        current.push(ch.to_ascii_lowercase());
    }
    if !current.is_empty() {
        tokens.push(current);
    }
    tokens
}

/// Return whether a role identifier must be confined to read-only MCP tool execution.
#[must_use]
pub fn is_read_only_role(role: &str) -> bool {
    matches!(
        role.trim().to_ascii_lowercase().as_str(),
        "read_only"
            | "readonly"
            | "read_only_tools"
            | "researcher"
            | "reviewer"
            | "verifier"
            | "coordinator"
            | "synthesizer"
            | "monitor"
    )
}

/// Block mounting Heterarchy's internal gateway control MCP server (`127.0.0.1:7979/mcp`)
/// inside worker CLI processes to prevent confused-deputy self-manipulation.
#[must_use]
pub fn is_forbidden_gateway_admin_mcp_url(raw_url: &str) -> bool {
    let trimmed = raw_url.trim();
    let after_scheme = if trimmed
        .get(..7)
        .is_some_and(|s| s.eq_ignore_ascii_case("http://"))
    {
        &trimmed[7..]
    } else if trimmed
        .get(..8)
        .is_some_and(|s| s.eq_ignore_ascii_case("https://"))
    {
        &trimmed[8..]
    } else {
        return false;
    };

    let (authority, path_and_query) = match after_scheme.find(['/', '?', '#']) {
        Some(idx) => (&after_scheme[..idx], &after_scheme[idx..]),
        None => (after_scheme, ""),
    };
    let path = path_and_query.split(['?', '#']).next().unwrap_or("");
    if path != "/mcp" && !path.starts_with("/mcp/") {
        return false;
    }

    let Some((host, port)) = parse_authority_host_port(authority) else {
        return false;
    };
    let is_forbidden_host = is_canonical_loopback_host(host)
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.to_canonical().is_unspecified());
    port == Some(7979) && is_forbidden_host
}

/// Return whether `host` is a canonical loopback IP (`127.0.0.0/8`, `::1`, or
/// IPv4-mapped loopback) or `localhost` (with optional trailing DNS dot).
#[must_use]
pub fn is_canonical_loopback_host(host: &str) -> bool {
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        ip.to_canonical().is_loopback()
    } else {
        host.trim_end_matches('.').eq_ignore_ascii_case("localhost")
    }
}

/// Parse an HTTP/URL authority (`host`, `[ipv6]`, `host:port`, `[ipv6]:port`)
/// rejecting empty input, userinfo (`@`), backslashes, whitespace/control bytes,
/// stray brackets, non-digit ports, and port `0`.
#[must_use]
pub fn parse_authority_host_port(authority: &str) -> Option<(&str, Option<u16>)> {
    if authority.is_empty()
        || authority.contains('@')
        || authority.contains('\\')
        || authority
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return None;
    }
    if let Some(rest) = authority.strip_prefix('[') {
        let (host, tail) = rest.split_once(']')?;
        if host.parse::<std::net::Ipv6Addr>().is_err() {
            return None;
        }
        let port = if tail.is_empty() {
            None
        } else {
            Some(parse_nonzero_port(tail.strip_prefix(':')?)?)
        };
        return Some((host, port));
    }
    if authority.contains('[') || authority.contains(']') {
        return None;
    }
    if let Some((host, port_str)) = authority.rsplit_once(':') {
        if host.is_empty() || host.contains(':') {
            return None;
        }
        return Some((host, Some(parse_nonzero_port(port_str)?)));
    }
    Some((authority, None))
}

fn parse_nonzero_port(port_str: &str) -> Option<u16> {
    if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    port_str.parse::<u16>().ok().filter(|&port| port > 0)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn hmac_canonical_json_tool_verbs_and_gateway_admin_blocklist() {
        // RFC 4231 Test Case 2 ("Jefe" / "what do ya want for nothing?")
        let mac = hmac_sha256(b"Jefe", b"what do ya want for nothing?");
        assert_eq!(
            encode_hex_lower(&mac),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );

        let b64 = base64url_encode_nopad(b"hello-acl");
        assert_eq!(
            base64url_decode_nopad(&b64).as_deref(),
            Some(&b"hello-acl"[..])
        );

        // Canonical JSON key-order invariance
        let a = json!({"type": "object", "properties": {"b": 2, "a": 1}, "required": ["a"]});
        let b = json!({"required": ["a"], "type": "object", "properties": {"a": 1, "b": 2}});
        assert_eq!(sha256_canonical_json_hex(&a), sha256_canonical_json_hex(&b));

        // Normalized verb denylist + position sensitivity
        assert!(is_mutating_tool_name("place_order"));
        assert!(is_mutating_tool_name("placeOrder"));
        assert!(is_mutating_tool_name("resource-hard-delete"));
        assert!(is_mutating_tool_name("open_position"));
        assert!(!is_mutating_tool_name("upbit_orders_open_closed"));
        assert!(!is_mutating_tool_name("search_notes"));
        assert!(!is_mutating_tool_name("get_balance"));

        // Gateway 7979/mcp blocklist
        assert!(is_forbidden_gateway_admin_mcp_url(
            "http://127.0.0.1:7979/mcp"
        ));
        assert!(is_forbidden_gateway_admin_mcp_url(
            "http://127.0.0.2:7979/mcp"
        ));
        assert!(is_forbidden_gateway_admin_mcp_url(
            "http://localhost.:7979/mcp/tools"
        ));
        assert!(is_forbidden_gateway_admin_mcp_url("https://[::1]:7979/mcp"));
        assert!(is_forbidden_gateway_admin_mcp_url(
            "http://[::ffff:127.0.0.1]:7979/mcp"
        ));
        assert!(is_forbidden_gateway_admin_mcp_url(
            "http://0.0.0.0:7979/mcp"
        ));
        assert!(is_forbidden_gateway_admin_mcp_url("http://[::]:7979/mcp"));
        assert!(!is_forbidden_gateway_admin_mcp_url(
            "http://127.0.0.1:8080/mcp"
        ));
        assert!(!is_forbidden_gateway_admin_mcp_url(
            "http://127.0.0.1:7979/health"
        ));
    }
}
