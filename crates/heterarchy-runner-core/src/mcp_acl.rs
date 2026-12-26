//! MCP tool verb classification, role confinement, and gateway admin MCP blocklist helpers.

const MUTATING_TOKENS: [&str; 60] = [
    "write", "create", "add", "insert", "put", "patch", "update", "upsert", "edit", "modify",
    "delete", "del", "remove", "rm", "drop", "purge", "truncate", "destroy", "exec", "execute",
    "eval", "invoke", "trigger", "place", "submit", "cancel", "abort", "kill", "stop", "start",
    "resume", "pause", "allocate", "transfer", "withdraw", "deposit", "register", "approve",
    "reject", "revoke", "commit", "push", "merge", "deploy", "publish", "send", "emit", "notify",
    "freeze", "reset", "repair", "move", "rename", "mkdir", "chmod", "chown", "sync", "reindex",
    "compact", "retry",
];

const FIRST_POSITION_MUTATING_TOKENS: [&str; 5] = ["open", "close", "set", "run", "post"];

/// Classify whether an MCP tool name expresses a mutating action using normalized
/// delimiter and camelCase/PascalCase token decomposition.
#[must_use]
pub fn is_mutating_tool_name(name: &str) -> bool {
    let tokens = tokenize_tool_name(name);
    let Some(first) = tokens.first() else {
        return true;
    };
    FIRST_POSITION_MUTATING_TOKENS.contains(&first.as_str())
        || tokens
            .iter()
            .any(|token| MUTATING_TOKENS.contains(&token.as_str()))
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
    let Some((scheme, after_scheme)) = raw_url.trim().split_once("://") else {
        return false;
    };
    if !["http", "https"]
        .iter()
        .any(|allowed| scheme.eq_ignore_ascii_case(allowed))
    {
        return false;
    }
    let authority_end = after_scheme
        .find(['/', '?', '#'])
        .unwrap_or(after_scheme.len());
    let (authority, path_and_query) = after_scheme.split_at(authority_end);
    let path = path_and_query.split(['?', '#']).next().unwrap_or("");
    if path != "/mcp" && !path.starts_with("/mcp/") {
        return false;
    }

    parse_authority_host_port(authority).is_some_and(|(host, port)| {
        port == Some(7979)
            && (is_canonical_loopback_host(host)
                || host
                    .parse::<std::net::IpAddr>()
                    .is_ok_and(|ip| ip.to_canonical().is_unspecified()))
    })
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
        || authority.contains(['@', '\\'])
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
    if authority.contains(['[', ']']) {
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
    use super::*;

    #[test]
    fn tool_names_are_classified_by_verb_token_and_position() {
        for name in [
            "place_order",
            "placeOrder",
            "resource-hard-delete",
            "open_position",
            "__",
        ] {
            assert!(is_mutating_tool_name(name), "{name}");
        }
        for name in ["upbit_orders_open_closed", "search_notes", "get_balance"] {
            assert!(!is_mutating_tool_name(name), "{name}");
        }
    }

    #[test]
    fn gateway_admin_mcp_url_is_blocked_for_every_local_host_spelling() {
        for url in [
            "http://127.0.0.1:7979/mcp",
            "http://127.0.0.2:7979/mcp",
            "HTTP://localhost.:7979/mcp/tools",
            "https://[::1]:7979/mcp?x=1",
            "http://[::ffff:127.0.0.1]:7979/mcp",
            "http://0.0.0.0:7979/mcp",
            "http://[::]:7979/mcp",
        ] {
            assert!(is_forbidden_gateway_admin_mcp_url(url), "{url}");
        }
        for url in [
            "http://127.0.0.1:8080/mcp",
            "http://127.0.0.1:7979/health",
            "http://127.0.0.1:7979/mcpx",
        ] {
            assert!(!is_forbidden_gateway_admin_mcp_url(url), "{url}");
        }
    }
}
