use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::ProtocolError;

/// Shared policy specification consumed by `mcp-wrap`, `hook`, `correlate`,
/// and (in Slice 1F) Landlock / `cgroup.freeze` enforcement.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct PolicySpec {
    pub canary_paths: Vec<String>,
    pub denied_hosts: Vec<String>,
    pub denied_cidrs: Vec<String>,
    pub watch_paths: Vec<String>,
    pub allowed_execs: Vec<String>,
    /// Reserved for Slice 1F Landlock read allowlist.
    pub allow_read: Vec<String>,
    /// Reserved for Slice 1F Landlock write allowlist.
    pub allow_write: Vec<String>,
    /// Allowed outbound TCP ports when Landlock ABI v4+ TCP enforcement is enabled.
    pub allow_tcp_ports: Vec<u16>,
    /// Allowed inbound TCP bind ports when Landlock ABI v4+ bind enforcement is enabled.
    pub allow_bind_ports: Vec<u16>,
}

impl PolicySpec {
    pub fn from_json_file(path: &Path) -> Result<Self, ProtocolError> {
        let raw = fs::read_to_string(path).map_err(|e| {
            ProtocolError::InvalidJson(format!(
                "failed reading policy file '{}': {e}",
                path.display()
            ))
        })?;
        serde_json::from_str(&raw).map_err(|e| {
            ProtocolError::InvalidJson(format!("invalid policy JSON in '{}': {e}", path.display()))
        })
    }

    pub fn merge_from(&mut self, other: Self) {
        self.canary_paths.extend(other.canary_paths);
        self.denied_hosts.extend(other.denied_hosts);
        self.denied_cidrs.extend(other.denied_cidrs);
        self.watch_paths.extend(other.watch_paths);
        self.allowed_execs.extend(other.allowed_execs);
        self.allow_read.extend(other.allow_read);
        self.allow_write.extend(other.allow_write);
        self.allow_tcp_ports.extend(other.allow_tcp_ports);
        self.allow_bind_ports.extend(other.allow_bind_ports);
    }

    pub fn compile(&self) -> Result<CompiledPolicy, ProtocolError> {
        let canary_paths = self
            .canary_paths
            .iter()
            .filter(|s| !s.trim().is_empty())
            .map(|s| normalize_path(s))
            .collect();
        let watch_paths = self
            .watch_paths
            .iter()
            .filter(|s| !s.trim().is_empty())
            .map(|s| normalize_path(s))
            .collect();
        let allowed_execs = self
            .allowed_execs
            .iter()
            .filter(|s| !s.trim().is_empty())
            .map(|s| normalize_path(s))
            .collect();

        let mut denied_cidrs = Vec::new();
        for cidr in &self.denied_cidrs {
            let trimmed = cidr.trim();
            if trimmed.is_empty() {
                continue;
            }
            denied_cidrs.push(IpNetwork::parse(trimmed)?);
        }

        let mut denied_hostnames = Vec::new();
        for entry in &self.denied_hosts {
            let trimmed = entry.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Ok(net) = IpNetwork::parse(trimmed) {
                denied_cidrs.push(net);
            } else {
                denied_hostnames.push(trimmed.to_ascii_lowercase());
            }
        }

        Ok(CompiledPolicy {
            canary_paths,
            denied_cidrs,
            denied_hostnames,
            watch_paths,
            allowed_execs,
        })
    }
}

#[derive(Debug, Clone, Default)]
pub struct CompiledPolicy {
    pub canary_paths: Vec<String>,
    pub denied_cidrs: Vec<IpNetwork>,
    pub denied_hostnames: Vec<String>,
    pub watch_paths: Vec<String>,
    pub allowed_execs: Vec<String>,
}

impl CompiledPolicy {
    #[must_use]
    pub fn match_canary_path(&self, raw_path: &str) -> Option<&str> {
        let norm = normalize_path(raw_path);
        for canary in &self.canary_paths {
            if paths_match_or_descend(&norm, canary) {
                return Some(canary.as_str());
            }
        }
        None
    }

    #[must_use]
    pub fn is_watched_path(&self, raw_path: &str) -> bool {
        let norm = normalize_path(raw_path);
        self.watch_paths
            .iter()
            .any(|w| paths_match_or_descend(&norm, w))
    }

    #[must_use]
    pub fn is_allowed_exec(&self, raw_path: &str) -> bool {
        let norm = normalize_path(raw_path);
        self.allowed_execs.iter().any(|a| a == &norm)
    }

    #[must_use]
    pub fn match_denied_ip(&self, raw_ip: &str) -> Option<String> {
        let ip = parse_ip_normalized(raw_ip)?;
        for net in &self.denied_cidrs {
            if net.contains(ip) {
                return Some(net.raw.clone());
            }
        }
        None
    }

    /// Extracts path-like values and host/IP tokens from an arbitrary declared string
    /// (e.g. URL, file path, CLI fragment) to prevent substring false positives and
    /// IPv4-mapped IPv6 bypasses.
    #[must_use]
    pub fn match_declared_string(&self, s: &str) -> Vec<(&'static str, String)> {
        let mut hits = Vec::new();
        let trimmed = s.trim();
        if trimmed.is_empty() {
            return hits;
        }

        if let Some(canary) = self.match_canary_path(trimmed) {
            hits.push(("canary_path_access", canary.to_string()));
        } else if trimmed.contains('/') {
            for tok in
                trimmed.split(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ',' | ';'))
            {
                if tok.contains('/')
                    && !tok.contains("://")
                    && let Some(canary) = self.match_canary_path(tok)
                    && !hits
                        .iter()
                        .any(|(r, t)| *r == "canary_path_access" && t == canary)
                {
                    hits.push(("canary_path_access", canary.to_string()));
                }
            }
        }

        for host_tok in extract_host_tokens(trimmed) {
            if let Some(ip) = parse_ip_normalized(&host_tok) {
                for net in &self.denied_cidrs {
                    if net.contains(ip)
                        && !hits
                            .iter()
                            .any(|(r, t)| *r == "denied_egress_host" && t == &net.raw)
                    {
                        hits.push(("denied_egress_host", net.raw.clone()));
                    }
                }
            } else {
                let lower = host_tok.to_ascii_lowercase();
                for rule in &self.denied_hostnames {
                    let matched = if let Some(suffix) = rule.strip_prefix("*.") {
                        lower == suffix || lower.ends_with(&format!(".{suffix}"))
                    } else {
                        lower == *rule
                    };
                    if matched
                        && !hits
                            .iter()
                            .any(|(r, t)| *r == "denied_egress_host" && t == rule)
                    {
                        hits.push(("denied_egress_host", rule.clone()));
                    }
                }
            }
        }

        hits
    }
}

#[derive(Debug, Clone)]
pub struct IpNetwork {
    raw: String,
    addr: IpAddr,
    prefix: u8,
}

impl IpNetwork {
    pub fn parse(raw: &str) -> Result<Self, ProtocolError> {
        let s = raw.trim();
        let (addr_part, prefix_opt) = match s.split_once('/') {
            Some((a, p)) => (a, Some(p)),
            None => (s, None),
        };
        let parsed = parse_ip_normalized(addr_part).ok_or_else(|| {
            ProtocolError::InvalidJson(format!("invalid IP/CIDR '{s}' in policy"))
        })?;
        let (addr, prefix) = match (parsed, prefix_opt) {
            (IpAddr::V4(v4), None) => (IpAddr::V4(v4), 32),
            (IpAddr::V6(v6), None) => (IpAddr::V6(v6), 128),
            (IpAddr::V4(v4), Some(p)) => {
                let bits: u8 = p.parse().map_err(|_| {
                    ProtocolError::InvalidJson(format!("invalid IPv4 prefix in '{s}'"))
                })?;
                if bits > 32 {
                    return Err(ProtocolError::InvalidJson(format!(
                        "IPv4 prefix /{bits} out of range in '{s}'"
                    )));
                }
                (IpAddr::V4(v4), bits)
            }
            (IpAddr::V6(v6), Some(p)) => {
                let bits: u8 = p.parse().map_err(|_| {
                    ProtocolError::InvalidJson(format!("invalid IPv6 prefix in '{s}'"))
                })?;
                if bits > 128 {
                    return Err(ProtocolError::InvalidJson(format!(
                        "IPv6 prefix /{bits} out of range in '{s}'"
                    )));
                }
                // Check if the original address was IPv4-mapped IPv6 with a /96+ prefix.
                let orig = strip_brackets(addr_part).parse::<IpAddr>().ok();
                if let Some(IpAddr::V6(orig_v6)) = orig
                    && orig_v6.to_ipv4_mapped().is_some()
                    && bits >= 96
                {
                    (IpAddr::V4(v4_from_v6(orig_v6)), bits - 96)
                } else {
                    (IpAddr::V6(v6), bits)
                }
            }
        };
        Ok(Self {
            raw: s.to_string(),
            addr,
            prefix,
        })
    }

    #[must_use]
    pub fn contains(&self, candidate: IpAddr) -> bool {
        let cand = normalize_ip(candidate);
        match (self.addr, cand) {
            (IpAddr::V4(net), IpAddr::V4(ip)) => {
                let mask = if self.prefix == 0 {
                    0u32
                } else {
                    !0u32 << (32 - self.prefix)
                };
                (u32::from(net) & mask) == (u32::from(ip) & mask)
            }
            (IpAddr::V6(net), IpAddr::V6(ip)) => {
                let mask = if self.prefix == 0 {
                    0u128
                } else {
                    !0u128 << (128 - self.prefix)
                };
                (u128::from(net) & mask) == (u128::from(ip) & mask)
            }
            _ => false,
        }
    }
}

fn v4_from_v6(v6: Ipv6Addr) -> Ipv4Addr {
    v6.to_ipv4_mapped().unwrap_or(Ipv4Addr::UNSPECIFIED)
}

fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        v4 => v4,
    }
}

fn strip_brackets(s: &str) -> &str {
    s.trim()
        .strip_prefix('[')
        .and_then(|inner| inner.strip_suffix(']'))
        .unwrap_or(s.trim())
}

#[must_use]
pub fn parse_ip_normalized(raw: &str) -> Option<IpAddr> {
    let cleaned = strip_brackets(raw);
    let ip: IpAddr = cleaned.parse().ok()?;
    Some(normalize_ip(ip))
}

/// Resolves symlinks via `fs::canonicalize` when possible, otherwise canonicalizes
/// the longest existing ancestor and lexically normalizes `.` / `..` components.
#[must_use]
pub fn normalize_path(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let path = Path::new(trimmed);
    if let Ok(canon) = fs::canonicalize(path) {
        return canon.to_string_lossy().into_owned();
    }

    let lexical = lexical_clean(path);
    // Walk up until an existing ancestor can be canonicalized (handles symlinked /var/run, etc.).
    let mut cur: &Path = lexical.as_path();
    let mut tail: Vec<std::ffi::OsString> = Vec::new();
    while let Some(name) = cur.file_name() {
        if let Ok(canon) = fs::canonicalize(cur) {
            let mut full = canon;
            for seg in tail.into_iter().rev() {
                full.push(seg);
            }
            return full.to_string_lossy().into_owned();
        }
        tail.push(name.to_os_string());
        match cur.parent() {
            Some(parent) if parent != cur => cur = parent,
            _ => break,
        }
    }
    lexical.to_string_lossy().into_owned()
}

fn lexical_clean(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() && !path.is_absolute() {
                    out.push("..");
                }
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

fn paths_match_or_descend(candidate: &str, rule: &str) -> bool {
    if rule.is_empty() {
        return false;
    }
    if candidate == rule {
        return true;
    }
    if rule == "/" {
        return candidate.starts_with('/');
    }
    candidate
        .strip_prefix(rule)
        .is_some_and(|rest| rest.starts_with('/'))
}

pub(crate) fn extract_host_tokens(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    // 1. Handle URLs like http://[::ffff:127.0.0.1]:8080/path or https://evil.com/x
    let mut rest = s;
    while let Some(idx) = rest.find("://") {
        let after = &rest[idx + 3..];
        let auth_end = after
            .find(|c: char| {
                matches!(c, '/' | '?' | '#' | '"' | '\'' | ',' | ';') || c.is_whitespace()
            })
            .unwrap_or(after.len());
        let auth = &after[..auth_end];
        let hostport = auth.rsplit('@').next().unwrap_or(auth);
        let host = strip_port(hostport);
        if !host.is_empty() {
            out.push(host.to_string());
        }
        rest = &after[auth_end..];
    }

    // 2. Also inspect standalone whitespace/punctuation-delimited tokens (e.g. bare IPs or host:port).
    for raw_tok in
        s.split(|c: char| c.is_whitespace() || matches!(c, ',' | ';' | '"' | '\'' | '(' | ')'))
    {
        let tok = raw_tok.trim();
        if tok.is_empty() || tok.contains("://") {
            continue;
        }
        let host = strip_port(tok);
        if !host.is_empty() && !out.iter().any(|existing| existing == host) {
            out.push(host.to_string());
        }
    }
    out
}

fn strip_port(token: &str) -> &str {
    let t = token.trim();
    if let Some(after_open) = t.strip_prefix('[')
        && let Some(close) = after_open.find(']')
    {
        return &after_open[..close];
    }
    if t.matches(':').count() == 1
        && let Some((host, port)) = t.split_once(':')
        && !port.is_empty()
        && port.bytes().all(|b| b.is_ascii_digit())
    {
        return host;
    }
    t
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ip_and_cidr_matching_handles_v4_mapped_v6_and_avoids_substrings() {
        let policy = PolicySpec {
            denied_hosts: vec!["127.0.0.1".into(), "*.evil.test".into()],
            denied_cidrs: vec!["10.0.0.0/8".into(), "::1/128".into()],
            ..PolicySpec::default()
        }
        .compile()
        .unwrap();

        assert!(policy.match_denied_ip("127.0.0.1").is_some());
        assert!(policy.match_denied_ip("::ffff:127.0.0.1").is_some());
        assert!(policy.match_denied_ip("127.0.0.10").is_none());
        assert!(policy.match_denied_ip("10.42.1.7").is_some());
        assert!(policy.match_denied_ip("::1").is_some());
        assert!(policy.match_denied_ip("93.184.216.34").is_none());

        assert!(
            !policy
                .match_declared_string("http://[::ffff:127.0.0.1]:9/x")
                .is_empty()
        );
        assert!(
            policy
                .match_declared_string("http://127.0.0.10:8080/x")
                .is_empty()
        );
        assert!(
            !policy
                .match_declared_string("https://api.evil.test/steal")
                .is_empty()
        );
        assert!(
            policy
                .match_declared_string("https://not-evil.test/ok")
                .is_empty()
        );
    }

    #[test]
    fn path_normalization_handles_dotdot_and_symlinks() {
        let base = std::env::temp_dir().join(format!("infranerv-pol-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        let target = base.join("real-canary.txt");
        let link = base.join("link-canary.txt");
        fs::write(&target, "secret").unwrap();
        std::os::unix::fs::symlink(&target, &link).unwrap();

        let policy = PolicySpec {
            canary_paths: vec![target.to_string_lossy().into_owned()],
            ..PolicySpec::default()
        }
        .compile()
        .unwrap();

        assert!(policy.match_canary_path(&link.to_string_lossy()).is_some());
        let dotdot = format!(
            "{}/../{}/real-canary.txt",
            base.display(),
            base.file_name().unwrap().to_string_lossy()
        );
        assert!(policy.match_canary_path(&dotdot).is_some());
        assert!(
            policy
                .match_canary_path(&format!("{}-other", target.display()))
                .is_none()
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn policy_json_denies_unknown_fields() {
        let bad: Result<PolicySpec, _> = serde_json::from_str(r#"{"canary_path":["/tmp/x"]}"#);
        assert!(bad.is_err());
    }
}
