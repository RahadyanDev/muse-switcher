//! Strict allowlist parser for untrusted OpenVPN configs (VPNGate today,
//! custom .ovpn import later). Anything not explicitly understood and
//! validated is rejected: scripts, plugins, management, routes,
//! redirect-gateway, compression (VORACLE), unknown options, external
//! cert files, empty CA, weak ciphers, private/loopback remotes.
//! Nothing from the config is ever executed or applied to the system;
//! only validated fields are forwarded into a sing-box config.

use base64::Engine;
use std::net::IpAddr;

pub const MAX_CONFIG_BYTES: usize = 64 * 1024;
const MAX_LINES: usize = 2_000;
const MAX_REMOTES: usize = 4;
const MAX_PEM_BYTES: usize = 32 * 1024;

const ALLOWED_CIPHERS: &[&str] = &[
  "AES-256-GCM",
  "AES-128-GCM",
  "AES-192-GCM",
  "CHACHA20-POLY1305",
  "AES-256-CBC",
  "AES-192-CBC",
  "AES-128-CBC",
];
const ALLOWED_AUTH: &[&str] = &["SHA1", "SHA224", "SHA256", "SHA384", "SHA512"];
const INLINE_BLOCKS: &[&str] = &["ca", "cert", "key", "tls-auth", "tls-crypt", "tls-crypt-v2"];
/// Directives that are understood and safely ignored in userspace mode.
const IGNORED_DIRECTIVES: &[&str] = &[
  "client",
  "tls-client",
  "nobind",
  "persist-key",
  "persist-tun",
  "float",
  "fast-io",
  "auth-nocache",
  "remote-random",
  "explicit-exit-notify",
  "mute-replay-warnings",
];
/// Directives with one bounded numeric argument, safely ignored.
const IGNORED_NUMERIC: &[&str] = &[
  "verb",
  "mute",
  "ping",
  "ping-restart",
  "ping-exit",
  "keepalive",
  "reneg-sec",
  "hand-window",
  "tran-window",
  "tls-timeout",
  "connect-timeout",
  "connect-retry-max",
  "server-poll-timeout",
  "inactive",
  "sndbuf",
  "rcvbuf",
  "txqueuelen",
  "shaper",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Remote {
  pub host: String,
  pub port: u16,
  pub proto: String, // "udp" | "tcp"
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedOvpn {
  pub remotes: Vec<Remote>,
  pub ca_pem: Vec<String>,
  pub cert_pem: Option<Vec<String>>,
  pub key_pem: Option<Vec<String>>,
  pub tls_auth: Option<Vec<String>>,
  pub tls_crypt: Option<Vec<String>>,
  pub tls_crypt_v2: Option<Vec<String>>,
  pub key_direction: Option<String>, // "server" | "client"
  pub data_ciphers: Vec<String>,
  pub data_ciphers_fallback: Option<String>,
  pub auth: Option<String>,
  pub verify_x509_name: Option<(String, String)>,
  pub remote_cert_tls: Option<String>,
  pub ns_cert_type: Option<String>,
  pub tls_version_min: Option<String>,
  pub fragment: Option<u32>,
  pub mss_fix: Option<u32>,
  pub tun_mtu: Option<u32>,
  pub needs_auth_user_pass: bool,
}

fn err(msg: &str) -> String {
  format!("VPN configuration rejected: {msg}")
}

fn tokenize(line: &str) -> Vec<String> {
  // Split on whitespace, honoring simple double quotes; strip trailing
  // comments. No shell semantics: tokens are data, never executed.
  let mut out = Vec::new();
  let mut cur = String::new();
  let mut in_quotes = false;
  let mut chars = line.chars().peekable();
  while let Some(c) = chars.next() {
    match c {
      '"' => in_quotes = !in_quotes,
      '#' | ';' if !in_quotes && cur.is_empty() => break,
      c if c.is_whitespace() && !in_quotes => {
        if !cur.is_empty() {
          out.push(std::mem::take(&mut cur));
        }
      }
      c => cur.push(c),
    }
  }
  if !cur.is_empty() {
    out.push(cur);
  }
  out
}

fn validate_host(host: &str) -> Result<String, String> {
  let host = host.trim().trim_matches(|c| c == '[' || c == ']');
  if host.is_empty() || host.len() > 253 {
    return Err(err("Invalid remote host"));
  }
  if let Ok(ip) = host.parse::<IpAddr>() {
    let blocked = match ip {
      IpAddr::V4(v4) => {
        v4.is_private()
          || v4.is_loopback()
          || v4.is_link_local()
          || v4.is_unspecified()
          || v4.is_broadcast()
          || v4.is_documentation()
          || v4.octets()[0] == 0
          || (v4.octets()[0] == 100 && (v4.octets()[1] & 0b1100_0000) == 64)
      }
      IpAddr::V6(v6) => {
        v6.is_loopback() || v6.is_unspecified() || (v6.segments()[0] & 0xffc0) == 0xfe80
      }
    };
    if blocked {
      return Err(err("remote points to a private/local address"));
    }
    return Ok(ip.to_string());
  }
  let lower = host.to_ascii_lowercase();
  if lower == "localhost" || lower.ends_with(".localhost") || lower.ends_with(".local") {
    return Err(err("remote points to a local address"));
  }
  let valid = lower.split('.').all(|label| {
    !label.is_empty()
      && label.len() <= 63
      && label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
      && !label.starts_with('-')
      && !label.ends_with('-')
  }) && lower.contains('.');
  if !valid {
    return Err(err("Invalid remote hostname"));
  }
  Ok(lower)
}

fn parse_port(raw: &str) -> Result<u16, String> {
  match raw.parse::<u32>() {
    Ok(n) if (1..=65535).contains(&n) => Ok(n as u16),
    _ => Err(err("Invalid remote port")),
  }
}

fn parse_proto(raw: &str) -> Result<String, String> {
  match raw.to_ascii_lowercase().as_str() {
    "udp" | "udp4" | "udp6" => Ok("udp".into()),
    "tcp" | "tcp-client" | "tcp4-client" | "tcp6-client" | "tcp4" | "tcp6" => Ok("tcp".into()),
    _ => Err(err("Unsupported remote protocol")),
  }
}

fn validate_cipher(raw: &str) -> Result<String, String> {
  let cipher = raw.trim().trim_start_matches('?').to_ascii_uppercase();
  if ALLOWED_CIPHERS.contains(&cipher.as_str()) {
    Ok(cipher)
  } else {
    Err(err("Unsupported or too-weak cipher"))
  }
}

/// Extracts and validates PEM blocks of one kind ("CERTIFICATE" etc.).
/// Rejects empty CA, non-base64 bodies and oversized material.
fn validate_pem(lines: &[String], kind: &str, required: bool) -> Result<Option<Vec<String>>, String> {
  let mut out: Vec<String> = Vec::new();
  let mut inside = false;
  let mut body_b64 = String::new();
  let mut blocks = 0usize;
  for line in lines {
    let line = line.trim();
    if line == format!("-----BEGIN {kind}-----") {
      if inside {
        return Err(err("Nested PEM block"));
      }
      inside = true;
      blocks += 1;
      out.push(line.to_string());
    } else if line == format!("-----END {kind}-----") {
      if !inside {
        return Err(err("Incomplete PEM block"));
      }
      inside = false;
      out.push(line.to_string());
    } else if inside {
      if line.is_empty() {
        continue;
      }
      if !line.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=')) {
        return Err(err("Invalid PEM content"));
      }
      body_b64.push_str(line);
      out.push(line.to_string());
    }
    // Text outside PEM blocks (e.g. "Certificate:" dumps) is dropped.
  }
  if inside {
    return Err(err("Unterminated PEM block"));
  }
  if blocks == 0 || body_b64.is_empty() {
    if required {
      return Err(err("Missing a valid CA certificate"));
    }
    return Ok(None);
  }
  let decoded = base64::engine::general_purpose::STANDARD
    .decode(&body_b64)
    .map_err(|_| err("Invalid PEM base64"))?;
  if decoded.len() < 64 || decoded.len() > MAX_PEM_BYTES {
    return Err(err("Abnormal PEM certificate size"));
  }
  Ok(Some(out))
}

fn validate_static_key(lines: &[String]) -> Result<Vec<String>, String> {
  let mut out = Vec::new();
  let mut inside = false;
  let mut hex_len = 0usize;
  for line in lines {
    let line = line.trim();
    if line == "-----BEGIN OpenVPN Static key V1-----" {
      inside = true;
      out.push(line.to_string());
    } else if line == "-----END OpenVPN Static key V1-----" {
      inside = false;
      out.push(line.to_string());
    } else if inside && !line.is_empty() && !line.starts_with('#') {
      if !line.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(err("Invalid tls static key"));
      }
      hex_len += line.len();
      out.push(line.to_string());
    }
  }
  if inside || hex_len < 64 || hex_len > 8192 {
    return Err(err("Abnormal tls static key size"));
  }
  Ok(out)
}

pub fn parse_ovpn(text: &str) -> Result<ParsedOvpn, String> {
  if text.len() > MAX_CONFIG_BYTES {
    return Err(err("Configuration is too large"));
  }
  let mut remotes_raw: Vec<Vec<String>> = Vec::new();
  let mut inline: std::collections::HashMap<String, Vec<String>> = Default::default();
  let mut opts: std::collections::HashMap<String, Vec<String>> = Default::default();
  let mut block: Option<String> = None;
  let mut buf: Vec<String> = Vec::new();

  for (idx, raw_line) in text.trim_start_matches('\u{feff}').lines().enumerate() {
    if idx >= MAX_LINES {
      return Err(err("Configuration has too many lines"));
    }
    let line = raw_line.trim();
    if let Some(name) = &block {
      if line.eq_ignore_ascii_case(&format!("</{name}>")) {
        if inline.insert(name.clone(), std::mem::take(&mut buf)).is_some() {
          return Err(err("Duplicate inline block"));
        }
        block = None;
      } else {
        buf.push(line.to_string());
        if buf.iter().map(|l| l.len()).sum::<usize>() > MAX_PEM_BYTES * 2 {
          return Err(err("Inline block is too large"));
        }
      }
      continue;
    }
    if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
      continue;
    }
    if line.starts_with('<') {
      let name = line
        .trim_start_matches('<')
        .trim_end_matches('>')
        .trim()
        .to_ascii_lowercase();
      if !INLINE_BLOCKS.contains(&name.as_str()) {
        return Err(err(&format!("Unsupported inline block <{name}>")));
      }
      block = Some(name);
      buf = Vec::new();
      continue;
    }
    let parts = tokenize(line);
    if parts.is_empty() {
      continue;
    }
    let name = parts[0].trim_start_matches('-').to_ascii_lowercase();
    let args: Vec<String> = parts[1..].to_vec();
    if name == "remote" {
      remotes_raw.push(args);
      if remotes_raw.len() > MAX_REMOTES {
        return Err(err("Too many remotes"));
      }
    } else if opts.insert(name.clone(), args).is_some() {
      // Repeated directives are ambiguous; only remotes may repeat.
      return Err(err(&format!("Duplicate directive {name}")));
    }
  }
  if block.is_some() {
    return Err(err("Unterminated inline block"));
  }
  if remotes_raw.is_empty() {
    return Err(err("Missing remote"));
  }

  let arg = |name: &str| opts.get(name).and_then(|a| a.first()).cloned();
  let has = |name: &str| opts.contains_key(name);

  // Defaults for remote port/proto.
  let default_proto = match arg("proto") {
    Some(p) => parse_proto(&p)?,
    None => "udp".to_string(),
  };
  let default_port = match arg("port").or_else(|| arg("rport")) {
    Some(p) => parse_port(&p)?,
    None => 1194,
  };
  let mut remotes = Vec::new();
  for r in &remotes_raw {
    if r.is_empty() || r.len() > 3 {
      return Err(err("Invalid remote format"));
    }
    remotes.push(Remote {
      host: validate_host(&r[0])?,
      port: if r.len() > 1 { parse_port(&r[1])? } else { default_port },
      proto: if r.len() > 2 { parse_proto(&r[2])? } else { default_proto.clone() },
    });
  }

  // dev must be tun (tap cannot work in userspace).
  if let Some(dev) = arg("dev") {
    if !dev.to_ascii_lowercase().starts_with("tun") {
      return Err(err("Only tun mode is supported"));
    }
  }
  if let Some(dev_type) = arg("dev-type") {
    if dev_type.to_ascii_lowercase() != "tun" {
      return Err(err("Only tun mode is supported"));
    }
  }

  // Inline material.
  let ca_pem = validate_pem(inline.get("ca").map(|v| &v[..]).unwrap_or(&[]), "CERTIFICATE", true)?
    .ok_or_else(|| err("Missing a valid CA certificate"))?;
  let cert_pem = match inline.get("cert") {
    Some(lines) => validate_pem(lines, "CERTIFICATE", false)?,
    None => None,
  };
  let key_pem = match inline.get("key") {
    Some(lines) => {
      // Accept PKCS#8 / RSA / EC private key PEM labels.
      let mut found = None;
      for kind in ["PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY"] {
        if let Some(pem) = validate_pem(lines, kind, false)? {
          found = Some(pem);
          break;
        }
      }
      match found {
        Some(pem) => Some(pem),
        None => return Err(err("Invalid client private key")),
      }
    }
    None => None,
  };
  if cert_pem.is_some() != key_pem.is_some() {
    return Err(err("Client certificate and private key must be provided together"));
  }
  let tls_auth = match inline.get("tls-auth") {
    Some(lines) => Some(validate_static_key(lines)?),
    None => None,
  };
  let tls_crypt = match inline.get("tls-crypt") {
    Some(lines) => Some(validate_static_key(lines)?),
    None => None,
  };
  let tls_crypt_v2 = match inline.get("tls-crypt-v2") {
    Some(lines) => {
      // v2 keys are base64-ish; validate charset and size only.
      let joined: String = lines.iter().map(|l| l.trim()).collect();
      if joined.len() < 64 || joined.len() > MAX_PEM_BYTES
        || !joined.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'-' | b'_'))
      {
        return Err(err("Invalid tls-crypt-v2 key"));
      }
      Some(lines.clone())
    }
    None => None,
  };
  let key_direction = match arg("key-direction").or_else(|| {
    opts.get("tls-auth").and_then(|a| a.get(1)).cloned()
  }) {
    Some(d) => match d.as_str() {
      "0" => Some("server".to_string()),
      "1" => Some("client".to_string()),
      _ => return Err(err("Invalid key-direction")),
    },
    None => None,
  };

  // Ciphers / auth.
  let mut data_ciphers: Vec<String> = Vec::new();
  if let Some(list) = arg("data-ciphers").or_else(|| arg("ncp-ciphers")) {
    for item in list.split(':') {
      if item.eq_ignore_ascii_case("DEFAULT") {
        continue;
      }
      let cipher = validate_cipher(item)?;
      if !data_ciphers.contains(&cipher) {
        data_ciphers.push(cipher);
      }
    }
    if data_ciphers.is_empty() || data_ciphers.len() > 8 {
      return Err(err("Invalid data-ciphers"));
    }
  }
  let cipher = match arg("cipher") {
    Some(c) => Some(validate_cipher(&c)?),
    None => None,
  };
  if data_ciphers.is_empty() {
    if let Some(c) = &cipher {
      data_ciphers = vec![
        "AES-256-GCM".into(),
        "AES-128-GCM".into(),
        "CHACHA20-POLY1305".into(),
      ];
      if !data_ciphers.contains(c) {
        data_ciphers.push(c.clone());
      }
    }
  }
  let data_ciphers_fallback = match arg("data-ciphers-fallback").or(cipher) {
    Some(c) => Some(validate_cipher(&c)?),
    None => None,
  };
  let auth = match arg("auth") {
    Some(a) => {
      let a = a.to_ascii_uppercase();
      if ALLOWED_AUTH.contains(&a.as_str()) {
        Some(a)
      } else {
        return Err(err("Unsupported or too-weak auth algorithm"));
      }
    }
    None => None,
  };

  let verify_x509_name = match arg("verify-x509-name") {
    Some(name) => {
      if name.is_empty() || name.len() > 253 || name.bytes().any(|b| b <= 0x20) {
        return Err(err("Invalid verify-x509-name"));
      }
      let kind = opts
        .get("verify-x509-name")
        .and_then(|a| a.get(1))
        .cloned()
        .unwrap_or_else(|| "subject".into());
      if !matches!(kind.as_str(), "subject" | "name" | "name-prefix") {
        return Err(err("Invalid verify-x509-name type"));
      }
      Some((name, kind))
    }
    None => None,
  };
  let remote_cert_tls = match arg("remote-cert-tls") {
    Some(v) if matches!(v.as_str(), "server" | "client") => Some(v),
    Some(_) => return Err(err("Invalid remote-cert-tls")),
    None => None,
  };
  let ns_cert_type = match arg("ns-cert-type") {
    Some(v) if matches!(v.as_str(), "server" | "client") => Some(v),
    Some(_) => return Err(err("Invalid ns-cert-type")),
    None => None,
  };
  let tls_version_min = match arg("tls-version-min") {
    Some(v) if matches!(v.as_str(), "1.0" | "1.1" | "1.2" | "1.3") => Some(v),
    Some(_) => return Err(err("Invalid tls-version-min")),
    None => None,
  };
  let numeric = |name: &str, max: u32| -> Result<Option<u32>, String> {
    match arg(name) {
      Some(v) => match v.parse::<u32>() {
        Ok(n) if n > 0 && n <= max => Ok(Some(n)),
        _ => Err(err(&format!("Invalid {name}"))),
      },
      None => Ok(None),
    }
  };
  let fragment = numeric("fragment", 65535)?;
  let mss_fix = numeric("mssfix", 65535)?;
  let tun_mtu = numeric("tun-mtu", 65535)?;

  for name in ["resolv-retry", "connect-retry"] {
    if let Some(args) = opts.get(name) {
      let ok = args.len() <= 2
        && args.iter().all(|a| a == "infinite" || a.parse::<u64>().is_ok());
      if !ok {
        return Err(err(&format!("Invalid {name} arguments")));
      }
    }
  }

  let needs_auth_user_pass = has("auth-user-pass");
  if needs_auth_user_pass {
    // A file path argument would read credentials from disk; inline
    // credentials are also not accepted from untrusted configs.
    if opts.get("auth-user-pass").map(|a| !a.is_empty()).unwrap_or(false) {
      return Err(err("auth-user-pass must not reference a file"));
    }
  }

  // Everything else must be on the allowlist. This is the core of the
  // parser: script/plugin/management/route/redirect-gateway/dhcp-option/
  // comp-lzo/compress/setenv/ca-file/... all land here and are rejected.
  const HANDLED: &[&str] = &[
    "proto", "port", "rport", "dev", "dev-type", "cipher", "data-ciphers",
    "ncp-ciphers", "data-ciphers-fallback", "auth", "verify-x509-name",
    "remote-cert-tls", "ns-cert-type", "tls-version-min", "fragment",
    "mssfix", "tun-mtu", "key-direction", "auth-user-pass", "resolv-retry",
    "connect-retry", "tls-auth", "tls-crypt", "tls-crypt-v2",
  ];
  for (name, args) in &opts {
    if HANDLED.contains(&name.as_str()) || IGNORED_DIRECTIVES.contains(&name.as_str()) {
      continue;
    }
    if IGNORED_NUMERIC.contains(&name.as_str()) {
      if args.len() > 2 || args.iter().any(|a| a.parse::<u64>().is_err()) {
        return Err(err(&format!("Invalid {name} arguments")));
      }
      continue;
    }
    return Err(err(&format!("Unsupported directive {name}")));
  }
  // Inline-only material: file references for ca/cert/key/tls-* rejected.
  for name in ["ca", "cert", "key"] {
    if has(name) {
      return Err(err(&format!("{name} must be inline; file references are not accepted")));
    }
  }
  for name in ["tls-auth", "tls-crypt", "tls-crypt-v2"] {
    if let Some(args) = opts.get(name) {
      // Only an optional key-direction argument may accompany the
      // inline block; a filename is a file reference.
      let ok = args.is_empty()
        || (name == "tls-auth" && args.len() == 1 && matches!(args[0].as_str(), "0" | "1"));
      if !ok {
        return Err(err(&format!("{name} must be inline; file references are not accepted")));
      }
    }
  }

  Ok(ParsedOvpn {
    remotes,
    ca_pem,
    cert_pem,
    key_pem,
    tls_auth,
    tls_crypt,
    tls_crypt_v2,
    key_direction,
    data_ciphers,
    data_ciphers_fallback,
    auth,
    verify_x509_name,
    remote_cert_tls,
    ns_cert_type,
    tls_version_min,
    fragment,
    mss_fix,
    tun_mtu,
    needs_auth_user_pass,
  })
}

/// Builds the sing-box config for one candidate server. Userspace only
/// (`system: false`, no TUN/admin), DNS through the tunnel, loopback
/// mixed inbound with per-tunnel credentials, private/LAN/localhost and
/// IPv6 destinations rejected so the proxy can never become a route into
/// the local network or a direct-IPv6 leak.
pub fn singbox_config(
  parsed: &ParsedOvpn,
  server_ip: &str,
  remote: &Remote,
  listen_port: u16,
  username: &str,
  password: &str,
  vpn_username: &str,
  vpn_password: &str,
) -> serde_json::Value {
  let mut tls = serde_json::json!({ "certificate": parsed.ca_pem });
  if let (Some(cert), Some(key)) = (&parsed.cert_pem, &parsed.key_pem) {
    tls["client_certificate"] = serde_json::json!(cert);
    tls["client_key"] = serde_json::json!(key);
  }
  if let Some((name, kind)) = &parsed.verify_x509_name {
    tls["server_name"] = serde_json::json!(name);
    tls["server_name_type"] = serde_json::json!(kind);
  }
  if let Some(v) = &parsed.remote_cert_tls {
    tls["remote_certificate_tls"] = serde_json::json!(v);
  }
  if let Some(v) = &parsed.ns_cert_type {
    tls["ns_certificate_type"] = serde_json::json!(v);
  }
  if let Some(v) = &parsed.tls_version_min {
    tls["version_min"] = serde_json::json!(v);
  }
  for (kind, key) in [
    ("tls_auth", &parsed.tls_auth),
    ("tls_crypt", &parsed.tls_crypt),
    ("tls_crypt_v2", &parsed.tls_crypt_v2),
  ] {
    if let Some(key) = key {
      let mut wrap = serde_json::json!({ "type": kind, "key": key });
      if kind == "tls_auth" {
        if let Some(direction) = &parsed.key_direction {
          wrap["direction"] = serde_json::json!(direction);
        }
      }
      tls["control_wrap"] = wrap;
    }
  }

  let mut endpoint = serde_json::json!({
    "type": "openvpn-client",
    "tag": "vpn",
    "system": false,
    "mode": "tls",
    "servers": [{ "server": server_ip, "server_port": remote.port, "network": remote.proto }],
    "tls": tls,
    "username": vpn_username,
    "password": vpn_password,
  });
  if !parsed.data_ciphers.is_empty() {
    endpoint["data_ciphers"] = serde_json::json!(parsed.data_ciphers);
  }
  if let Some(fb) = &parsed.data_ciphers_fallback {
    endpoint["data_ciphers_fallback"] = serde_json::json!(fb);
  }
  if let Some(auth) = &parsed.auth {
    endpoint["auth"] = serde_json::json!(auth);
  }
  if let Some(n) = parsed.fragment {
    endpoint["fragment"] = serde_json::json!(n);
  }
  if let Some(n) = parsed.mss_fix {
    endpoint["mss_fix"] = serde_json::json!(n);
  }
  if let Some(n) = parsed.tun_mtu {
    endpoint["mtu"] = serde_json::json!(n);
  }

  serde_json::json!({
    "log": { "level": "warn", "timestamp": false },
    "dns": {
      "servers": [{ "type": "tcp", "tag": "dns", "server": "1.1.1.1", "detour": "vpn" }],
      "strategy": "ipv4_only"
    },
    "endpoints": [endpoint],
    "inbounds": [{
      "type": "mixed",
      "tag": "in",
      "listen": "127.0.0.1",
      "listen_port": listen_port,
      "users": [{ "username": username, "password": password }]
    }],
    "route": {
      "rules": [
        { "domain": ["localhost"], "action": "reject" },
        { "domain_suffix": [".localhost", ".local", ".internal"], "action": "reject" },
        // Resolve first (through the tunnel DNS) so the private-IP
        // rejects below also catch domains resolving to LAN addresses.
        { "action": "resolve", "strategy": "ipv4_only" },
        { "ip_cidr": [
            "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
            "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24",
            "192.0.2.0/24", "192.168.0.0/16", "198.18.0.0/15",
            "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4",
            "240.0.0.0/4", "::1/128", "fc00::/7", "fe80::/10"
          ], "action": "reject" },
        { "ip_version": 6, "action": "reject" }
      ],
      "final": "vpn",
      "default_domain_resolver": "dns"
    }
  })
}

#[cfg(test)]
pub(crate) fn sample_config() -> String {
  // A VPNGate-shaped config with a throwaway self-signed-looking CA body
  // (base64 of 128 zero bytes; parser checks shape, sing-box checks trust).
  let ca_body = base64::engine::general_purpose::STANDARD.encode([7u8; 128]);
  format!(
    "client\ndev tun\nproto udp\nremote public-vpn-51.opengw.net 1195\n\
     resolv-retry infinite\nnobind\npersist-key\npersist-tun\n\
     <ca>\n-----BEGIN CERTIFICATE-----\n{ca_body}\n-----END CERTIFICATE-----\n</ca>\n\
     remote-cert-tls server\nauth SHA1\ncipher AES-128-CBC\nverb 3\n"
  )
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn parses_vpngate_shaped_config() {
    let parsed = parse_ovpn(&sample_config()).unwrap();
    assert_eq!(parsed.remotes.len(), 1);
    assert_eq!(parsed.remotes[0].host, "public-vpn-51.opengw.net");
    assert_eq!(parsed.remotes[0].port, 1195);
    assert_eq!(parsed.remotes[0].proto, "udp");
    assert_eq!(parsed.auth.as_deref(), Some("SHA1"));
    assert_eq!(parsed.data_ciphers_fallback.as_deref(), Some("AES-128-CBC"));
    assert!(parsed.data_ciphers.contains(&"AES-128-CBC".to_string()));
  }

  #[test]
  fn singbox_config_is_userspace_loopback_and_blocks_private() {
    let parsed = parse_ovpn(&sample_config()).unwrap();
    let cfg = singbox_config(
      &parsed, "203.0.113.9", &parsed.remotes[0], 18080, "u1", "p1", "vpn", "vpn",
    );
    assert_eq!(cfg["endpoints"][0]["system"], false);
    assert_eq!(cfg["inbounds"][0]["listen"], "127.0.0.1");
    assert_eq!(cfg["inbounds"][0]["users"][0]["username"], "u1");
    assert_eq!(cfg["dns"]["servers"][0]["detour"], "vpn");
    assert_eq!(cfg["route"]["final"], "vpn");
    let rules = cfg["route"]["rules"].as_array().unwrap();
    assert!(rules.iter().any(|r| r["ip_version"] == 6 && r["action"] == "reject"));
    assert!(rules.iter().any(|r| r["ip_cidr"].is_array() && r["action"] == "reject"));
  }

  #[test]
  fn rejects_malicious_and_unsupported_configs() {
    let base = sample_config();
    for evil in [
      "script-security 2\nup /tmp/evil.sh\n",
      "plugin /tmp/evil.so\n",
      "management 127.0.0.1 7505\n",
      "route 10.0.0.0 255.0.0.0\n",
      "redirect-gateway def1\n",
      "dhcp-option DNS 8.8.8.8\n",
      "comp-lzo\n",
      "compress lz4\n",
      "setenv PATH /tmp\n",
      "ca /etc/ssl/ca.crt\n",
      "tls-verify /tmp/verify.sh\n",
      "unknown-future-option value\n",
      "cipher none\n",
      "auth none\n",
      "dev tap\n",
    ] {
      assert!(parse_ovpn(&format!("{base}{evil}")).is_err(), "accepted: {evil}");
    }
    // Private/loopback remote, empty CA, oversized config.
    assert!(parse_ovpn(&base.replace("public-vpn-51.opengw.net", "192.168.1.1")).is_err());
    assert!(parse_ovpn(&base.replace("public-vpn-51.opengw.net", "127.0.0.1")).is_err());
    assert!(parse_ovpn(&base.replace("public-vpn-51.opengw.net", "localhost")).is_err());
    let empty_ca = "client\ndev tun\nremote vpn.example.com 1194\n<ca>\n</ca>\n";
    assert!(parse_ovpn(empty_ca).is_err());
    let no_ca = "client\ndev tun\nremote vpn.example.com 1194\n";
    assert!(parse_ovpn(no_ca).is_err());
    assert!(parse_ovpn(&"x".repeat(MAX_CONFIG_BYTES + 1)).is_err());
    // auth-user-pass with a file path.
    assert!(parse_ovpn(&format!("{base}auth-user-pass /tmp/creds.txt\n")).is_err());
    assert!(parse_ovpn(&format!("{base}auth-user-pass\n")).is_ok());
  }
}
