//! VPNGate server list: capped fetch/parse of the public CSV API and
//! bounded candidate selection (sticky last-good first, then score,
//! recently-failed IPs deprioritised). The CSV and every config in it
//! are untrusted input.

use base64::Engine;
use std::collections::HashMap;
use std::time::{Duration, Instant};

pub const VPNGATE_API_URL: &str = "https://www.vpngate.net/api/iphone/";
/// The live list is ~1-2 MB; 8 MiB is generous headroom, not a blank cheque.
pub const MAX_CSV_BYTES: usize = 8 * 1024 * 1024;
const MAX_ROWS: usize = 2_000;
const MAX_FIELD_BYTES: usize = 128 * 1024;
pub const BAD_IP_TTL: Duration = Duration::from_secs(600);
pub const CACHE_TTL: Duration = Duration::from_secs(600);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GateServer {
  pub country: String,
  pub ip: String,
  pub score: i64,
  pub config_text: String,
}

/// Minimal CSV row splitter supporting quoted fields (VPNGate quotes the
/// hostname/operator columns). No embedded newlines in this API.
fn split_csv_line(line: &str) -> Vec<String> {
  let mut out = Vec::new();
  let mut cur = String::new();
  let mut in_quotes = false;
  let mut chars = line.chars().peekable();
  while let Some(c) = chars.next() {
    match c {
      '"' if in_quotes && chars.peek() == Some(&'"') => {
        cur.push('"');
        chars.next();
      }
      '"' => in_quotes = !in_quotes,
      ',' if !in_quotes => out.push(std::mem::take(&mut cur)),
      c => cur.push(c),
    }
  }
  out.push(cur);
  out
}

pub fn parse_gate_csv(body: &str) -> Result<Vec<GateServer>, String> {
  if body.len() > MAX_CSV_BYTES {
    return Err("VPN Gate server list is too large; rejected".into());
  }
  let mut servers = Vec::new();
  for line in body.lines() {
    if servers.len() >= MAX_ROWS {
      break;
    }
    let line = line.trim();
    if line.is_empty() || line.starts_with('*') || line.starts_with('#') {
      continue;
    }
    let cols = split_csv_line(line);
    if cols.len() < 15 || cols.iter().any(|c| c.len() > MAX_FIELD_BYTES) {
      continue;
    }
    let country_raw = cols[6].trim();
    if country_raw.len() != 2 || !country_raw.bytes().all(|b| b.is_ascii_alphabetic()) {
      continue;
    }
    let ip = cols[1].trim();
    let Ok(ip_addr) = ip.parse::<std::net::Ipv4Addr>() else { continue };
    if ip_addr.is_private() || ip_addr.is_loopback() || ip_addr.is_link_local() {
      continue;
    }
    let score: i64 = cols[2].trim().parse().unwrap_or(0);
    let config_bytes = match base64::engine::general_purpose::STANDARD.decode(cols[14].trim()) {
      Ok(bytes) if !bytes.is_empty() && bytes.len() <= super::ovpn::MAX_CONFIG_BYTES => bytes,
      _ => continue,
    };
    let Ok(config_text) = String::from_utf8(config_bytes) else { continue };
    if config_text.trim().is_empty() {
      continue;
    }
    servers.push(GateServer {
      country: country_raw.to_ascii_lowercase(),
      ip: ip_addr.to_string(),
      score,
      config_text,
    });
  }
  if servers.is_empty() {
    return Err("VPN Gate server list is empty or malformed".into());
  }
  Ok(servers)
}

pub async fn fetch_gate_servers() -> Result<Vec<GateServer>, String> {
  use futures_util::StreamExt;
  // vpngate.net is an old IIS server whose TLS rustls refuses (curl /
  // Schannel accepts it), so this one fetch uses the OS TLS stack.
  let client = reqwest::Client::builder()
    .timeout(Duration::from_secs(25))
    .use_native_tls()
    .http1_only()
    .user_agent("Mozilla/5.0")
    .build()
    .map_err(|_| "Failed to create the network client".to_string())?;
  let resp = client
    .get(VPNGATE_API_URL)
    .send()
    .await
    .map_err(|e| {
      // Surface the transport detail (DNS/TLS/timeout) so a blocked or
      // unreachable VPNGate is diagnosable instead of a bare "network
      // error". The URL is public; nothing secret is in this error.
      let kind = if e.is_timeout() {
        "timeout"
      } else if e.is_connect() {
        "connect"
      } else if e.is_request() {
        "request"
      } else {
        "network"
      };
      format!("Could not fetch the VPN Gate server list (network error: {kind})")
    })?;
  if !resp.status().is_success() {
    return Err(format!("VPN Gate server list request failed: HTTP {}", resp.status().as_u16()));
  }
  let mut body: Vec<u8> = Vec::new();
  let mut stream = resp.bytes_stream();
  while let Some(chunk) = stream.next().await {
    let chunk = chunk.map_err(|_| "VPN Gate server list download was interrupted".to_string())?;
    if body.len() + chunk.len() > MAX_CSV_BYTES {
      return Err("VPN Gate server list is too large; rejected".into());
    }
    body.extend_from_slice(&chunk);
  }
  parse_gate_csv(&String::from_utf8_lossy(&body))
}

/// Picks at most `max` candidates for a country: sticky last-good server
/// first (unless recently failed), then highest score, deduplicated by
/// IP. Recently-failed IPs sort last and are only used when nothing
/// else is available within the cap.
pub fn select_candidates(
  servers: &[GateServer],
  country: &str,
  last_good: Option<&str>,
  bad_ips: &HashMap<String, Instant>,
  now: Instant,
  max: usize,
) -> Vec<GateServer> {
  let is_bad = |ip: &str| {
    bad_ips
      .get(ip)
      .map(|t| now.duration_since(*t) < BAD_IP_TTL)
      .unwrap_or(false)
  };
  let mut rows: Vec<&GateServer> = servers.iter().filter(|s| s.country == country).collect();
  rows.sort_by(|a, b| {
    let key = |s: &GateServer| {
      (
        is_bad(&s.ip),
        Some(s.ip.as_str()) != last_good,
        std::cmp::Reverse(s.score),
      )
    };
    key(a).cmp(&key(b))
  });
  let mut seen = std::collections::HashSet::new();
  let mut out = Vec::new();
  for row in rows {
    if out.len() >= max {
      break;
    }
    if seen.insert(row.ip.clone()) {
      out.push(row.clone());
    }
  }
  out
}

#[cfg(test)]
mod tests {
  use super::*;
  use base64::Engine as _;

  fn row(country: &str, ip: &str, score: i64, cfg: &str) -> String {
    let b64 = base64::engine::general_purpose::STANDARD.encode(cfg);
    // 15 columns: host,ip,score,ping,speed,countryLong,countryShort,...
    format!(
      "vpn-{ip},{ip},{score},10,1000000,Country,{country},0,0,0,0,op,msg,0,{b64}"
    )
  }

  #[test]
  fn parses_csv_and_skips_garbage() {
    let csv = format!(
      "*vpn_servers\n#HostName,IP,Score\n{}\n{}\nnot,a,valid,row\n{}\n",
      row("JP", "203.0.113.1", 100, "client"),
      row("KR", "203.0.113.2", 200, "client"),
      row("JP", "192.168.0.1", 999, "client"), // private IP skipped
    );
    let servers = parse_gate_csv(&csv).unwrap();
    assert_eq!(servers.len(), 2);
    assert_eq!(servers[0].country, "jp");
    assert_eq!(servers[0].config_text, "client");
  }

  #[test]
  fn csv_caps_are_enforced() {
    assert!(parse_gate_csv(&"x".repeat(MAX_CSV_BYTES + 1)).is_err());
    assert!(parse_gate_csv("").is_err());
    assert!(parse_gate_csv("*only comments\n#nothing").is_err());
  }

  #[test]
  fn candidate_selection_sticky_score_bad_ip_and_cap() {
    let mk = |ip: &str, score: i64| GateServer {
      country: "jp".into(),
      ip: ip.into(),
      score,
      config_text: String::new(),
    };
    let servers = vec![
      mk("203.0.113.1", 10),
      mk("203.0.113.2", 100),
      mk("203.0.113.3", 50),
      mk("203.0.113.3", 60), // duplicate IP
      mk("203.0.113.4", 90),
    ];
    let now = Instant::now();
    let mut bad = HashMap::new();
    // Sticky wins over score.
    let picked = select_candidates(&servers, "jp", Some("203.0.113.1"), &bad, now, 3);
    assert_eq!(
      picked.iter().map(|s| s.ip.as_str()).collect::<Vec<_>>(),
      vec!["203.0.113.1", "203.0.113.2", "203.0.113.4"]
    );
    // Bad sticky is deprioritised below healthy servers.
    bad.insert("203.0.113.1".to_string(), now);
    let picked = select_candidates(&servers, "jp", Some("203.0.113.1"), &bad, now, 3);
    assert_eq!(picked[0].ip, "203.0.113.2");
    assert!(!picked.iter().any(|s| s.ip == "203.0.113.1"));
    // Expired bad mark no longer deprioritises.
    let later = now + BAD_IP_TTL + Duration::from_secs(1);
    let picked = select_candidates(&servers, "jp", Some("203.0.113.1"), &bad, later, 3);
    assert_eq!(picked[0].ip, "203.0.113.1");
    // Unknown country -> empty, caller fails closed.
    assert!(select_candidates(&servers, "zz", None, &bad, now, 3).is_empty());
  }

  // ---- Sanitized real-shape VPNGate fixtures ---------------------------
  // Column layout, header/comment lines, quoted operator/message fields
  // and the base64 .ovpn shape mirror the live VPNGate API (as read by
  // CloakBrowser's gate_refresh), but every value is invented: TEST-NET-3
  // IPs, dummy PEM bodies (base64 of repeated bytes, not real certs or
  // keys) and no real credentials. Nothing here was fetched live.

  const GATE_HEADER: &str = "*vpn_servers\n\
    #HostName,IP,Score,Ping,Speed,CountryLong,CountryShort,NumVpnSessions,\
    Uptime,TotalUsers,TotalTraffic,LogType,Operator,Message,\
    OpenVPN_ConfigData_Base64\n";

  fn dummy_pem(tag: &str, kind: &str, seed: u8) -> String {
    let body = base64::engine::general_purpose::STANDARD.encode([seed; 384]);
    let wrapped: Vec<&str> = body
      .as_bytes()
      .chunks(64)
      .map(|c| std::str::from_utf8(c).unwrap())
      .collect();
    format!(
      "<{tag}>\n-----BEGIN {kind}-----\n{}\n-----END {kind}-----\n</{tag}>",
      wrapped.join("\n")
    )
  }

  /// VPNGate-generated .ovpn shape: inline ca/cert/key, SHA1 + AES-128-CBC.
  fn gate_ovpn(remote_host: &str, port: u16, proto: &str) -> String {
    format!(
      "# Sanitized fixture, not a real server config\n\
       client\ndev tun\nproto {proto}\nremote {remote_host} {port}\n\
       resolv-retry infinite\nnobind\npersist-key\npersist-tun\n\
       {ca}\n{cert}\n{key}\n\
       remote-cert-tls server\nauth SHA1\ncipher AES-128-CBC\nverb 3\n",
      ca = dummy_pem("ca", "CERTIFICATE", 0x11),
      cert = dummy_pem("cert", "CERTIFICATE", 0x22),
      key = dummy_pem("key", "PRIVATE KEY", 0x33),
    )
  }

  fn gate_row_raw(
    hostname: &str,
    ip: &str,
    score: i64,
    country_long: &str,
    country_short: &str,
    config_field: &str,
  ) -> String {
    // Operator/Message are quoted and contain a comma / escaped quotes,
    // as in the live list; a naive split(',') would shift every column.
    format!(
      "{hostname},{ip},{score},12,87432109,{country_long},{country_short},\
       3,123456789,42,9876543210,2weeks,\"Example, Operator\",\
       \"Free relay \"\"fixture\"\"\",{config_field}"
    )
  }

  fn gate_row(
    hostname: &str,
    ip: &str,
    score: i64,
    country_long: &str,
    country_short: &str,
    config_text: &str,
  ) -> String {
    let b64 = base64::engine::general_purpose::STANDARD.encode(config_text);
    gate_row_raw(hostname, ip, score, country_long, country_short, &b64)
  }

  fn valid_fixture_row() -> String {
    gate_row(
      "public-vpn-000",
      "203.0.113.10",
      1954321,
      "Japan",
      "JP",
      &gate_ovpn("public-vpn-000.opengw.net", 1195, "udp"),
    )
  }

  #[test]
  fn real_shape_fixture_rows_accepted_end_to_end() {
    let csv = format!(
      "{GATE_HEADER}{}\n{}\n",
      valid_fixture_row(),
      gate_row(
        "public-vpn-001",
        "203.0.113.11",
        876543,
        "Korea Republic of",
        "KR",
        &gate_ovpn("public-vpn-001.opengw.net", 443, "tcp"),
      ),
    );
    let servers = parse_gate_csv(&csv).unwrap();
    assert_eq!(servers.len(), 2);
    assert_eq!(servers[0].country, "jp");
    assert_eq!(servers[0].ip, "203.0.113.10");
    assert_eq!(servers[0].score, 1954321);
    assert_eq!(servers[1].country, "kr");

    // The decoded configs must survive the strict .ovpn parser too:
    // CSV acceptance alone never proves a row is safe to run.
    let jp = super::super::ovpn::parse_ovpn(&servers[0].config_text).unwrap();
    assert_eq!(jp.remotes.len(), 1);
    assert_eq!(jp.remotes[0].host, "public-vpn-000.opengw.net");
    assert_eq!(jp.remotes[0].port, 1195);
    assert_eq!(jp.remotes[0].proto, "udp");
    assert_eq!(jp.auth.as_deref(), Some("SHA1"));
    assert_eq!(jp.data_ciphers_fallback.as_deref(), Some("AES-128-CBC"));
    assert!(jp.cert_pem.is_some() && jp.key_pem.is_some());
    let kr = super::super::ovpn::parse_ovpn(&servers[1].config_text).unwrap();
    assert_eq!(kr.remotes[0].proto, "tcp");
    assert_eq!(kr.remotes[0].port, 443);
  }

  #[test]
  fn corrupt_base64_and_csv_rows_rejected() {
    let good_cfg = gate_ovpn("public-vpn-000.opengw.net", 1195, "udp");
    let non_utf8 =
      base64::engine::general_purpose::STANDARD.encode([0xffu8, 0xfe, 0xfd, 0xfc]);
    let corrupt_rows = [
      // Not base64 at all.
      gate_row_raw("h", "203.0.113.10", 1, "Japan", "JP", "!!!not-base64!!!"),
      // Truncated base64 (length % 4 == 1 is undecodable).
      gate_row_raw("h", "203.0.113.10", 1, "Japan", "JP", "Y2xpZW50Z"),
      // Valid base64, but the payload is not UTF-8 config text.
      gate_row_raw("h", "203.0.113.10", 1, "Japan", "JP", &non_utf8),
      // Empty config field.
      gate_row_raw("h", "203.0.113.10", 1, "Japan", "JP", ""),
      // Short row: config column missing entirely.
      "public-vpn-000,203.0.113.10,1,12,100,Japan,JP,3,4,5,6,2weeks,op,msg"
        .to_string(),
      // Unterminated quote swallows the rest of the row.
      format!(
        "public-vpn-000,203.0.113.10,1,12,100,Japan,JP,3,4,5,6,2weeks,\
         \"unterminated,msg,{}",
        base64::engine::general_purpose::STANDARD.encode(&good_cfg)
      ),
      // Unquoted comma in the message shifts the config out of column 14.
      format!(
        "public-vpn-000,203.0.113.10,1,12,100,Japan,JP,3,4,5,6,2weeks,\
         op,hello, world,{}",
        base64::engine::general_purpose::STANDARD.encode(&good_cfg)
      ),
    ];
    for row in &corrupt_rows {
      assert!(
        parse_gate_csv(&format!("{GATE_HEADER}{row}\n")).is_err(),
        "corrupt row accepted: {row}"
      );
    }
    // Mixed list: corrupt rows are dropped, the valid row survives.
    let mixed = format!(
      "{GATE_HEADER}{}\n{}\n",
      corrupt_rows[0],
      valid_fixture_row()
    );
    let servers = parse_gate_csv(&mixed).unwrap();
    assert_eq!(servers.len(), 1);
    assert_eq!(servers[0].ip, "203.0.113.10");
  }

  #[test]
  fn oversized_csv_field_and_config_rejected() {
    // Whole-CSV cap, with an otherwise valid header + row inside.
    let padded = format!(
      "{GATE_HEADER}{}\n{}",
      valid_fixture_row(),
      "x".repeat(MAX_CSV_BYTES)
    );
    assert!(parse_gate_csv(&padded).is_err());

    // One oversized field (operator) drops the row even though the
    // config itself is valid.
    let big_operator = format!(
      "public-vpn-000,203.0.113.10,1,12,100,Japan,JP,3,4,5,6,2weeks,{},msg,{}",
      "o".repeat(MAX_FIELD_BYTES + 1),
      base64::engine::general_purpose::STANDARD
        .encode(gate_ovpn("public-vpn-000.opengw.net", 1195, "udp")),
    );
    assert!(parse_gate_csv(&format!("{GATE_HEADER}{big_operator}\n")).is_err());

    // Config field under the field cap but decoding past the config cap.
    let big_config = format!(
      "{}\n#{}",
      gate_ovpn("public-vpn-000.opengw.net", 1195, "udp"),
      "p".repeat(super::super::ovpn::MAX_CONFIG_BYTES)
    );
    let row = gate_row("public-vpn-000", "203.0.113.10", 1, "Japan", "JP", &big_config);
    assert!(parse_gate_csv(&format!("{GATE_HEADER}{row}\n")).is_err());
    assert!(super::super::ovpn::parse_ovpn(&big_config).is_err());
  }

  #[test]
  fn fixture_configs_with_empty_ca_compression_private_remote_weak_cipher_rejected() {
    let base = gate_ovpn("public-vpn-000.opengw.net", 1195, "udp");
    let empty_ca = base.replace(
      &dummy_pem("ca", "CERTIFICATE", 0x11),
      "<ca>\n-----BEGIN CERTIFICATE-----\n-----END CERTIFICATE-----\n</ca>",
    );
    let no_ca_body = base.replace(&dummy_pem("ca", "CERTIFICATE", 0x11), "<ca>\n</ca>");
    let variants: Vec<(&str, String)> = vec![
      ("empty CA body", empty_ca),
      ("missing CA body", no_ca_body),
      ("comp-lzo", format!("{base}comp-lzo\n")),
      ("comp-lzo no", format!("{base}comp-lzo no\n")),
      ("compress lz4", format!("{base}compress lz4\n")),
      (
        "private remote 192.168/16",
        gate_ovpn("192.168.1.1", 1195, "udp"),
      ),
      ("private remote 10/8", gate_ovpn("10.0.0.5", 1195, "udp")),
      (
        "private remote 172.16/12",
        gate_ovpn("172.16.0.5", 1195, "udp"),
      ),
      ("CGNAT remote 100.64/10", gate_ovpn("100.64.0.5", 1195, "udp")),
      ("loopback remote", gate_ovpn("127.0.0.1", 1195, "udp")),
      (
        "weak cipher BF-CBC",
        base.replace("cipher AES-128-CBC", "cipher BF-CBC"),
      ),
      (
        "weak cipher DES-CBC",
        base.replace("cipher AES-128-CBC", "cipher DES-CBC"),
      ),
      (
        "weak cipher in data-ciphers",
        format!("{base}data-ciphers AES-256-GCM:BF-CBC\n"),
      ),
      (
        "cipher none",
        base.replace("cipher AES-128-CBC", "cipher none"),
      ),
    ];
    for (name, config) in &variants {
      // The CSV layer accepts the row (public IP, valid base64); the
      // .ovpn parser is the gate that must reject the config itself.
      let row = gate_row("public-vpn-000", "203.0.113.10", 1, "Japan", "JP", config);
      let servers = parse_gate_csv(&format!("{GATE_HEADER}{row}\n"))
        .unwrap_or_else(|e| panic!("{name}: CSV row unexpectedly rejected: {e}"));
      assert_eq!(servers.len(), 1, "{name}");
      assert!(
        super::super::ovpn::parse_ovpn(&servers[0].config_text).is_err(),
        "{name}: config accepted by .ovpn parser"
      );
    }
  }
}
