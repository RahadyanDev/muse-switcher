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
    return Err("VPN Gate 服务器列表过大，已拒绝".into());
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
      Ok(bytes) if bytes.len() <= super::ovpn::MAX_CONFIG_BYTES => bytes,
      _ => continue,
    };
    let Ok(config_text) = String::from_utf8(config_bytes) else { continue };
    servers.push(GateServer {
      country: country_raw.to_ascii_lowercase(),
      ip: ip_addr.to_string(),
      score,
      config_text,
    });
  }
  if servers.is_empty() {
    return Err("VPN Gate 服务器列表为空或格式异常".into());
  }
  Ok(servers)
}

pub async fn fetch_gate_servers() -> Result<Vec<GateServer>, String> {
  use futures_util::StreamExt;
  let client = reqwest::Client::builder()
    .timeout(Duration::from_secs(25))
    .user_agent("Mozilla/5.0")
    .build()
    .map_err(|_| "创建网络客户端失败".to_string())?;
  let resp = client
    .get(VPNGATE_API_URL)
    .send()
    .await
    .map_err(|_| "无法获取 VPN Gate 服务器列表（网络错误）".to_string())?;
  if !resp.status().is_success() {
    return Err(format!("VPN Gate 服务器列表请求失败：HTTP {}", resp.status().as_u16()));
  }
  let mut body: Vec<u8> = Vec::new();
  let mut stream = resp.bytes_stream();
  while let Some(chunk) = stream.next().await {
    let chunk = chunk.map_err(|_| "VPN Gate 服务器列表下载中断".to_string())?;
    if body.len() + chunk.len() > MAX_CSV_BYTES {
      return Err("VPN Gate 服务器列表过大，已拒绝".into());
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
}
