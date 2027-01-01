//! VPNGate tunnel core: one userspace sing-box process per account,
//! bounded candidate race, probe-verified before the account view may
//! open, fail-closed on every error path. The account WebView only ever
//! sees a loopback SOCKS5 proxy; if the tunnel dies the proxy dies with
//! it and traffic stops instead of going direct.

use super::engine::harden_dir_acl;
use super::network::AccountNetwork;
use super::ovpn::{parse_ovpn, singbox_config, Remote};
use super::vpngate::{fetch_gate_servers, select_candidates, GateServer, CACHE_TTL};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Probe endpoint, fetched only through the candidate tunnel proxy with
/// no account data. Returns the exit IP/country as seen through the
/// tunnel. Documented in PRIVACY.md. Never fetched direct.
pub const PROBE_URL: &str = "https://www.cloudflare.com/cdn-cgi/trace";
/// Sticky + at most 2 more candidates race at once (Mei's bound).
pub const MAX_RACE_CANDIDATES: usize = 3;
/// Total budget for one tunnel start, all candidates included.
pub const RACE_BUDGET: Duration = Duration::from_secs(35);
/// Simultaneous account tunnels (warm views cap at 8; VPN is heavier).
pub const MAX_CONCURRENT_TUNNELS: usize = 6;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VpnTunnelStatus {
  pub account_id: String,
  pub country: String,
  pub server_ip: String,
  pub exit_ip: String,
  pub exit_country: Option<String>,
  pub started_at_ms: i64,
}

#[derive(Debug, Clone)]
pub struct TunnelInfo {
  pub country: String,
  pub server_ip: String,
  pub exit_ip: String,
  pub exit_country: Option<String>,
  pub latency_ms: i64,
  /// socks5://user:pass@127.0.0.1:port for the existing relay path.
  pub proxy_url: String,
  /// True when the sticky server changed (exit IP likely changed too).
  pub exit_changed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VpnTestResult {
  pub ok: bool,
  pub country: String,
  pub exit_ip: Option<String>,
  pub exit_country: Option<String>,
  pub server_ip: Option<String>,
  pub latency_ms: i64,
  pub message: String,
}

pub struct Tunnel {
  account_id: String,
  country: String,
  server_ip: String,
  exit: Mutex<(String, Option<String>)>,
  port: u16,
  username: String,
  password: String,
  child: Mutex<Option<Child>>,
  config_path: PathBuf,
  log_path: PathBuf,
  started_at_ms: i64,
  permit: Mutex<Option<tokio::sync::OwnedSemaphorePermit>>,
}

impl Tunnel {
  pub fn proxy_url(&self) -> String {
    format!("socks5://{}:{}@127.0.0.1:{}", self.username, self.password, self.port)
  }

  pub fn exit_info(&self) -> (String, Option<String>) {
    self.exit.lock().unwrap().clone()
  }

  pub fn status(&self) -> VpnTunnelStatus {
    let (exit_ip, exit_country) = self.exit_info();
    VpnTunnelStatus {
      account_id: self.account_id.clone(),
      country: self.country.clone(),
      server_ip: self.server_ip.clone(),
      exit_ip,
      exit_country,
      started_at_ms: self.started_at_ms,
    }
  }

  pub fn is_alive(&self) -> bool {
    let mut guard = self.child.lock().unwrap();
    match guard.as_mut() {
      Some(child) => matches!(child.try_wait(), Ok(None)),
      None => false,
    }
  }

  pub fn stop(&self) {
    if let Some(mut child) = self.child.lock().unwrap().take() {
      let _ = child.kill();
      let _ = child.wait();
    }
    // Temp config holds the loopback credentials; log may hold server
    // addresses. Both die with the tunnel, never linger.
    let _ = fs::remove_file(&self.config_path);
    let _ = fs::remove_file(&self.log_path);
  }
}

impl Drop for Tunnel {
  fn drop(&mut self) {
    self.stop();
  }
}

struct Candidate {
  server: GateServer,
  #[allow(dead_code)]
  remote: Remote,
  tunnel: Arc<Tunnel>,
}

pub struct TunnelCore {
  user_data_dir: PathBuf,
  tunnels: Mutex<HashMap<String, Arc<Tunnel>>>,
  starting: Mutex<HashSet<String>>,
  bad_ips: Mutex<HashMap<String, Instant>>,
  csv_cache: Mutex<Option<(Instant, Vec<GateServer>)>>,
  semaphore: Arc<tokio::sync::Semaphore>,
}

impl TunnelCore {
  pub fn new(user_data_dir: PathBuf) -> Self {
    Self {
      user_data_dir,
      tunnels: Mutex::new(HashMap::new()),
      starting: Mutex::new(HashSet::new()),
      bad_ips: Mutex::new(HashMap::new()),
      csv_cache: Mutex::new(None),
      semaphore: Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_TUNNELS)),
    }
  }

  pub fn statuses(&self) -> Vec<VpnTunnelStatus> {
    self
      .tunnels
      .lock()
      .unwrap()
      .values()
      .filter(|t| t.is_alive())
      .map(|t| t.status())
      .collect()
  }

  pub fn is_alive(&self, account_id: &str) -> bool {
    self
      .tunnels
      .lock()
      .unwrap()
      .get(account_id)
      .map(|t| t.is_alive())
      .unwrap_or(false)
  }

  pub fn stop_account(&self, account_id: &str) {
    if let Some(tunnel) = self.tunnels.lock().unwrap().remove(account_id) {
      tunnel.stop();
    }
  }

  pub fn stop_all(&self) {
    let tunnels: Vec<Arc<Tunnel>> = self.tunnels.lock().unwrap().drain().map(|(_, t)| t).collect();
    for tunnel in tunnels {
      tunnel.stop();
    }
  }

  pub fn mark_bad(&self, ip: &str) {
    self.bad_ips.lock().unwrap().insert(ip.to_string(), Instant::now());
  }

  async fn gate_servers(&self) -> Result<Vec<GateServer>, String> {
    {
      let cache = self.csv_cache.lock().unwrap();
      if let Some((at, rows)) = &*cache {
        if at.elapsed() < CACHE_TTL {
          return Ok(rows.clone());
        }
      }
    }
    let rows = fetch_gate_servers().await?;
    *self.csv_cache.lock().unwrap() = Some((Instant::now(), rows.clone()));
    Ok(rows)
  }

  fn spawn_candidate(
    &self,
    exe: &std::path::Path,
    account_id: &str,
    server: &GateServer,
  ) -> Result<Candidate, String> {
    let parsed = parse_ovpn(&server.config_text)?;
    let remote = parsed.remotes[0].clone();
    let port = free_loopback_port()?;
    let username = format!("muse{}", random_hex(6));
    let password = random_hex(24);
    let config = singbox_config(
      &parsed,
      &server.ip,
      &remote,
      port,
      &username,
      &password,
      "vpn",
      "vpn",
    );
    let tmp_dir = self.user_data_dir.join("vpn").join("tmp");
    if !tmp_dir.exists() {
      fs::create_dir_all(&tmp_dir).map_err(|e| format!("Failed to create the VPN temporary directory: {e}"))?;
      harden_dir_acl(&tmp_dir);
    }
    let id = uuid::Uuid::new_v4().to_string();
    let config_path = tmp_dir.join(format!("{id}.json"));
    let log_path = tmp_dir.join(format!("{id}.log"));
    fs::write(&config_path, serde_json::to_string(&config).unwrap())
      .map_err(|e| format!("Failed to write the VPN configuration: {e}"))?;
    let log_file = fs::File::create(&log_path).map_err(|e| format!("Failed to create the VPN log: {e}"))?;
    let mut cmd = Command::new(exe);
    cmd
      .args(["run", "-c"])
      .arg(&config_path)
      .stdin(Stdio::null())
      .stdout(Stdio::from(log_file.try_clone().map_err(|e| e.to_string())?))
      .stderr(Stdio::from(log_file));
    #[cfg(windows)]
    {
      use std::os::windows::process::CommandExt;
      cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }
    let child = match cmd.spawn() {
      Ok(child) => child,
      Err(e) => {
        let _ = fs::remove_file(&config_path);
        let _ = fs::remove_file(&log_path);
        return Err(format!("Failed to start the VPN engine: {e}"));
      }
    };
    assign_to_job(&child);
    Ok(Candidate {
      server: server.clone(),
      remote,
      tunnel: Arc::new(Tunnel {
        account_id: account_id.to_string(),
        country: server.country.clone(),
        server_ip: server.ip.clone(),
        exit: Mutex::new((String::new(), None)),
        port,
        username,
        password,
        child: Mutex::new(Some(child)),
        config_path,
        log_path,
        started_at_ms: crate::models::now_ms(),
        permit: Mutex::new(None),
      }),
    })
  }

  /// Races at most MAX_RACE_CANDIDATES servers within RACE_BUDGET.
  /// Winner is probe-verified; losers are cancelled immediately.
  async fn race(
    &self,
    exe: &std::path::Path,
    account_id: &str,
    country: &str,
    last_good: Option<&str>,
  ) -> Result<(Arc<Tunnel>, i64), String> {
    let servers = self.gate_servers().await?;
    let candidates = {
      let bad = self.bad_ips.lock().unwrap();
      select_candidates(&servers, country, last_good, &bad, Instant::now(), MAX_RACE_CANDIDATES)
    };
    if candidates.is_empty() {
      return Err(format!(
        "VPN Gate currently has no available {} servers. Please choose another country or try again later (direct connection blocked)",
        country.to_ascii_uppercase()
      ));
    }
    let mut spawned: Vec<Candidate> = Vec::new();
    for server in &candidates {
      match self.spawn_candidate(exe, account_id, server) {
        Ok(candidate) => spawned.push(candidate),
        Err(_) => self.mark_bad(&server.ip),
      }
    }
    if spawned.is_empty() {
      return Err("All VPN server configurations were rejected by security validation (direct connection blocked)".into());
    }

    let deadline = Instant::now() + RACE_BUDGET;
    let (tx, mut rx) = tokio::sync::mpsc::channel::<(usize, ProbeOk)>(MAX_RACE_CANDIDATES);
    for (idx, candidate) in spawned.iter().enumerate() {
      let tx = tx.clone();
      let proxy_url = candidate.tunnel.proxy_url();
      let tunnel = Arc::clone(&candidate.tunnel);
      tokio::spawn(async move {
        loop {
          if Instant::now() >= deadline || !tunnel.is_alive() {
            return;
          }
          let remaining = deadline.saturating_duration_since(Instant::now());
          if let Ok(ok) = probe_through_proxy(&proxy_url, remaining.min(Duration::from_secs(8))).await {
            let _ = tx.send((idx, ok)).await;
            return;
          }
          tokio::time::sleep(Duration::from_millis(700)).await;
        }
      });
    }
    drop(tx);

    let winner = tokio::time::timeout(RACE_BUDGET + Duration::from_secs(2), rx.recv())
      .await
      .ok()
      .flatten();
    match winner {
      Some((idx, ok)) => {
        let mut winner_tunnel = None;
        for (i, candidate) in spawned.into_iter().enumerate() {
          if i == idx {
            winner_tunnel = Some(candidate.tunnel);
          } else {
            if !candidate.tunnel.is_alive() {
              self.mark_bad(&candidate.server.ip);
            }
            candidate.tunnel.stop();
          }
        }
        let tunnel = winner_tunnel.unwrap();
        *tunnel.exit.lock().unwrap() = (ok.exit_ip, ok.exit_country);
        Ok((tunnel, ok.latency_ms))
      }
      None => {
        for candidate in spawned {
          self.mark_bad(&candidate.server.ip);
          candidate.tunnel.stop();
        }
        Err(format!(
          "VPN connection failed: none of the {} servers responded within {} seconds. Please try again or choose another country (direct connection blocked)",
          country.to_ascii_uppercase(),
          RACE_BUDGET.as_secs()
        ))
      }
    }
  }

  /// Starts (or reuses) the account's tunnel. Consent and engine hash
  /// are verified by the caller/VpnManager before this runs.
  pub async fn start_account(
    &self,
    exe: &std::path::Path,
    account_id: &str,
    network: &AccountNetwork,
  ) -> Result<TunnelInfo, String> {
    let country = network
      .supported_vpngate_country()
      .ok_or_else(|| "Unsupported VPN configuration (direct connection blocked)".to_string())?
      .to_string();
    let last_good = network
      .vpn
      .as_ref()
      .and_then(|v| v.last_good_server.clone());
    if let Some(existing) = self.tunnels.lock().unwrap().get(account_id).cloned() {
      if existing.country == country && existing.is_alive() {
        let (exit_ip, exit_country) = existing.exit_info();
        return Ok(TunnelInfo {
          country: existing.country.clone(),
          server_ip: existing.server_ip.clone(),
          exit_ip,
          exit_country,
          latency_ms: 0,
          proxy_url: existing.proxy_url(),
          exit_changed: false,
        });
      }
      self.stop_account(account_id);
    }
    {
      let mut starting = self.starting.lock().unwrap();
      if !starting.insert(account_id.to_string()) {
        return Err("This account's VPN is already connecting; please wait".into());
      }
    }
    let result = self.start_account_inner(exe, account_id, &country, last_good.as_deref()).await;
    self.starting.lock().unwrap().remove(account_id);
    result
  }

  async fn start_account_inner(
    &self,
    exe: &std::path::Path,
    account_id: &str,
    country: &str,
    last_good: Option<&str>,
  ) -> Result<TunnelInfo, String> {
    let permit = self
      .semaphore
      .clone()
      .try_acquire_owned()
      .map_err(|_| format!("The limit of {MAX_CONCURRENT_TUNNELS} simultaneous VPN tunnels has been reached; please disconnect another VPN account first"))?;
    let (tunnel, latency_ms) = self.race(exe, account_id, country, last_good).await?;
    let (exit_ip, exit_country) = tunnel.exit_info();
    let info = TunnelInfo {
      country: tunnel.country.clone(),
      server_ip: tunnel.server_ip.clone(),
      exit_ip,
      exit_country,
      latency_ms,
      proxy_url: tunnel.proxy_url(),
      exit_changed: last_good.map(|prev| prev != tunnel.server_ip).unwrap_or(false),
    };
    *tunnel.permit.lock().unwrap() = Some(permit);
    self.tunnels.lock().unwrap().insert(account_id.to_string(), tunnel);
    Ok(info)
  }

  /// Temporary tunnel for the UI Test button; always torn down.
  pub async fn test_country(
    &self,
    exe: &std::path::Path,
    country: &str,
  ) -> Result<VpnTestResult, String> {
    let country = super::network::sanitize_country_code(country);
    if country.is_empty() {
      return Err("Please choose a VPN country".into());
    }
    let _permit = self
      .semaphore
      .clone()
      .try_acquire_owned()
      .map_err(|_| format!("The limit of {MAX_CONCURRENT_TUNNELS} simultaneous VPN tunnels has been reached"))?;
    let test_id = format!("test-{}", uuid::Uuid::new_v4());
    match self.race(exe, &test_id, &country, None).await {
      Ok((tunnel, latency_ms)) => {
        let (exit_ip, exit_country) = tunnel.exit_info();
        let result = VpnTestResult {
          ok: true,
          country: country.clone(),
          exit_ip: Some(exit_ip),
          exit_country,
          server_ip: Some(tunnel.server_ip.clone()),
          latency_ms,
          message: "VPN connection is working".into(),
        };
        tunnel.stop();
        Ok(result)
      }
      Err(message) => Ok(VpnTestResult {
        ok: false,
        country,
        exit_ip: None,
        exit_country: None,
        server_ip: None,
        latency_ms: 0,
        message,
      }),
    }
  }
}

struct ProbeOk {
  exit_ip: String,
  exit_country: Option<String>,
  latency_ms: i64,
}

pub fn parse_probe_trace(body: &str) -> Result<(String, Option<String>), String> {
  let mut ip: Option<std::net::IpAddr> = None;
  let mut country: Option<String> = None;
  for line in body.lines() {
    let Some((key, value)) = line.split_once('=') else { continue };
    match key.trim() {
      "ip" => ip = value.trim().parse().ok(),
      "loc" => {
        let code = value.trim().to_ascii_uppercase();
        if code.len() == 2 && code.bytes().all(|b| b.is_ascii_alphabetic()) && code != "XX" {
          country = Some(code);
        }
      }
      _ => {}
    }
  }
  match ip {
    Some(addr) => Ok((addr.to_string(), country)),
    None => Err("Invalid probe response".into()),
  }
}

async fn probe_through_proxy(proxy_url: &str, timeout: Duration) -> Result<ProbeOk, String> {
  // socks5h: DNS resolution happens inside the tunnel, never locally.
  let reqwest_proxy = proxy_url.replacen("socks5://", "socks5h://", 1);
  let client = reqwest::Client::builder()
    .proxy(reqwest::Proxy::all(&reqwest_proxy).map_err(|_| "Invalid probe proxy".to_string())?)
    .timeout(timeout)
    .build()
    .map_err(|_| "Failed to create the probe client".to_string())?;
  let start = Instant::now();
  let resp = client
    .get(PROBE_URL)
    .send()
    .await
    .map_err(|_| "Probe request failed".to_string())?;
  if !resp.status().is_success() {
    return Err("Probe endpoint returned an error".into());
  }
  let body = resp.text().await.map_err(|_| "Failed to read the probe response".to_string())?;
  if body.len() > 8192 {
    return Err("Probe response is too large".into());
  }
  let (exit_ip, exit_country) = parse_probe_trace(&body)?;
  Ok(ProbeOk {
    exit_ip,
    exit_country,
    latency_ms: start.elapsed().as_millis() as i64,
  })
}

fn free_loopback_port() -> Result<u16, String> {
  let listener = std::net::TcpListener::bind(("127.0.0.1", 0))
    .map_err(|e| format!("Failed to allocate a local VPN port: {e}"))?;
  listener
    .local_addr()
    .map(|a| a.port())
    .map_err(|e| format!("Failed to allocate a local VPN port: {e}"))
}

fn random_hex(bytes: usize) -> String {
  use rand::RngCore;
  let mut buf = vec![0u8; bytes];
  rand::rngs::OsRng.fill_bytes(&mut buf);
  buf.iter().map(|b| format!("{b:02x}")).collect()
}

/// Ties sing-box to a Windows Job Object with KILL_ON_JOB_CLOSE so the
/// tunnel process dies with MuseSwitcher even on crash/Task Manager
/// kill. Best-effort: failure leaves the watchdog + stop paths in charge.
fn assign_to_job(child: &Child) {
  #[cfg(windows)]
  {
    use std::os::windows::io::AsRawHandle;
    use std::sync::OnceLock;
    static JOB: OnceLock<isize> = OnceLock::new();
    #[link(name = "kernel32")]
    extern "system" {
      fn CreateJobObjectW(attrs: *mut std::ffi::c_void, name: *const u16) -> isize;
      fn SetInformationJobObject(
        job: isize,
        class: i32,
        info: *const std::ffi::c_void,
        len: u32,
      ) -> i32;
      fn AssignProcessToJobObject(job: isize, process: isize) -> i32;
    }
    let job = *JOB.get_or_init(|| unsafe {
      let job = CreateJobObjectW(std::ptr::null_mut(), std::ptr::null());
      if job != 0 {
        // JOBOBJECT_EXTENDED_LIMIT_INFORMATION is 144 bytes on x64;
        // LimitFlags sits at offset 16. 0x2000 = KILL_ON_JOB_CLOSE.
        let mut info = [0u8; 144];
        info[16..20].copy_from_slice(&0x2000u32.to_le_bytes());
        SetInformationJobObject(job, 9, info.as_ptr() as *const std::ffi::c_void, 144);
      }
      job
    });
    if job != 0 {
      unsafe {
        AssignProcessToJobObject(job, child.as_raw_handle() as isize);
      }
    }
  }
  #[cfg(not(windows))]
  {
    let _ = child;
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn probe_trace_parsing() {
    let (ip, cc) = parse_probe_trace("fl=1\nip=203.0.113.5\nloc=JP\n").unwrap();
    assert_eq!(ip, "203.0.113.5");
    assert_eq!(cc.as_deref(), Some("JP"));
    assert!(parse_probe_trace("ip=not-an-ip\n").is_err());
    assert!(parse_probe_trace("<html>sign in</html>").is_err());
    let (_, cc) = parse_probe_trace("ip=203.0.113.5\nloc=XX\n").unwrap();
    assert_eq!(cc, None);
  }

  #[test]
  fn race_bounds_are_mei_approved_values() {
    assert_eq!(MAX_RACE_CANDIDATES, 3);
    assert!(RACE_BUDGET <= Duration::from_secs(60));
    assert!(MAX_CONCURRENT_TUNNELS <= 8);
  }
}
