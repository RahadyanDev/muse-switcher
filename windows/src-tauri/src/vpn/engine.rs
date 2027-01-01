//! sing-box engine delivery: download on first use, explicit consent,
//! pinned SHA-256, no silent updates, re-verified before every run.
//!
//! sing-box (github.com/SagerNet/sing-box, GPL-3.0) is a separate program
//! MuseSwitcher launches as a child process; it is never bundled or
//! linked. The pin below matches CloakBrowser's `engines.py` pin for
//! sing-box 1.14.10 windows-amd64; the zip hash was re-verified against
//! the official GitHub release asset on 2026-12-31 and the exe/dll hashes
//! were taken from that verified zip, so an installed engine can be
//! re-hashed before every tunnel start without trusting the folder.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

pub const SING_BOX_VERSION: &str = "1.14.10";
pub const SING_BOX_ZIP_URL: &str = "https://github.com/SagerNet/sing-box/releases/download/v1.14.10/sing-box-1.14.10-windows-amd64.zip";
pub const SING_BOX_ZIP_SHA256: &str =
  "d7511909646e200c4e37ca518755d9c111d890eb41db7314e88c92c5f8005a77";
pub const SING_BOX_EXE_SHA256: &str =
  "60b7336156e510111d69ebe58a82d3cef4f96450ee1c4aa65927bd2c4bf4f663";
pub const SING_BOX_DLL_SHA256: &str =
  "605af9efeb8daeab3926f6c3f34e0f075edf31645e2952be2e2a5dca13a97fc2";
/// Hard cap for the release zip (~30 MB today); anything larger is not
/// the pinned artifact, whatever the hash check would say later.
const MAX_ZIP_BYTES: u64 = 96 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VpnEngineStatus {
  pub supported: bool,
  pub installed: bool,
  /// Installed files match the pinned hashes right now.
  pub verified: bool,
  pub consent: bool,
  pub version: String,
  pub download_url: String,
}

pub struct VpnEngine {
  dir: PathBuf,
}

impl VpnEngine {
  pub fn new(user_data_dir: &Path) -> Self {
    Self { dir: user_data_dir.join("vpn").join(format!("sing-box-{SING_BOX_VERSION}")) }
  }

  pub fn exe_path(&self) -> PathBuf {
    self.dir.join("sing-box.exe")
  }

  fn dll_path(&self) -> PathBuf {
    self.dir.join("libcronet.dll")
  }

  pub fn status(&self, consent: bool) -> VpnEngineStatus {
    let installed = self.exe_path().is_file() && self.dll_path().is_file();
    VpnEngineStatus {
      supported: cfg!(windows),
      installed,
      verified: installed && self.verify().is_ok(),
      consent,
      version: SING_BOX_VERSION.to_string(),
      download_url: SING_BOX_ZIP_URL.to_string(),
    }
  }

  /// Hash-verifies the installed exe+dll. Called before every tunnel
  /// start: a tampered or half-replaced engine must never execute.
  pub fn verify(&self) -> Result<PathBuf, String> {
    if !cfg!(windows) {
      return Err("VPN 引擎目前仅支持 Windows".into());
    }
    let exe = self.exe_path();
    if !exe.is_file() || !self.dll_path().is_file() {
      return Err("VPN 引擎尚未下载".into());
    }
    if sha256_file(&exe)? != SING_BOX_EXE_SHA256
      || sha256_file(&self.dll_path())? != SING_BOX_DLL_SHA256
    {
      return Err("VPN 引擎文件校验失败（SHA-256 不匹配），已拒绝运行。请删除后重新下载。".into());
    }
    Ok(exe)
  }

  /// Downloads and installs the pinned engine. `consent` must come from
  /// an explicit user confirmation in the UI; without it nothing is
  /// fetched or executed.
  pub async fn install(&self, consent: bool) -> Result<VpnEngineStatus, String> {
    if !consent {
      return Err("下载 VPN 引擎需要你的明确同意".into());
    }
    if !cfg!(windows) {
      return Err("VPN 引擎目前仅支持 Windows".into());
    }
    if self.verify().is_ok() {
      return Ok(self.status(true));
    }
    let parent = self
      .dir
      .parent()
      .ok_or_else(|| "VPN 引擎目录无效".to_string())?
      .to_path_buf();
    fs::create_dir_all(&parent).map_err(|e| format!("创建 VPN 目录失败：{e}"))?;
    harden_dir_acl(&parent);
    // Must keep the .zip extension: Expand-Archive refuses other names.
    let tmp_zip = parent.join(format!("sing-box-{SING_BOX_VERSION}.download.zip"));
    let download = download_capped(SING_BOX_ZIP_URL, &tmp_zip).await;
    let zip_hash = match download {
      Ok(hash) => hash,
      Err(e) => {
        let _ = fs::remove_file(&tmp_zip);
        return Err(e);
      }
    };
    if zip_hash != SING_BOX_ZIP_SHA256 {
      let _ = fs::remove_file(&tmp_zip);
      return Err("VPN 引擎下载校验失败（SHA-256 不匹配），已丢弃该文件".into());
    }
    let extract_dir = parent.join(format!("sing-box-{SING_BOX_VERSION}.extract"));
    let _ = fs::remove_dir_all(&extract_dir);
    let extracted = extract_zip_windows(&tmp_zip, &extract_dir);
    let _ = fs::remove_file(&tmp_zip);
    extracted?;
    let inner = extract_dir.join(format!("sing-box-{SING_BOX_VERSION}-windows-amd64"));
    let _ = fs::remove_dir_all(&self.dir);
    fs::create_dir_all(&self.dir).map_err(|e| format!("创建 VPN 引擎目录失败：{e}"))?;
    for name in ["sing-box.exe", "libcronet.dll", "LICENSE"] {
      let src = inner.join(name);
      if src.is_file() {
        fs::copy(&src, self.dir.join(name))
          .map_err(|e| format!("安装 VPN 引擎文件失败：{e}"))?;
      }
    }
    let _ = fs::remove_dir_all(&extract_dir);
    harden_dir_acl(&self.dir);
    // The zip hash matched, but verify the extracted files too: what we
    // execute later is the exe, not the zip.
    self.verify()?;
    Ok(self.status(true))
  }

  /// Removes the downloaded engine. Callers must stop tunnels first.
  pub fn remove(&self) -> Result<(), String> {
    if self.dir.exists() {
      fs::remove_dir_all(&self.dir).map_err(|e| format!("删除 VPN 引擎失败：{e}"))?;
    }
    Ok(())
  }
}

fn sha256_file(path: &Path) -> Result<String, String> {
  let mut file = fs::File::open(path).map_err(|e| format!("读取 VPN 引擎失败：{e}"))?;
  let mut hasher = Sha256::new();
  let mut buf = [0u8; 64 * 1024];
  loop {
    let n = file.read(&mut buf).map_err(|e| format!("读取 VPN 引擎失败：{e}"))?;
    if n == 0 {
      break;
    }
    hasher.update(&buf[..n]);
  }
  Ok(hex(&hasher.finalize()))
}

fn hex(bytes: &[u8]) -> String {
  bytes.iter().map(|b| format!("{b:02x}")).collect()
}

async fn download_capped(url: &str, dest: &Path) -> Result<String, String> {
  use futures_util::StreamExt;
  use std::io::Write;
  let client = reqwest::Client::builder()
    .timeout(std::time::Duration::from_secs(300))
    .build()
    .map_err(|_| "创建下载客户端失败".to_string())?;
  let resp = client
    .get(url)
    .send()
    .await
    .map_err(|_| "VPN 引擎下载失败：网络错误".to_string())?;
  if !resp.status().is_success() {
    return Err(format!("VPN 引擎下载失败：HTTP {}", resp.status().as_u16()));
  }
  if resp.content_length().map(|n| n > MAX_ZIP_BYTES).unwrap_or(false) {
    return Err("VPN 引擎下载文件异常过大，已中止".into());
  }
  let mut file = fs::File::create(dest).map_err(|e| format!("保存 VPN 引擎失败：{e}"))?;
  let mut hasher = Sha256::new();
  let mut total: u64 = 0;
  let mut stream = resp.bytes_stream();
  while let Some(chunk) = stream.next().await {
    let chunk = chunk.map_err(|_| "VPN 引擎下载中断".to_string())?;
    total += chunk.len() as u64;
    if total > MAX_ZIP_BYTES {
      drop(file);
      let _ = fs::remove_file(dest);
      return Err("VPN 引擎下载文件异常过大，已中止".into());
    }
    hasher.update(&chunk);
    file.write_all(&chunk).map_err(|e| format!("保存 VPN 引擎失败：{e}"))?;
  }
  Ok(hex(&hasher.finalize()))
}

/// Extracts with the built-in Windows Expand-Archive. The zip has already
/// passed the pinned SHA-256 check, so its contents are the official
/// release; paths are passed via environment variables, never interpolated
/// into the command string.
fn extract_zip_windows(zip: &Path, dest: &Path) -> Result<(), String> {
  #[cfg(windows)]
  {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let output = std::process::Command::new("powershell.exe")
      .args([
        "-NoProfile",
        "-NonInteractive",
        "-Command",
        "Expand-Archive -LiteralPath $env:MUSE_VPN_ZIP -DestinationPath $env:MUSE_VPN_DEST -Force",
      ])
      .env("MUSE_VPN_ZIP", zip)
      .env("MUSE_VPN_DEST", dest)
      .creation_flags(CREATE_NO_WINDOW)
      .output()
      .map_err(|e| format!("解压 VPN 引擎失败：{e}"))?;
    if output.status.success() {
      Ok(())
    } else {
      let detail = String::from_utf8_lossy(&output.stderr);
      let detail = detail.trim().lines().next().unwrap_or("").trim();
      if detail.is_empty() {
        Err("解压 VPN 引擎失败".into())
      } else {
        Err(format!("解压 VPN 引擎失败：{detail}"))
      }
    }
  }
  #[cfg(not(windows))]
  {
    let _ = (zip, dest);
    Err("VPN 引擎目前仅支持 Windows".into())
  }
}

/// Best-effort: restrict a directory under the user profile to the current
/// user (the profile already inherits user-only ACLs; this removes any
/// inherited grants a shared machine may have added). Failure is not
/// fatal: the pinned hash check is the integrity boundary.
pub fn harden_dir_acl(dir: &Path) {
  #[cfg(windows)]
  {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let user = std::process::Command::new("whoami.exe")
      .creation_flags(CREATE_NO_WINDOW)
      .output()
      .ok()
      .and_then(|o| String::from_utf8(o.stdout).ok())
      .map(|s| s.trim().to_string())
      .filter(|s| !s.is_empty() && !s.contains('"'));
    let Some(user) = user else { return };
    let _ = std::process::Command::new("icacls.exe")
      .arg(dir)
      .args(["/inheritance:r", "/grant:r", &format!("{user}:(OI)(CI)F")])
      .creation_flags(CREATE_NO_WINDOW)
      .status();
  }
  #[cfg(not(windows))]
  {
    let _ = dir;
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn pins_are_well_formed() {
    for hash in [SING_BOX_ZIP_SHA256, SING_BOX_EXE_SHA256, SING_BOX_DLL_SHA256] {
      assert_eq!(hash.len(), 64);
      assert!(hash.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()));
    }
    assert!(SING_BOX_ZIP_URL.contains(SING_BOX_VERSION));
  }

  #[test]
  fn verify_rejects_missing_and_tampered_engine() {
    let base = std::env::temp_dir().join(format!("muse-vpn-engine-test-{}", uuid::Uuid::new_v4()));
    let engine = VpnEngine::new(&base);
    assert!(!engine.status(false).installed);
    assert!(engine.verify().is_err());
    fs::create_dir_all(&engine.dir).unwrap();
    fs::write(engine.exe_path(), b"not sing-box").unwrap();
    fs::write(engine.dll_path(), b"not cronet").unwrap();
    assert!(engine.status(true).installed);
    assert!(!engine.status(true).verified);
    assert!(engine.verify().is_err());
    engine.remove().unwrap();
    assert!(!engine.dir.exists());
    let _ = fs::remove_dir_all(&base);
  }

  #[tokio::test]
  async fn install_without_consent_downloads_nothing() {
    let base = std::env::temp_dir().join(format!("muse-vpn-engine-test-{}", uuid::Uuid::new_v4()));
    let engine = VpnEngine::new(&base);
    assert!(engine.install(false).await.is_err());
    assert!(!base.exists());
  }
}
