//! Per-account VPN (Windows-first). Isolated from the rest of the manager
//! so the fork stays easy to rebase on upstream: the manager only asks
//! this module for a loopback proxy URL per account and feeds it into the
//! existing WebView2 `--proxy-server` path.
//!
//! Stage 1: versioned network field + sing-box consent/download/hash.
//! Stage 2: VPNGate tunnel core (bounded race, strict parser, watchdog
//! support, fail-closed). Custom .ovpn import and Broadcast wait for the
//! empirical two-account gate.

pub mod engine;
pub mod network;
pub mod ovpn;
pub mod tunnel;
pub mod vpngate;

pub use engine::{VpnEngine, VpnEngineStatus};
pub use network::AccountNetwork;
pub use tunnel::{TunnelInfo, VpnTestResult, VpnTunnelStatus};

use std::path::{Path, PathBuf};
use tunnel::TunnelCore;

pub struct VpnManager {
  user_data_dir: PathBuf,
  engine: VpnEngine,
  core: TunnelCore,
}

impl VpnManager {
  pub fn new(user_data_dir: &Path) -> Self {
    Self {
      user_data_dir: user_data_dir.to_path_buf(),
      engine: VpnEngine::new(user_data_dir),
      core: TunnelCore::new(user_data_dir.to_path_buf()),
    }
  }

  pub fn user_data_dir(&self) -> &Path {
    &self.user_data_dir
  }

  pub fn engine_status(&self, consent: bool) -> VpnEngineStatus {
    self.engine.status(consent)
  }

  pub async fn install_engine(&self, consent: bool) -> Result<VpnEngineStatus, String> {
    self.engine.install(consent).await
  }

  pub fn remove_engine(&self) -> Result<(), String> {
    self.core.stop_all();
    self.engine.remove()
  }

  /// Consent gate + hash verification before every tunnel start. Without
  /// recorded consent nothing executes, even if files are present.
  fn verified_exe(&self, consent: bool) -> Result<PathBuf, String> {
    if !consent {
      return Err(
        "The VPN engine has not been approved for download yet. Please choose a VPN country in the account settings and confirm the sing-box download (direct connection blocked)"
          .into(),
      );
    }
    self.engine.verify().map_err(|e| format!("{e} (direct connection blocked)"))
  }

  pub async fn start_account(
    &self,
    consent: bool,
    account_id: &str,
    network: &AccountNetwork,
  ) -> Result<TunnelInfo, String> {
    let exe = self.verified_exe(consent)?;
    self.core.start_account(&exe, account_id, network).await
  }

  pub async fn test_country(&self, consent: bool, country: &str) -> Result<VpnTestResult, String> {
    let exe = self.verified_exe(consent)?;
    self.core.test_country(&exe, country).await
  }

  pub fn stop_account(&self, account_id: &str) {
    self.core.stop_account(account_id);
  }

  pub fn stop_all(&self) {
    self.core.stop_all();
  }

  pub fn is_alive(&self, account_id: &str) -> bool {
    self.core.is_alive(account_id)
  }

  pub fn statuses(&self) -> Vec<VpnTunnelStatus> {
    self.core.statuses()
  }

  pub fn mark_bad(&self, ip: &str) {
    self.core.mark_bad(ip);
  }
}
