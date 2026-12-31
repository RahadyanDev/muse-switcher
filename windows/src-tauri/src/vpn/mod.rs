//! Per-account VPN (Windows-first). Isolated from the rest of the manager
//! so the fork stays easy to rebase on upstream: the manager only asks
//! this module for a loopback proxy URL per account and feeds it into the
//! existing WebView2 `--proxy-server` path.
//!
//! Stage 1: versioned network field + sing-box consent/download/hash.
//! Stage 2 adds the VPNGate tunnel core in `tunnel.rs`.

pub mod engine;
pub mod network;

pub use engine::{VpnEngine, VpnEngineStatus};
pub use network::AccountNetwork;

use std::path::{Path, PathBuf};

pub struct VpnManager {
  user_data_dir: PathBuf,
  engine: VpnEngine,
}

impl VpnManager {
  pub fn new(user_data_dir: &Path) -> Self {
    Self {
      user_data_dir: user_data_dir.to_path_buf(),
      engine: VpnEngine::new(user_data_dir),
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
    self.engine.remove()
  }
}
