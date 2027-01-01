//! Versioned per-account network selection.
//!
//! `proxy_url` on the account record stays custom-proxy-only. This field
//! records which mode the account uses (system / custom proxy / VPN) so a
//! VPN account is never silently treated as "system proxy" by an older
//! build, a backup merge, or macOS/Android (which preserve the field but
//! do not run VPN yet). Only provider/country/last-good-server are stored:
//! never credentials, never a raw VPN config, so it is safe to sync.

use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const ACCOUNT_NETWORK_VERSION: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VpnSelection {
  #[serde(default)]
  pub provider: String,
  /// Lowercase ISO 3166-1 alpha-2 country code, e.g. "jp"; "" if invalid.
  #[serde(default)]
  pub country: String,
  /// Last VPNGate server IP that worked for this account (sticky exit).
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub last_good_server: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AccountNetwork {
  #[serde(default = "default_version")]
  pub version: u32,
  /// "system" | "custom_proxy" | "vpn". Unknown modes are preserved as a
  /// VPN selection with an unsupported provider so the runtime fails
  /// closed instead of opening the account direct.
  #[serde(default = "default_mode")]
  pub mode: String,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub vpn: Option<VpnSelection>,
}

fn default_version() -> u32 {
  ACCOUNT_NETWORK_VERSION
}
fn default_mode() -> String {
  "system".to_string()
}

pub fn sanitize_country_code(raw: &str) -> String {
  let cc = raw.trim().to_ascii_lowercase();
  if cc.len() == 2 && cc.bytes().all(|b| b.is_ascii_lowercase()) {
    cc
  } else {
    String::new()
  }
}

pub fn sanitize_server_ip(raw: Option<&str>) -> Option<String> {
  let ip = raw?.trim();
  // IPv4 only: VPNGate endpoints are IPv4 and the tunnel is IPv4-only.
  let parsed: std::net::Ipv4Addr = ip.parse().ok()?;
  Some(parsed.to_string())
}

fn sanitize_provider(raw: &str) -> String {
  let provider = raw.trim().to_ascii_lowercase();
  if !provider.is_empty()
    && provider.len() <= 32
    && provider
      .bytes()
      .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
  {
    provider
  } else {
    String::new()
  }
}

impl AccountNetwork {
  pub fn system() -> Self {
    Self { version: ACCOUNT_NETWORK_VERSION, mode: "system".into(), vpn: None }
  }

  pub fn custom_proxy() -> Self {
    Self { version: ACCOUNT_NETWORK_VERSION, mode: "custom_proxy".into(), vpn: None }
  }

  pub fn vpngate(country: &str, last_good_server: Option<&str>) -> Self {
    Self {
      version: ACCOUNT_NETWORK_VERSION,
      mode: "vpn".into(),
      vpn: Some(VpnSelection {
        provider: "vpngate".into(),
        country: sanitize_country_code(country),
        last_good_server: sanitize_server_ip(last_good_server),
      }),
    }
  }

  pub fn is_vpn(&self) -> bool {
    self.mode == "vpn"
  }

  /// The VPNGate country when this selection can actually be started.
  pub fn supported_vpngate_country(&self) -> Option<&str> {
    if self.version != ACCOUNT_NETWORK_VERSION || !self.is_vpn() {
      return None;
    }
    let vpn = self.vpn.as_ref()?;
    if vpn.provider == "vpngate" && !vpn.country.is_empty() {
      Some(&vpn.country)
    } else {
      None
    }
  }

  /// Normalizes a stored/imported value, migrating legacy accounts that
  /// only have `proxy_url`. Unknown fields never survive: deserialization
  /// into this struct is the allowlist.
  pub fn normalized(self, proxy_url: Option<&str>) -> Self {
    // A record from a newer build (unknown version) must fail closed
    // whatever its mode says: this build cannot know that a future
    // "system" still means direct. Preserve version/provider/country
    // so a load -> save round-trip through this build does not erase
    // the selection, and keep normalization idempotent.
    if self.version != ACCOUNT_NETWORK_VERSION {
      let vpn = self.vpn.unwrap_or(VpnSelection {
        provider: String::new(),
        country: String::new(),
        last_good_server: None,
      });
      let mut provider = sanitize_provider(&vpn.provider);
      if provider.is_empty() {
        provider = sanitize_provider(&self.mode);
      }
      if matches!(provider.as_str(), "" | "vpn" | "system" | "custom_proxy") {
        provider = "unsupported".into();
      }
      return Self {
        version: self.version,
        mode: "vpn".into(),
        vpn: Some(VpnSelection {
          provider,
          country: sanitize_country_code(&vpn.country),
          last_good_server: sanitize_server_ip(vpn.last_good_server.as_deref()),
        }),
      };
    }
    let has_proxy = proxy_url.map(|p| !p.trim().is_empty()).unwrap_or(false);
    match self.mode.trim().to_ascii_lowercase().as_str() {
      "system" => {
        if has_proxy { Self::custom_proxy() } else { Self::system() }
      }
      "custom_proxy" => {
        if has_proxy { Self::custom_proxy() } else { Self::system() }
      }
      "vpn" => {
        let vpn = self.vpn.unwrap_or(VpnSelection {
          provider: String::new(),
          country: String::new(),
          last_good_server: None,
        });
        let provider = sanitize_provider(&vpn.provider);
        Self {
          version: self.version,
          mode: "vpn".into(),
          vpn: Some(VpnSelection {
            provider: if provider.is_empty() { "vpngate".into() } else { provider },
            country: sanitize_country_code(&vpn.country),
            last_good_server: sanitize_server_ip(vpn.last_good_server.as_deref()),
          }),
        }
      }
      "" => {
        if has_proxy { Self::custom_proxy() } else { Self::system() }
      }
      other => Self {
        version: self.version,
        mode: "vpn".into(),
        vpn: Some(VpnSelection {
          provider: {
            let p = sanitize_provider(other);
            if p.is_empty() { "unsupported".into() } else { p }
          },
          country: String::new(),
          last_good_server: None,
        }),
      },
    }
  }

  /// Parses the renderer payload. `Ok(None)` when the field is absent
  /// (legacy callers), so existing create/update flows keep working.
  pub fn from_payload(value: Option<&Value>, proxy_url: Option<&str>) -> Result<Option<Self>, String> {
    let Some(value) = value else { return Ok(None) };
    if value.is_null() {
      return Ok(Some(
        if proxy_url.map(|p| !p.trim().is_empty()).unwrap_or(false) {
          Self::custom_proxy()
        } else {
          Self::system()
        },
      ));
    }
    let parsed: AccountNetwork =
      serde_json::from_value(value.clone()).map_err(|_| "Invalid account network configuration".to_string())?;
    let normalized = parsed.normalized(proxy_url);
    if normalized.is_vpn() && normalized.supported_vpngate_country().is_none() {
      return Err("Unsupported VPN configuration: please choose a VPN Gate country".into());
    }
    Ok(Some(normalized))
  }
}

impl Default for AccountNetwork {
  fn default() -> Self {
    Self::system()
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  use serde_json::json;

  #[test]
  fn legacy_accounts_migrate_from_proxy_url() {
    assert_eq!(AccountNetwork::system().normalized(None), AccountNetwork::system());
    assert_eq!(
      AccountNetwork::system().normalized(Some("socks5://127.0.0.1:1080")),
      AccountNetwork::custom_proxy()
    );
    assert_eq!(
      AccountNetwork::custom_proxy().normalized(None),
      AccountNetwork::system()
    );
  }

  #[test]
  fn vpngate_selection_round_trips_and_strips_secrets() {
    let stored = json!({
      "version": 1, "mode": "vpn",
      "vpn": {"provider": "vpngate", "country": "JP", "lastGoodServer": "203.0.113.7",
              "username": "nope", "password": "nope", "rawConfig": "client"},
      "credentials": {"user": "x"}
    });
    let parsed: AccountNetwork = serde_json::from_value(stored).unwrap();
    let normalized = parsed.normalized(Some("socks5://127.0.0.1:1080"));
    assert_eq!(normalized, AccountNetwork::vpngate("jp", Some("203.0.113.7")));
    let serialized = serde_json::to_string(&normalized).unwrap();
    assert!(!serialized.contains("nope"));
    let reparsed: AccountNetwork = serde_json::from_str(&serialized).unwrap();
    assert_eq!(reparsed.normalized(None), normalized);
    assert_eq!(normalized.supported_vpngate_country(), Some("jp"));
  }

  #[test]
  fn unknown_mode_fails_closed() {
    let parsed: AccountNetwork =
      serde_json::from_value(json!({"version": 2, "mode": "wireguard", "vpn": {"country": "jp"}}))
        .unwrap();
    let normalized = parsed.normalized(None);
    assert!(normalized.is_vpn());
    assert_eq!(normalized.supported_vpngate_country(), None);
  }

  #[test]
  fn unknown_version_and_mode_survive_round_trip_and_fail_closed() {
    // A record written by a newer build (unknown version, unknown mode,
    // unknown extra fields) must not be downgraded to system/custom by
    // this build's load -> normalize -> save cycle: after one
    // normalization it is a stable, VPN-shaped, unsupported selection,
    // and re-serializing/re-parsing it changes nothing further.
    for stored in [
      json!({"version": 99, "mode": "wireguard",
             "vpn": {"provider": "wireguard", "country": "jp", "futureField": true},
             "futureTopLevel": {"x": 1}}),
      json!({"version": 99, "mode": "vpn",
             "vpn": {"provider": "vpngate", "country": "jp"}}),
      json!({"version": 2, "mode": "some-future-mode", "vpn": {"country": "kr"}}),
      // Even a future "system" must not be read as direct by this build.
      json!({"version": 99, "mode": "system"}),
    ] {
      let parsed: AccountNetwork = serde_json::from_value(stored).unwrap();
      let normalized = parsed.normalized(Some("socks5://127.0.0.1:1080"));
      assert!(normalized.is_vpn(), "downgraded: {normalized:?}");
      assert_eq!(normalized.supported_vpngate_country(), None);
      assert_ne!(normalized.version, ACCOUNT_NETWORK_VERSION);
      // Unknown fields never survive (no smuggled credentials/configs).
      let serialized = serde_json::to_string(&normalized).unwrap();
      assert!(!serialized.contains("futureField"), "{serialized}");
      assert!(!serialized.contains("futureTopLevel"), "{serialized}");
      // Round-trip is idempotent: sync/backup through this build keeps
      // the fail-closed selection instead of erasing it.
      let reparsed: AccountNetwork = serde_json::from_str(&serialized).unwrap();
      assert_eq!(reparsed.normalized(None), normalized);
      // The renderer payload path also refuses to start it.
      let payload: Value = serde_json::from_str(&serialized).unwrap();
      assert!(AccountNetwork::from_payload(Some(&payload), None).is_err());
    }
  }

  #[test]
  fn payload_validation_rejects_unsupported_vpn() {
    assert!(AccountNetwork::from_payload(None, None).unwrap().is_none());
    let bad = json!({"version": 1, "mode": "vpn", "vpn": {"provider": "vpngate", "country": "japan"}});
    assert!(AccountNetwork::from_payload(Some(&bad), None).is_err());
    let good = json!({"version": 1, "mode": "vpn", "vpn": {"provider": "vpngate", "country": "kr"}});
    assert_eq!(
      AccountNetwork::from_payload(Some(&good), None).unwrap().unwrap(),
      AccountNetwork::vpngate("kr", None)
    );
  }
}
