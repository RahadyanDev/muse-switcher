# Per-account VPN (Windows-first)

Each account browser can be encapsulated in its own VPN tunnel, CloakBrowser
style, without touching the whole PC or other accounts. Stages 1-2 ship
VPNGate auto-selected by country; custom `.ovpn` import (disabled
placeholder in the dropdown) and Broadcast wait for the empirical gate
below. Tor is out of scope.

## How it works

- Account record carries a versioned `network` field
  (`system` / `custom_proxy` / `vpn` + provider/country/last-good-server).
  `proxyUrl` stays custom-proxy-only. No credentials or raw configs are
  stored or synced. Android carries the field verbatim and macOS
  preserves the selection through store/backup/sync round-trips; both
  block VPN accounts with an explicit unsupported message instead of
  opening direct; unknown modes and
  records from a newer version fail closed the same way, and an older
  backup without the field never erases a stored VPN selection.
- sing-box 1.14.10 (GPL-3.0, separate child process) is downloaded on
  first use only after explicit consent, from the pinned GitHub release,
  SHA-256 verified (zip, exe and dll), re-verified before every tunnel
  start, stored under the user profile with ACL hardening, removable
  from account settings. No silent updates.
- One tunnel per account: VPNGate CSV is size-capped, configs go through
  a strict allowlist parser (scripts/routes/compression/unknown options,
  empty CA, weak ciphers, private remotes all rejected), sticky server +
  at most 3 candidates race within 35s, winner is probe-verified through
  the tunnel (`https://www.cloudflare.com/cdn-cgi/trace`, no account
  data, never direct). Losers are cancelled; failures mark IPs bad for
  10 minutes; exit changes are announced.
- sing-box runs userspace (`system: false`, no TUN/admin), DNS through
  the tunnel, loopback mixed inbound on 127.0.0.1 with random
  credentials, private/LAN/localhost and IPv6 destinations rejected.
  The WebView2 gets `--proxy-server` (via the existing authenticated
  relay), `--force-webrtc-ip-handling-policy=disable_non_proxied_udp`
  and `--disable-quic`.
- Fail-closed everywhere: tunnel start failure, mid-session death
  (watchdog evicts the view + manual reconnect), popup/external links
  (never silently to the system browser), downloads (through the
  account proxy). Job Object kills sing-box with the app on crash.
  Temp configs/logs are deleted on stop; secrets never logged.

## IPv6 limitation (rejected, never direct)

The tunnel is IPv4-only: VPNGate endpoints are IPv4, DNS inside the
tunnel resolves IPv4 only (`ipv4_only`), and sing-box route rules
reject every IPv6 destination (including IPv6 literals and
private/link-local IPv6 ranges) instead of letting it bypass the
tunnel. That is a deliberate leak-proofing tradeoff, not full IPv6
support: a site or service reachable only over IPv6 will simply not
load inside a VPN account, and dual-stack sites use their IPv4 path
through the tunnel. IPv6 traffic is never sent direct as a fallback.
Revisit only if a future provider/tunnel carries IPv6 end to end and
the empirical gate gains an IPv6 leak check.

## Direct-traffic inventory (not encapsulated)

Only the account browser/WebView is encapsulated. These app paths stay
direct and are warned about in the account dialog: mobile relay,
updater, MCP gateway, WebDAV sync, Muse Code providers, external
API/webhook plugins. Quota/group/handoff/inject run inside the account
view and therefore through its proxy once the empirical gate passes.

## Empirical gate (Rizqy's Windows PC, before custom .ovpn/Broadcast)

1. Two warm accounts, two countries: different exit IPs, no cross-leak.
2. A no-proxy account opened after them still uses the real IP.
3. Kill sing-box mid-session: view evicted, error shown, no direct
   reconnect; manual reconnect works.
4. DNS/WebRTC/QUIC/DoH leak checks inside a VPN account.
5. Popup/external link from a VPN account does not open the system
   browser; downloads complete through the tunnel.
6. Crash/kill MuseSwitcher: no orphan sing-box processes; temp configs
   gone after normal stop.
7. Wrong-hash engine file is rejected; nothing downloads/executes
   before consent.
8. Account edit (country change) on a warm account warns about drafts,
   recreates the view, and the new exit is shown.
