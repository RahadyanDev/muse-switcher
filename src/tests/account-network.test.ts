import assert from "node:assert/strict";
import test from "node:test";
import {
  COMMON_TIMEZONE_PRESETS,
  LOCAL_PROXY_PRESETS,
  normalizeProxyInput,
} from "../shared/account-network";

test("normalizeProxyInput preserves full proxy URLs including ?front chains", () => {
  assert.equal(normalizeProxyInput(""), "");
  assert.equal(normalizeProxyInput("  http://127.0.0.1:7890  "), "http://127.0.0.1:7890");
  assert.equal(
    normalizeProxyInput("socks5://u:p@proxy.example.com:8001?front=127.0.0.1:10808"),
    "socks5://u:p@proxy.example.com:8001?front=127.0.0.1:10808"
  );
});

test("normalizeProxyInput converts shorthand host:port:user:pass, user:pass@host:port, and host:port", () => {
  assert.equal(
    normalizeProxyInput("1.2.3.4:1080:alice:p@ss:123"),
    "socks5://alice:p%40ss%3A123@1.2.3.4:1080"
  );
  assert.equal(
    normalizeProxyInput("alice:p@ss@proxy.example.com:9000"),
    "socks5://alice:p%40ss@proxy.example.com:9000"
  );
  assert.equal(normalizeProxyInput("127.0.0.1:7890"), "http://127.0.0.1:7890");
  // Out-of-range port left untouched so backend validation reports error
  assert.equal(normalizeProxyInput("127.0.0.1:99999"), "127.0.0.1:99999");
});

test("COMMON_TIMEZONE_PRESETS and LOCAL_PROXY_PRESETS have valid unique entries", () => {
  const tzVals = new Set(COMMON_TIMEZONE_PRESETS.map((z) => z.value));
  assert.equal(tzVals.size, COMMON_TIMEZONE_PRESETS.length);
  assert.ok(tzVals.has(""));
  assert.ok(tzVals.has("America/Los_Angeles"));
  assert.ok(tzVals.has("Asia/Shanghai"));
  assert.ok(tzVals.has("UTC"));
  assert.ok(LOCAL_PROXY_PRESETS.length >= 5);
});

import {
  customProxyNetwork,
  isSupportedVpnSelection,
  isVpnNetwork,
  normalizeAccountNetwork,
  systemNetwork,
  vpnGateNetwork,
} from "../shared/account-network";

test("normalizeAccountNetwork migrates legacy proxyUrl-only accounts", () => {
  assert.deepEqual(normalizeAccountNetwork(undefined, null), systemNetwork());
  assert.deepEqual(normalizeAccountNetwork(null, ""), systemNetwork());
  assert.deepEqual(
    normalizeAccountNetwork(undefined, "socks5://127.0.0.1:1080"),
    customProxyNetwork()
  );
  // Stored system/custom modes stay consistent with the actual proxyUrl.
  assert.deepEqual(normalizeAccountNetwork(systemNetwork(), "http://127.0.0.1:7890"), customProxyNetwork());
  assert.deepEqual(normalizeAccountNetwork(customProxyNetwork(), null), systemNetwork());
});

test("normalizeAccountNetwork round-trips a VPNGate selection and strips secrets", () => {
  const stored = {
    version: 1,
    mode: "vpn",
    vpn: {
      provider: "vpngate",
      country: "JP",
      lastGoodServer: "203.0.113.7",
      username: "should-not-survive",
      password: "should-not-survive",
      rawConfig: "client\ndev tun",
    },
    credentials: { user: "x" },
  };
  const normalized = normalizeAccountNetwork(stored, "socks5://127.0.0.1:1080");
  assert.deepEqual(normalized, vpnGateNetwork("jp", "203.0.113.7"));
  assert.equal(JSON.stringify(normalized).includes("should-not-survive"), false);
  assert.equal(isVpnNetwork(normalized), true);
  assert.equal(isSupportedVpnSelection(normalized), true);
  // Backup/sync round-trip through JSON keeps the field intact.
  assert.deepEqual(
    normalizeAccountNetwork(JSON.parse(JSON.stringify(normalized)), null),
    normalized
  );
});

test("normalizeAccountNetwork fails closed on unknown modes and bad values", () => {
  const future = normalizeAccountNetwork({ version: 2, mode: "wireguard", vpn: { country: "jp" } }, null);
  assert.equal(isVpnNetwork(future), true);
  assert.equal(isSupportedVpnSelection(future), false);
  const badCountry = normalizeAccountNetwork(
    { version: 1, mode: "vpn", vpn: { provider: "vpngate", country: "japan", lastGoodServer: "not-an-ip" } },
    null
  );
  assert.equal(isSupportedVpnSelection(badCountry), false);
  assert.equal(badCountry.vpn?.lastGoodServer, null);
});

test("normalizeAccountNetwork fails closed on unknown versions, idempotently", () => {
  // Records from a newer build must never be downgraded to system or
  // to a startable VPNGate selection by this build, whatever mode they
  // claim; re-normalizing the result (backup/sync round-trip) is stable.
  for (const stored of [
    { version: 99, mode: "system" },
    { version: 99, mode: "custom_proxy" },
    { version: 99, mode: "vpn", vpn: { provider: "vpngate", country: "jp" } },
    { version: 2, mode: "wireguard", vpn: { country: "jp" } },
    { version: "1", mode: "vpn", vpn: { provider: "vpngate", country: "jp" } },
  ]) {
    const normalized = normalizeAccountNetwork(stored, "socks5://127.0.0.1:1080");
    assert.equal(isVpnNetwork(normalized), true, JSON.stringify(stored));
    assert.equal(isSupportedVpnSelection(normalized), false, JSON.stringify(stored));
    assert.deepEqual(
      normalizeAccountNetwork(JSON.parse(JSON.stringify(normalized)), null),
      normalized
    );
  }
});

import { timezoneSuggestionForCountry, VPNGATE_COUNTRIES } from "../shared/account-network";

test("VPNGATE_COUNTRIES have unique codes and timezone suggestions", () => {
  const codes = new Set(VPNGATE_COUNTRIES.map((c) => c.code));
  assert.equal(codes.size, VPNGATE_COUNTRIES.length);
  assert.equal(timezoneSuggestionForCountry("jp"), "Asia/Tokyo");
  assert.equal(timezoneSuggestionForCountry("zz"), "");
  for (const c of VPNGATE_COUNTRIES) {
    assert.match(c.code, /^[a-z]{2}$/);
    assert.ok(c.timezone.includes("/"));
  }
});
