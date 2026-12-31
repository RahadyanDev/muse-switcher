export interface TimezonePreset {
  value: string;
  labelZh: string;
  labelEn: string;
}

export interface LocalProxyPreset {
  url: string;
  labelZh: string;
  labelEn: string;
}

export const COMMON_TIMEZONE_PRESETS: readonly TimezonePreset[] = [
  { value: "", labelZh: "跟随系统时区（默认）", labelEn: "Follow System Time Zone (Default)" },
  { value: "America/Los_Angeles", labelZh: "美国西部 · 洛杉矶 (UTC-8/-7)", labelEn: "US West · Los Angeles (UTC-8/-7)" },
  { value: "America/New_York", labelZh: "美国东部 · 纽约 (UTC-5/-4)", labelEn: "US East · New York (UTC-5/-4)" },
  { value: "America/Chicago", labelZh: "美国中部 · 芝加哥 (UTC-6/-5)", labelEn: "US Central · Chicago (UTC-6/-5)" },
  { value: "America/Toronto", labelZh: "加拿大 · 多伦多 (UTC-5/-4)", labelEn: "Canada · Toronto (UTC-5/-4)" },
  { value: "Europe/London", labelZh: "英国 · 伦敦 (UTC+0/+1)", labelEn: "UK · London (UTC+0/+1)" },
  { value: "Europe/Berlin", labelZh: "德国 · 柏林 (UTC+1/+2)", labelEn: "Germany · Berlin (UTC+1/+2)" },
  { value: "Europe/Paris", labelZh: "法国 · 巴黎 (UTC+1/+2)", labelEn: "France · Paris (UTC+1/+2)" },
  { value: "Europe/Amsterdam", labelZh: "荷兰 · 阿姆斯特丹 (UTC+1/+2)", labelEn: "Netherlands · Amsterdam (UTC+1/+2)" },
  { value: "Asia/Singapore", labelZh: "新加坡 (UTC+8)", labelEn: "Singapore (UTC+8)" },
  { value: "Asia/Tokyo", labelZh: "日本 · 东京 (UTC+9)", labelEn: "Japan · Tokyo (UTC+9)" },
  { value: "Asia/Seoul", labelZh: "韩国 · 首尔 (UTC+9)", labelEn: "Korea · Seoul (UTC+9)" },
  { value: "Asia/Hong_Kong", labelZh: "中国香港 (UTC+8)", labelEn: "Hong Kong (UTC+8)" },
  { value: "Asia/Taipei", labelZh: "中国台北 (UTC+8)", labelEn: "Taipei (UTC+8)" },
  { value: "Asia/Shanghai", labelZh: "中国上海 (UTC+8)", labelEn: "Shanghai (UTC+8)" },
  { value: "Asia/Ho_Chi_Minh", labelZh: "越南 · 胡志明市 (UTC+7)", labelEn: "Vietnam · Ho Chi Minh (UTC+7)" },
  { value: "Asia/Bangkok", labelZh: "泰国 · 曼谷 (UTC+7)", labelEn: "Thailand · Bangkok (UTC+7)" },
  { value: "Asia/Kolkata", labelZh: "印度 · 新德里 (UTC+5:30)", labelEn: "India · Kolkata (UTC+5:30)" },
  { value: "Australia/Sydney", labelZh: "澳大利亚 · 悉尼 (UTC+10/+11)", labelEn: "Australia · Sydney (UTC+10/+11)" },
  { value: "America/Sao_Paulo", labelZh: "巴西 · 圣保罗 (UTC-3)", labelEn: "Brazil · Sao Paulo (UTC-3)" },
  { value: "UTC", labelZh: "协调世界时 (UTC)", labelEn: "UTC (UTC+0)" },
];

export const LOCAL_PROXY_PRESETS: readonly LocalProxyPreset[] = [
  { url: "http://127.0.0.1:7890", labelZh: "本机 Clash / Mihomo (HTTP :7890)", labelEn: "Local Clash / Mihomo (HTTP :7890)" },
  { url: "socks5://127.0.0.1:7890", labelZh: "本机 Clash / Mihomo (SOCKS5 :7890)", labelEn: "Local Clash / Mihomo (SOCKS5 :7890)" },
  { url: "socks5://127.0.0.1:10808", labelZh: "本机 v2rayN (SOCKS5 :10808)", labelEn: "Local v2rayN (SOCKS5 :10808)" },
  { url: "http://127.0.0.1:10809", labelZh: "本机 v2rayN (HTTP :10809)", labelEn: "Local v2rayN (HTTP :10809)" },
  { url: "http://127.0.0.1:6152", labelZh: "本机 Surge (HTTP :6152)", labelEn: "Local Surge (HTTP :6152)" },
  { url: "socks5://127.0.0.1:1080", labelZh: "本机通用 SOCKS5 (:1080)", labelEn: "Local Generic SOCKS5 (:1080)" },
];

function isValidPort(raw: string): boolean {
  if (!/^\d{1,5}$/.test(raw)) return false;
  const n = Number(raw);
  return Number.isInteger(n) && n >= 1 && n <= 65535;
}

/**
 * Normalizes common shorthand proxy strings pasted by users into standard URLs:
 * - Already has http://, https://, socks5://, socks5h:// -> preserved as-is
 * - host:port:user:pass -> socks5://user:pass@host:port (percent-encoding credentials)
 * - user:pass@host:port -> socks5://user:pass@host:port
 * - host:port -> http://host:port
 */
export function normalizeProxyInput(raw: string): string {
  const trimmed = (raw || "").trim();
  if (!trimmed) return "";
  if (/^(?:https?|socks5h?):\/\//i.test(trimmed)) return trimmed;

  // 1) host:port:user:pass (4-part residential proxy shorthand; password may contain '@' or ':')
  if (!/\s/.test(trimmed) && !trimmed.includes("/")) {
    const parts = trimmed.split(":");
    if (parts.length >= 4 && parts[0] && !parts[0].includes("@") && isValidPort(parts[1])) {
      const host = parts[0];
      const port = parts[1];
      const user = parts[2];
      const pass = parts.slice(3).join(":");
      return `socks5://${encodeURIComponent(user)}:${encodeURIComponent(pass)}@${host}:${port}`;
    }
    if (parts.length === 2 && parts[0] && !parts[0].includes("@") && isValidPort(parts[1])) {
      return `http://${parts[0]}:${parts[1]}`;
    }
  }

  // 2) user:pass@host:port
  const atIdx = trimmed.lastIndexOf("@");
  if (atIdx > 0 && !/\s/.test(trimmed)) {
    const authPart = trimmed.slice(0, atIdx);
    const hostPort = trimmed.slice(atIdx + 1);
    const colonIdx = hostPort.lastIndexOf(":");
    if (colonIdx > 0) {
      const host = hostPort.slice(0, colonIdx);
      const port = hostPort.slice(colonIdx + 1);
      if (host && isValidPort(port)) {
        const authColon = authPart.indexOf(":");
        if (authColon >= 0) {
          const u = authPart.slice(0, authColon);
          const p = authPart.slice(authColon + 1);
          return `socks5://${encodeURIComponent(u)}:${encodeURIComponent(p)}@${host}:${port}`;
        }
        return `socks5://${encodeURIComponent(authPart)}@${host}:${port}`;
      }
    }
  }

  return trimmed;
}

// ---------------------------------------------------------------------------
// Per-account network selection (versioned).
//
// `proxyUrl` on the account record stays custom-proxy-only. The network
// field records which of the three modes the account uses so a VPN account
// is never silently treated as "system proxy" by an older build, a backup
// merge, or the macOS/Android apps (which preserve but do not run VPN yet).
// Only provider/country/last-good-server are stored: never credentials and
// never a raw VPN config, so the field is safe to sync and back up.
// ---------------------------------------------------------------------------

export type AccountNetworkMode = "system" | "custom_proxy" | "vpn";

export interface AccountVpnSelection {
  /** VPN provider id. Stage 1-2 only ships "vpngate". */
  provider: string;
  /** Lowercase ISO 3166-1 alpha-2 country code, e.g. "jp". */
  country: string;
  /** Last VPNGate server IP that worked for this account (sticky exit). */
  lastGoodServer?: string | null;
}

export interface AccountNetwork {
  version: 1;
  mode: AccountNetworkMode;
  vpn?: AccountVpnSelection | null;
}

export const ACCOUNT_NETWORK_VERSION = 1 as const;

export function systemNetwork(): AccountNetwork {
  return { version: ACCOUNT_NETWORK_VERSION, mode: "system", vpn: null };
}

export function customProxyNetwork(): AccountNetwork {
  return { version: ACCOUNT_NETWORK_VERSION, mode: "custom_proxy", vpn: null };
}

export function vpnGateNetwork(country: string, lastGoodServer?: string | null): AccountNetwork {
  return {
    version: ACCOUNT_NETWORK_VERSION,
    mode: "vpn",
    vpn: {
      provider: "vpngate",
      country: sanitizeCountryCode(country),
      lastGoodServer: sanitizeServerIp(lastGoodServer),
    },
  };
}

export function sanitizeCountryCode(raw: unknown): string {
  const cc = typeof raw === "string" ? raw.trim().toLowerCase() : "";
  return /^[a-z]{2}$/.test(cc) ? cc : "";
}

export function sanitizeServerIp(raw: unknown): string | null {
  if (typeof raw !== "string") return null;
  const ip = raw.trim();
  // IPv4 only: VPNGate endpoints are IPv4 and the tunnel is IPv4-only.
  const parts = ip.split(".");
  if (parts.length !== 4) return null;
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part) || Number(part) > 255) return null;
  }
  return ip;
}

function sanitizeProvider(raw: unknown): string {
  const provider = typeof raw === "string" ? raw.trim().toLowerCase() : "";
  return /^[a-z0-9-]{1,32}$/.test(provider) ? provider : "";
}

/**
 * Normalizes a stored/imported network value, migrating legacy accounts
 * that only have `proxyUrl`. Unknown fields are stripped (so a synced
 * record can never smuggle credentials or a raw config through this
 * field). An unrecognized mode/provider is preserved as a VPN selection
 * with an empty country rather than downgraded to system, so the runtime
 * fails closed instead of opening the account direct.
 */
export function normalizeAccountNetwork(
  raw: unknown,
  proxyUrl?: string | null
): AccountNetwork {
  const hasProxy = typeof proxyUrl === "string" && proxyUrl.trim() !== "";
  if (!raw || typeof raw !== "object") {
    return hasProxy ? customProxyNetwork() : systemNetwork();
  }
  const record = raw as Record<string, unknown>;
  const mode = typeof record.mode === "string" ? record.mode.trim().toLowerCase() : "";
  if ("version" in record && record.version !== ACCOUNT_NETWORK_VERSION) {
    // Written by a newer build: this build cannot know what its modes
    // mean (even "system"), so fail closed as an unsupported VPN
    // selection instead of downgrading it to system/VPNGate. The
    // provider is forced to "unsupported" so re-normalizing the result
    // can never turn it back into a startable VPNGate selection.
    return {
      version: ACCOUNT_NETWORK_VERSION,
      mode: "vpn",
      vpn: { provider: "unsupported", country: "", lastGoodServer: null },
    };
  }
  if (mode === "system") {
    return hasProxy ? customProxyNetwork() : systemNetwork();
  }
  if (mode === "custom_proxy") {
    return hasProxy ? customProxyNetwork() : systemNetwork();
  }
  if (mode === "vpn" || mode !== "") {
    const vpnRaw =
      record.vpn && typeof record.vpn === "object"
        ? (record.vpn as Record<string, unknown>)
        : {};
    if (mode !== "vpn") {
      // A mode this build does not know (e.g. from a newer version) must
      // fail closed at runtime, never be reinterpreted as VPNGate/system.
      return {
        version: ACCOUNT_NETWORK_VERSION,
        mode: "vpn",
        vpn: { provider: sanitizeProvider(mode) || "unsupported", country: "", lastGoodServer: null },
      };
    }
    return {
      version: ACCOUNT_NETWORK_VERSION,
      mode: "vpn",
      vpn: {
        provider: sanitizeProvider(vpnRaw.provider) || "vpngate",
        country: sanitizeCountryCode(vpnRaw.country),
        lastGoodServer: sanitizeServerIp(vpnRaw.lastGoodServer),
      },
    };
  }
  return hasProxy ? customProxyNetwork() : systemNetwork();
}

export function isVpnNetwork(network: AccountNetwork | null | undefined): boolean {
  return network?.mode === "vpn";
}

/** True when the selection can actually be started by this build. */
export function isSupportedVpnSelection(
  network: AccountNetwork | null | undefined
): boolean {
  return (
    isVpnNetwork(network) &&
    network?.vpn?.provider === "vpngate" &&
    sanitizeCountryCode(network?.vpn?.country) !== ""
  );
}

// ---------------------------------------------------------------------------
// VPN Gate country choices for the Add/Edit Account dropdown. Availability
// varies over time; picking a country with no live server fails closed
// with an actionable error instead of opening direct.
// ---------------------------------------------------------------------------

export interface VpnGateCountry {
  code: string;
  labelZh: string;
  labelEn: string;
  timezone: string;
}

export const VPNGATE_COUNTRIES: readonly VpnGateCountry[] = [
  { code: "jp", labelZh: "日本", labelEn: "Japan", timezone: "Asia/Tokyo" },
  { code: "kr", labelZh: "韩国", labelEn: "South Korea", timezone: "Asia/Seoul" },
  { code: "us", labelZh: "美国", labelEn: "United States", timezone: "America/Los_Angeles" },
  { code: "gb", labelZh: "英国", labelEn: "United Kingdom", timezone: "Europe/London" },
  { code: "de", labelZh: "德国", labelEn: "Germany", timezone: "Europe/Berlin" },
  { code: "fr", labelZh: "法国", labelEn: "France", timezone: "Europe/Paris" },
  { code: "nl", labelZh: "荷兰", labelEn: "Netherlands", timezone: "Europe/Amsterdam" },
  { code: "ca", labelZh: "加拿大", labelEn: "Canada", timezone: "America/Toronto" },
  { code: "au", labelZh: "澳大利亚", labelEn: "Australia", timezone: "Australia/Sydney" },
  { code: "sg", labelZh: "新加坡", labelEn: "Singapore", timezone: "Asia/Singapore" },
  { code: "hk", labelZh: "中国香港", labelEn: "Hong Kong", timezone: "Asia/Hong_Kong" },
  { code: "tw", labelZh: "中国台湾", labelEn: "Taiwan", timezone: "Asia/Taipei" },
  { code: "th", labelZh: "泰国", labelEn: "Thailand", timezone: "Asia/Bangkok" },
  { code: "vn", labelZh: "越南", labelEn: "Vietnam", timezone: "Asia/Ho_Chi_Minh" },
  { code: "my", labelZh: "马来西亚", labelEn: "Malaysia", timezone: "Asia/Kuala_Lumpur" },
  { code: "id", labelZh: "印度尼西亚", labelEn: "Indonesia", timezone: "Asia/Jakarta" },
  { code: "in", labelZh: "印度", labelEn: "India", timezone: "Asia/Kolkata" },
  { code: "ph", labelZh: "菲律宾", labelEn: "Philippines", timezone: "Asia/Manila" },
  { code: "br", labelZh: "巴西", labelEn: "Brazil", timezone: "America/Sao_Paulo" },
  { code: "ro", labelZh: "罗马尼亚", labelEn: "Romania", timezone: "Europe/Bucharest" },
  { code: "pl", labelZh: "波兰", labelEn: "Poland", timezone: "Europe/Warsaw" },
  { code: "es", labelZh: "西班牙", labelEn: "Spain", timezone: "Europe/Madrid" },
  { code: "it", labelZh: "意大利", labelEn: "Italy", timezone: "Europe/Rome" },
  { code: "se", labelZh: "瑞典", labelEn: "Sweden", timezone: "Europe/Stockholm" },
  { code: "ch", labelZh: "瑞士", labelEn: "Switzerland", timezone: "Europe/Zurich" },
  { code: "nz", labelZh: "新西兰", labelEn: "New Zealand", timezone: "Pacific/Auckland" },
];

export function timezoneSuggestionForCountry(code: string): string {
  return VPNGATE_COUNTRIES.find((c) => c.code === code)?.timezone ?? "";
}
