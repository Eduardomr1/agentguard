import { SEVERITY_ORDER } from "./types.js";
import type { Severity } from "./types.js";

/**
 * Rule identifiers for SSRF & Network Egress Policy Guard controls.
 *
 * - `NET001`: Cloud metadata endpoint access (AWS IMDS, ECS, GCP, Alibaba, Oracle, Azure)
 * - `NET002`: Private / internal network, loopback, link-local, unspecified, or obfuscated IP targets
 * - `NET003`: Dangerous or disallowed non-HTTP/HTTPS URI schemes
 * - `NET004`: Embedded credentials/userinfo leakage or URL parser-confusion tricks
 * - `NET005`: Domain allowlist / denylist and port policy enforcement
 */
export type EgressRuleCode = "NET001" | "NET002" | "NET003" | "NET004" | "NET005";

export type EgressAction = "allow" | "warn" | "block";

export type ObfuscationKind =
  | "decimal_integer"
  | "hex"
  | "octal"
  | "short_ipv4"
  | "ipv4_mapped_ipv6"
  | "ipv6_compatible"
  | "ipv6_nat64"
  | "ipv6_6to4";

export type EgressViolationReason =
  | "cloud_metadata"
  | "loopback"
  | "private_network"
  | "link_local"
  | "unspecified_address"
  | "carrier_grade_nat"
  | "ipv6_private_or_special"
  | "internal_hostname"
  | "dns_rebinding_domain"
  | "disallowed_scheme"
  | "insecure_http"
  | "embedded_credentials"
  | "authority_confusion"
  | "control_characters"
  | "malformed_url"
  | "domain_blocked"
  | "domain_not_allowed"
  | "port_blocked"
  | "port_not_allowed";

export interface CanonicalIpInfo {
  readonly canonical: string;
  readonly version: 4 | 6;
  readonly isObfuscated: boolean;
  readonly obfuscationKind?: ObfuscationKind;
  /** Four octets when version === 4 or when an IPv6 address embeds an IPv4 address. */
  readonly ipv4Octets?: readonly [number, number, number, number];
  /** Canonical dotted-quad IPv4 string extracted from an IPv4-embedded IPv6 address. */
  readonly embeddedIpv4?: string;
  /** Eight 16-bit hextets when version === 6. */
  readonly ipv6Groups?: readonly number[];
}

export interface EgressPolicyOptions {
  /** Allowed URI schemes (lowercase, without trailing colon). Default: ["http", "https"]. */
  readonly allowedSchemes?: readonly string[];
  /** Require HTTPS and disallow plaintext HTTP (emits NET003). Default: false. */
  readonly requireHttps?: boolean;
  /** Domain/host allowlist (exact host or wildcard `*.example.com`). Empty/omitted allows any safe public host. */
  readonly allowedDomains?: readonly string[];
  /** Domain/host denylist (exact host or wildcard `*.evil.com`). Always takes precedence over `allowedDomains`. */
  readonly blockedDomains?: readonly string[];
  /** Allowed destination ports (1-65535). When non-empty, other ports trigger NET005. */
  readonly allowedPorts?: readonly number[];
  /** Blocked destination ports (1-65535). Takes precedence over `allowedPorts`. */
  readonly blockedPorts?: readonly number[];
  /** Explicitly allowlisted canonical IPv4/IPv6 addresses exempted from NET002 private-network blocking. */
  readonly allowedIps?: readonly string[];
  /** Block cloud metadata endpoints (NET001). Default: true. */
  readonly blockCloudMetadata?: boolean;
  /** Block private/internal/loopback/link-local targets & obfuscated IPs (NET002). Default: true. */
  readonly blockPrivateNetworks?: boolean;
  /** Block embedded credentials/userinfo and URL parser-confusion tricks (NET004). Default: true. */
  readonly blockCredentialsAndConfusion?: boolean;
  /** Minimum severity that triggers a "block" action (lower severities emit "warn"). Default: "high". */
  readonly failOn?: Severity;
}

export interface ParsedEgressTarget {
  readonly rawUrl: string;
  readonly normalizedUrl: string | null;
  readonly scheme: string | null;
  readonly rawHost: string | null;
  readonly normalizedHost: string | null;
  readonly resolvedIp: string | null;
  readonly ipVersion: 4 | 6 | null;
  readonly port: number | null;
  readonly hasUserinfo: boolean;
  readonly hasBackslashInAuthority: boolean;
  readonly isObfuscatedIp: boolean;
}

export interface EgressViolationDetails {
  readonly reason: EgressViolationReason;
  readonly scheme?: string;
  readonly host?: string;
  readonly canonicalIp?: string;
  readonly ipVersion?: 4 | 6;
  readonly port?: number;
  readonly matchedRule?: string;
  readonly obfuscationKind?: ObfuscationKind;
}

export interface EgressViolation {
  readonly code: EgressRuleCode;
  readonly severity: Severity;
  readonly action: "warn" | "block";
  readonly message: string;
  readonly details?: EgressViolationDetails;
}

export interface EgressVerdict {
  readonly ok: boolean;
  readonly allowed: boolean;
  readonly blocked: boolean;
  readonly action: EgressAction;
  readonly severity: Severity | null;
  readonly url: string;
  readonly target: ParsedEgressTarget;
  readonly violations: readonly EgressViolation[];
  readonly summary: string;
}

export interface EgressBatchReport {
  readonly ok: boolean;
  readonly action: EgressAction;
  readonly totalUrls: number;
  readonly allowedCount: number;
  readonly warnedCount: number;
  readonly blockedCount: number;
  readonly severity: Severity | null;
  readonly results: readonly EgressVerdict[];
  readonly violations: readonly EgressViolation[];
  readonly summary: string;
}

export const DEFAULT_EGRESS_POLICY_OPTIONS: Readonly<Required<EgressPolicyOptions>> = {
  allowedSchemes: ["http", "https"],
  requireHttps: false,
  allowedDomains: [],
  blockedDomains: [],
  allowedPorts: [],
  blockedPorts: [],
  allowedIps: [],
  blockCloudMetadata: true,
  blockPrivateNetworks: true,
  blockCredentialsAndConfusion: true,
  failOn: "high",
};

/** Well-known cloud instance metadata IPv4/IPv6 addresses (NET001). */
export const CLOUD_METADATA_IPS: Readonly<Record<string, string>> = {
  "169.254.169.254": "AWS/GCP/Azure/DigitalOcean/OpenStack/Oracle instance metadata service",
  "169.254.170.2": "AWS ECS task metadata endpoint",
  "169.254.170.23": "AWS EKS Pod Identity Agent endpoint",
  "100.100.100.200": "Alibaba Cloud instance metadata service",
  "192.0.0.192": "Oracle Cloud Infrastructure metadata endpoint",
  "168.63.129.16": "Azure WireServer / platform host agent",
  "fd00:ec2::254": "AWS EC2 IPv6 instance metadata service",
};

/** Well-known cloud metadata hostnames (NET001). */
export const CLOUD_METADATA_HOSTS: readonly string[] = [
  "metadata.google.internal",
  "metadata.goog",
  "metadata.azure.internal",
  "metadata.tencentyun.com",
  "metadata.packet.net",
  "metadata.platformequinix.com",
  "instance-data",
  "instance-data.ec2.internal",
  "metadata",
];

/** High-risk non-HTTP(S) URI schemes frequently abused for SSRF, LFI, or XSS (NET003). */
export const DANGEROUS_URI_SCHEMES: ReadonlySet<string> = new Set([
  "file",
  "gopher",
  "dict",
  "ldap",
  "ldaps",
  "javascript",
  "data",
  "vbscript",
  "tftp",
  "jar",
  "php",
  "expect",
  "netdoc",
  "smb",
  "ssh",
  "sftp",
  "telnet",
  "blob",
  "filesystem",
]);

const DEFAULT_SCHEME_PORTS: Readonly<Record<string, number>> = {
  http: 80,
  https: 443,
  ws: 80,
  wss: 443,
  ftp: 21,
  ftps: 990,
  gopher: 70,
  dict: 2628,
  ldap: 389,
  ldaps: 636,
  ssh: 22,
  sftp: 22,
  telnet: 23,
  tftp: 69,
  smb: 445,
};

const OPAQUE_NON_HOST_SCHEMES: ReadonlySet<string> = new Set([
  "javascript",
  "data",
  "vbscript",
  "mailto",
  "about",
  "blob",
  "tel",
  "urn",
]);

const INTERNAL_EXACT_HOSTS: ReadonlySet<string> = new Set([
  "localhost",
  "localhost.localdomain",
  "ip6-localhost",
  "ip6-loopback",
  "broadcasthost",
  "host.docker.internal",
  "gateway.docker.internal",
  "host.containers.internal",
  "kubernetes.default",
  "kubernetes.default.svc",
]);

const INTERNAL_SUFFIXES: readonly string[] = [
  ".localhost",
  ".local",
  ".internal",
  ".home.arpa",
  ".cluster.local",
  ".svc.cluster.local",
];

const LOOPBACK_ALIAS_DOMAINS: readonly string[] = [
  "localtest.me",
  "lvh.me",
  "vcap.me",
  "127.0.0.1.nip.io",
  "127.0.0.1.sslip.io",
];

const WILDCARD_DNS_REBINDING_SUFFIXES: readonly string[] = [
  ".nip.io",
  ".sslip.io",
  ".xip.io",
];

const CONTROL_CHAR_REGEX = /[\x00-\x1f\x7f]/;
const CONFUSABLE_AUTH_CHAR_REGEX = /[\u3002\uff0e\uff61\uff0f\uff20]/;
const SCHEME_PREFIX_REGEX = /^([a-zA-Z][a-zA-Z0-9+.-]*):/;

interface NormalizedPolicy {
  readonly allowedSchemes: ReadonlySet<string>;
  readonly requireHttps: boolean;
  readonly allowedDomains: readonly string[];
  readonly blockedDomains: readonly string[];
  readonly allowedPorts: ReadonlySet<number>;
  readonly blockedPorts: ReadonlySet<number>;
  readonly allowedIps: ReadonlySet<string>;
  readonly blockCloudMetadata: boolean;
  readonly blockPrivateNetworks: boolean;
  readonly blockCredentialsAndConfusion: boolean;
  readonly failOn: Severity;
}

function validatePort(port: number, optionName: string): number {
  if (typeof port !== "number" || !Number.isInteger(port) || port < 1 || port > 65535) {
    throw new RangeError(
      `EgressPolicyGuard option '${optionName}' contains invalid port: ${String(port)} (expected integer 1-65535)`,
    );
  }
  return port;
}

function normalizeSchemeList(schemes: readonly string[]): Set<string> {
  const result = new Set<string>();
  for (const raw of schemes) {
    const cleaned = raw.trim().toLowerCase().replace(/:+$/, "");
    if (!/^[a-z][a-z0-9+.-]*$/.test(cleaned)) {
      throw new RangeError(`EgressPolicyGuard option 'allowedSchemes' contains invalid scheme: "${raw}"`);
    }
    result.add(cleaned);
  }
  return result;
}

function normalizeDomainPattern(pattern: string, optionName: string): string {
  const cleaned = pattern
    .trim()
    .toLowerCase()
    .replace(/^\[|\]$/g, "")
    .replace(/\.+$/, "");
  if (!cleaned || cleaned === "*" || cleaned === "*." || /\s/.test(cleaned)) {
    throw new RangeError(
      `EgressPolicyGuard option '${optionName}' contains invalid domain pattern: "${pattern}"`,
    );
  }
  return cleaned;
}

function normalizePolicy(options: EgressPolicyOptions = {}): NormalizedPolicy {
  const failOn = options.failOn ?? DEFAULT_EGRESS_POLICY_OPTIONS.failOn;
  if (!(failOn in SEVERITY_ORDER)) {
    throw new RangeError(`EgressPolicyGuard option 'failOn' has invalid severity: "${String(failOn)}"`);
  }

  const allowedSchemes = normalizeSchemeList(
    options.allowedSchemes ?? DEFAULT_EGRESS_POLICY_OPTIONS.allowedSchemes,
  );
  const allowedDomains = (options.allowedDomains ?? []).map((p) =>
    normalizeDomainPattern(p, "allowedDomains"),
  );
  const blockedDomains = (options.blockedDomains ?? []).map((p) =>
    normalizeDomainPattern(p, "blockedDomains"),
  );
  const allowedPorts = new Set(
    (options.allowedPorts ?? []).map((p) => validatePort(p, "allowedPorts")),
  );
  const blockedPorts = new Set(
    (options.blockedPorts ?? []).map((p) => validatePort(p, "blockedPorts")),
  );

  const allowedIps = new Set<string>();
  for (const ip of options.allowedIps ?? []) {
    const parsed = parseCanonicalIp(ip);
    if (!parsed) {
      throw new RangeError(`EgressPolicyGuard option 'allowedIps' contains invalid IP address: "${ip}"`);
    }
    allowedIps.add(parsed.canonical);
    if (parsed.embeddedIpv4) {
      allowedIps.add(parsed.embeddedIpv4);
    }
  }

  return {
    allowedSchemes,
    requireHttps: options.requireHttps ?? DEFAULT_EGRESS_POLICY_OPTIONS.requireHttps,
    allowedDomains,
    blockedDomains,
    allowedPorts,
    blockedPorts,
    allowedIps,
    blockCloudMetadata:
      options.blockCloudMetadata ?? DEFAULT_EGRESS_POLICY_OPTIONS.blockCloudMetadata,
    blockPrivateNetworks:
      options.blockPrivateNetworks ?? DEFAULT_EGRESS_POLICY_OPTIONS.blockPrivateNetworks,
    blockCredentialsAndConfusion:
      options.blockCredentialsAndConfusion ??
      DEFAULT_EGRESS_POLICY_OPTIONS.blockCredentialsAndConfusion,
    failOn,
  };
}

function parseIpv4Part(part: string): { value: number; base: 8 | 10 | 16 } | null {
  if (part.length === 0) return null;

  if (/^0[xX][0-9a-fA-F]*$/.test(part)) {
    const hexDigits = part.slice(2);
    if (hexDigits.length === 0) return { value: 0, base: 16 };
    if (hexDigits.length > 8) return null;
    const value = Number.parseInt(hexDigits, 16);
    if (!Number.isSafeInteger(value) || value < 0 || value > 0xffffffff) return null;
    return { value, base: 16 };
  }

  if (/^0[0-7]+$/.test(part)) {
    const value = Number.parseInt(part, 8);
    if (!Number.isSafeInteger(value) || value < 0 || value > 0xffffffff) return null;
    return { value, base: 8 };
  }

  if (/^(?:0|[1-9][0-9]*)$/.test(part)) {
    const value = Number.parseInt(part, 10);
    if (!Number.isSafeInteger(value) || value < 0 || value > 0xffffffff) return null;
    return { value, base: 10 };
  }

  return null;
}

function parseIpv4Host(raw: string): CanonicalIpInfo | null {
  const mapped = raw
    .trim()
    .replace(/[\u3002\uff0e\uff61]/g, ".");
  if (!mapped) return null;

  // Allow at most one trailing dot (valid in DNS/WHATWG IPv4).
  const hadTrailingDot = mapped.endsWith(".");
  const stripped = hadTrailingDot ? mapped.slice(0, -1) : mapped;
  if (!stripped || stripped.endsWith(".")) return null;

  const parts = stripped.split(".");
  if (parts.length < 1 || parts.length > 4) return null;

  const parsedParts: Array<{ value: number; base: 8 | 10 | 16 }> = [];
  for (const part of parts) {
    const parsed = parseIpv4Part(part);
    if (!parsed) return null;
    parsedParts.push(parsed);
  }

  let octets: [number, number, number, number];
  if (parsedParts.length === 1) {
    const a = parsedParts[0]!.value;
    if (a > 0xffffffff) return null;
    octets = [(a >>> 24) & 0xff, (a >>> 16) & 0xff, (a >>> 8) & 0xff, a & 0xff];
  } else if (parsedParts.length === 2) {
    const a = parsedParts[0]!.value;
    const b = parsedParts[1]!.value;
    if (a > 0xff || b > 0xffffff) return null;
    octets = [a, (b >>> 16) & 0xff, (b >>> 8) & 0xff, b & 0xff];
  } else if (parsedParts.length === 3) {
    const a = parsedParts[0]!.value;
    const b = parsedParts[1]!.value;
    const c = parsedParts[2]!.value;
    if (a > 0xff || b > 0xff || c > 0xffff) return null;
    octets = [a, b, (c >>> 8) & 0xff, c & 0xff];
  } else {
    const a = parsedParts[0]!.value;
    const b = parsedParts[1]!.value;
    const c = parsedParts[2]!.value;
    const d = parsedParts[3]!.value;
    if (a > 0xff || b > 0xff || c > 0xff || d > 0xff) return null;
    octets = [a, b, c, d];
  }

  const hasHex = parsedParts.some((p) => p.base === 16);
  const hasOctal = parsedParts.some((p) => p.base === 8);

  let obfuscationKind: ObfuscationKind | undefined;
  if (hasHex) {
    obfuscationKind = "hex";
  } else if (hasOctal) {
    obfuscationKind = "octal";
  } else if (parsedParts.length === 1) {
    obfuscationKind = "decimal_integer";
  } else if (parsedParts.length < 4) {
    obfuscationKind = "short_ipv4";
  }

  const canonical = `${octets[0]}.${octets[1]}.${octets[2]}.${octets[3]}`;
  return {
    canonical,
    version: 4,
    isObfuscated: obfuscationKind !== undefined,
    ...(obfuscationKind ? { obfuscationKind } : {}),
    ipv4Octets: octets,
  };
}

function parseStrictDottedIpv4(raw: string): [number, number, number, number] | null {
  const parts = raw.split(".");
  if (parts.length !== 4) return null;
  const nums: number[] = [];
  for (const part of parts) {
    if (!/^(?:0|[1-9][0-9]{0,2})$/.test(part)) return null;
    const n = Number.parseInt(part, 10);
    if (n < 0 || n > 255) return null;
    nums.push(n);
  }
  return [nums[0]!, nums[1]!, nums[2]!, nums[3]!];
}

function formatCanonicalIpv6(groups: readonly number[]): string {
  // RFC 5952 canonical zero-run compression (longest run of >=2 zeros).
  let bestStart = -1;
  let bestLen = 0;
  let curStart = -1;
  let curLen = 0;

  for (let i = 0; i < 8; i++) {
    if (groups[i] === 0) {
      if (curStart === -1) curStart = i;
      curLen++;
      if (curLen > bestLen) {
        bestStart = curStart;
        bestLen = curLen;
      }
    } else {
      curStart = -1;
      curLen = 0;
    }
  }

  if (bestLen < 2) {
    return groups.map((g) => g.toString(16)).join(":");
  }

  const left = groups
    .slice(0, bestStart)
    .map((g) => g.toString(16))
    .join(":");
  const right = groups
    .slice(bestStart + bestLen)
    .map((g) => g.toString(16))
    .join(":");
  return `${left}::${right}`;
}

function parseIpv6Host(raw: string): CanonicalIpInfo | null {
  let inner = raw.trim();
  if (inner.startsWith("[") && inner.endsWith("]")) {
    inner = inner.slice(1, -1);
  }
  if (!inner.includes(":")) return null;

  // Strip IPv6 zone identifier (e.g. fe80::1%eth0 or fe80::1%25eth0)
  const zoneIdx = inner.indexOf("%");
  if (zoneIdx !== -1) {
    inner = inner.slice(0, zoneIdx);
  }

  // Handle trailing dotted-quad IPv4 suffix (e.g. ::ffff:127.0.0.1)
  let work = inner;
  const lastColon = work.lastIndexOf(":");
  const tail = work.slice(lastColon + 1);
  if (tail.includes(".")) {
    const ipv4 = parseStrictDottedIpv4(tail);
    if (!ipv4) return null;
    const hi = ((ipv4[0] << 8) | ipv4[1]).toString(16);
    const lo = ((ipv4[2] << 8) | ipv4[3]).toString(16);
    work = `${work.slice(0, lastColon + 1)}${hi}:${lo}`;
  }

  const doubleColonParts = work.split("::");
  if (doubleColonParts.length > 2) return null;

  const parseHextets = (segment: string): number[] | null => {
    if (segment === "") return [];
    const tokens = segment.split(":");
    const values: number[] = [];
    for (const token of tokens) {
      if (!/^[0-9a-fA-F]{1,4}$/.test(token)) return null;
      values.push(Number.parseInt(token, 16));
    }
    return values;
  };

  let groups: number[];
  if (doubleColonParts.length === 2) {
    const left = parseHextets(doubleColonParts[0]!);
    const right = parseHextets(doubleColonParts[1]!);
    if (!left || !right) return null;
    const missing = 8 - (left.length + right.length);
    if (missing < 1) return null;
    groups = [...left, ...new Array<number>(missing).fill(0), ...right];
  } else {
    const all = parseHextets(work);
    if (!all || all.length !== 8) return null;
    groups = all;
  }

  const canonical = formatCanonicalIpv6(groups);

  // Detect embedded IPv4 addresses inside IPv6 transition prefixes
  const extractOctetsFromPair = (hi: number, lo: number): [number, number, number, number] => [
    (hi >>> 8) & 0xff,
    hi & 0xff,
    (lo >>> 8) & 0xff,
    lo & 0xff,
  ];

  const isZero = (start: number, end: number): boolean => {
    for (let i = start; i < end; i++) {
      if (groups[i] !== 0) return false;
    }
    return true;
  };

  let embeddedOctets: [number, number, number, number] | undefined;
  let obfuscationKind: ObfuscationKind | undefined;

  if (isZero(0, 5) && groups[5] === 0xffff) {
    // ::ffff:0:0/96 (IPv4-mapped IPv6)
    embeddedOctets = extractOctetsFromPair(groups[6]!, groups[7]!);
    obfuscationKind = "ipv4_mapped_ipv6";
  } else if (isZero(0, 4) && groups[4] === 0xffff && groups[5] === 0) {
    // ::ffff:0:0:0/96 (IPv4-translated IPv6)
    embeddedOctets = extractOctetsFromPair(groups[6]!, groups[7]!);
    obfuscationKind = "ipv4_mapped_ipv6";
  } else if (isZero(0, 6) && (groups[6]! !== 0 || groups[7]! > 1)) {
    // ::/96 IPv4-compatible IPv6 (excluding :: and ::1)
    embeddedOctets = extractOctetsFromPair(groups[6]!, groups[7]!);
    obfuscationKind = "ipv6_compatible";
  } else if (groups[0] === 0x0064 && groups[1] === 0xff9b && isZero(2, 6)) {
    // 64:ff9b::/96 NAT64 well-known prefix
    embeddedOctets = extractOctetsFromPair(groups[6]!, groups[7]!);
    obfuscationKind = "ipv6_nat64";
  } else if (groups[0] === 0x2002) {
    // 2002::/16 6to4 prefix (embedded IPv4 in groups[1..2])
    embeddedOctets = extractOctetsFromPair(groups[1]!, groups[2]!);
    obfuscationKind = "ipv6_6to4";
  }

  const embeddedIpv4 = embeddedOctets
    ? `${embeddedOctets[0]}.${embeddedOctets[1]}.${embeddedOctets[2]}.${embeddedOctets[3]}`
    : undefined;

  return {
    canonical,
    version: 6,
    isObfuscated: obfuscationKind !== undefined,
    ...(obfuscationKind ? { obfuscationKind } : {}),
    ...(embeddedOctets ? { ipv4Octets: embeddedOctets, embeddedIpv4 } : {}),
    ipv6Groups: groups,
  };
}

/**
 * Parses and canonicalizes an IPv4 (including decimal integer, hex, octal, and short forms)
 * or IPv6 (including IPv4-mapped, IPv4-compatible, NAT64, and 6to4) host literal.
 * Returns `null` if `host` is not an IP literal.
 */
export function parseCanonicalIp(host: string): CanonicalIpInfo | null {
  if (typeof host !== "string" || host.trim().length === 0) return null;
  const trimmed = host.trim();
  if (trimmed.includes(":") || (trimmed.startsWith("[") && trimmed.endsWith("]"))) {
    return parseIpv6Host(trimmed);
  }
  return parseIpv4Host(trimmed);
}

/**
 * Matches a normalized hostname against an exact or wildcard domain rule (`*.example.com`).
 * Wildcard `*.example.com` matches subdomains (`api.example.com`, `v1.api.example.com`)
 * without matching the bare apex `example.com` or suffix-spoofed domains like `example.com.evil.net`.
 */
export function matchesDomainPattern(host: string, pattern: string): boolean {
  const normHost = host
    .trim()
    .toLowerCase()
    .replace(/^\[|\]$/g, "")
    .replace(/\.+$/, "");
  const normPattern = pattern
    .trim()
    .toLowerCase()
    .replace(/^\[|\]$/g, "")
    .replace(/\.+$/, "");

  if (!normHost || !normPattern) return false;

  if (normPattern.startsWith("*.")) {
    const suffix = normPattern.slice(1); // ".example.com"
    return normHost.endsWith(suffix) && normHost.length > suffix.length;
  }

  if (normPattern.startsWith(".")) {
    return normHost.endsWith(normPattern) && normHost.length > normPattern.length;
  }

  return normHost === normPattern;
}

function classifyIpv4Range(
  octets: readonly [number, number, number, number],
): { reason: EgressViolationReason; label: string } | null {
  const [a, b] = octets;

  if (a === 0) {
    return { reason: "unspecified_address", label: "unspecified/this-network range (0.0.0.0/8)" };
  }
  if (a === 127) {
    return { reason: "loopback", label: "IPv4 loopback range (127.0.0.0/8)" };
  }
  if (a === 10) {
    return { reason: "private_network", label: "RFC 1918 private network (10.0.0.0/8)" };
  }
  if (a === 172 && b >= 16 && b <= 31) {
    return { reason: "private_network", label: "RFC 1918 private network (172.16.0.0/12)" };
  }
  if (a === 192 && b === 168) {
    return { reason: "private_network", label: "RFC 1918 private network (192.168.0.0/16)" };
  }
  if (a === 169 && b === 254) {
    return { reason: "link_local", label: "IPv4 link-local range (169.254.0.0/16)" };
  }
  if (a === 100 && b >= 64 && b <= 127) {
    return { reason: "carrier_grade_nat", label: "RFC 6598 shared/CGNAT space (100.64.0.0/10)" };
  }
  if (a === 192 && b === 0 && octets[2] === 0) {
    return { reason: "private_network", label: "IETF reserved protocol assignment range (192.0.0.0/24)" };
  }
  if (a === 198 && (b === 18 || b === 19)) {
    return { reason: "private_network", label: "internal benchmark network (198.18.0.0/15)" };
  }
  if (a >= 224) {
    return { reason: "private_network", label: "multicast/reserved IPv4 space (224.0.0.0/4+)" };
  }
  return null;
}

function classifyIpv6Range(
  groups: readonly number[],
): { reason: EgressViolationReason; label: string } | null {
  const allZero = groups.every((g) => g === 0);
  if (allZero) {
    return { reason: "unspecified_address", label: "IPv6 unspecified address (::)" };
  }
  if (groups.slice(0, 7).every((g) => g === 0) && groups[7] === 1) {
    return { reason: "loopback", label: "IPv6 loopback address (::1)" };
  }
  const first = groups[0]!;
  if ((first & 0xfe00) === 0xfc00) {
    return { reason: "ipv6_private_or_special", label: "IPv6 unique local address (fc00::/7)" };
  }
  if ((first & 0xffc0) === 0xfe80) {
    return { reason: "link_local", label: "IPv6 link-local address (fe80::/10)" };
  }
  if ((first & 0xffc0) === 0xfec0) {
    return { reason: "ipv6_private_or_special", label: "IPv6 deprecated site-local address (fec0::/10)" };
  }
  if ((first & 0xff00) === 0xff00) {
    return { reason: "ipv6_private_or_special", label: "IPv6 multicast address (ff00::/8)" };
  }
  if (first === 0x0100 && groups[1] === 0 && groups[2] === 0 && groups[3] === 0) {
    return { reason: "ipv6_private_or_special", label: "IPv6 discard-only prefix (100::/64)" };
  }
  if (first === 0x2001 && groups[1] === 0x0000) {
    return { reason: "ipv6_private_or_special", label: "IPv6 Teredo tunnel prefix (2001::/32)" };
  }
  return null;
}

function isCloudMetadataHostname(host: string): string | null {
  const norm = host.trim().toLowerCase().replace(/\.+$/, "");
  for (const metaHost of CLOUD_METADATA_HOSTS) {
    if (norm === metaHost || (metaHost.includes(".") && norm.endsWith(`.${metaHost}`))) {
      return metaHost;
    }
  }
  return null;
}

function classifyInternalHostname(
  host: string,
): { reason: EgressViolationReason; label: string; isMetadata?: boolean; embeddedIp?: string } | null {
  const norm = host.trim().toLowerCase().replace(/\.+$/, "");
  if (!norm) return null;

  if (INTERNAL_EXACT_HOSTS.has(norm)) {
    return {
      reason: norm.includes("localhost") || norm.includes("loopback") ? "loopback" : "internal_hostname",
      label: `internal/loopback hostname "${norm}"`,
    };
  }

  for (const suffix of INTERNAL_SUFFIXES) {
    if (norm.endsWith(suffix)) {
      return {
        reason: suffix === ".localhost" ? "loopback" : "internal_hostname",
        label: `reserved internal hostname suffix "${suffix}"`,
      };
    }
  }

  for (const alias of LOOPBACK_ALIAS_DOMAINS) {
    if (norm === alias || norm.endsWith(`.${alias}`)) {
      return {
        reason: "dns_rebinding_domain",
        label: `loopback alias domain "${alias}"`,
      };
    }
  }

  // Detect wildcard DNS rebinding domains encoding private/metadata IPs (e.g. 169.254.169.254.nip.io)
  for (const suffix of WILDCARD_DNS_REBINDING_SUFFIXES) {
    if (norm.endsWith(suffix) && norm.length > suffix.length) {
      const prefix = norm.slice(0, -suffix.length);
      // Supports both dotted (127.0.0.1.nip.io, app.127.0.0.1.nip.io) and dashed (127-0-0-1.nip.io)
      const ipMatch = prefix.match(/(?:^|[.-])(\d{1,3}[.-]\d{1,3}[.-]\d{1,3}[.-]\d{1,3})$/);
      if (ipMatch?.[1]) {
        const candidateIp = ipMatch[1].replace(/-/g, ".");
        const parsed = parseStrictDottedIpv4(candidateIp);
        if (parsed) {
          const canonical = `${parsed[0]}.${parsed[1]}.${parsed[2]}.${parsed[3]}`;
          if (canonical in CLOUD_METADATA_IPS) {
            return {
              reason: "cloud_metadata",
              label: `wildcard DNS service resolving to cloud metadata IP ${canonical}`,
              isMetadata: true,
              embeddedIp: canonical,
            };
          }
          const range = classifyIpv4Range(parsed);
          if (range) {
            return {
              reason: "dns_rebinding_domain",
              label: `wildcard DNS service resolving to ${range.label} (${canonical})`,
              embeddedIp: canonical,
            };
          }
        }
      }
    }
  }

  return null;
}

interface RawAuthorityInspection {
  readonly scheme: string | null;
  readonly schemeSeparator: string | null;
  readonly rawAuthority: string | null;
  readonly rawUserinfo: string | null;
  readonly rawHostPort: string | null;
  readonly rawHost: string | null;
  readonly hasBackslashInAuthority: boolean;
  readonly hasMissingDoubleSlash: boolean;
  readonly hasMultipleAtSigns: boolean;
  readonly hasConfusableChars: boolean;
  readonly alternateHosts: readonly string[];
}

function stripPortFromRawHostPort(hostPort: string): string {
  const trimmed = hostPort.trim();
  if (!trimmed) return "";
  if (trimmed.startsWith("[")) {
    const closeIdx = trimmed.indexOf("]");
    return closeIdx !== -1 ? trimmed.slice(0, closeIdx + 1) : trimmed;
  }
  const colonIdx = trimmed.lastIndexOf(":");
  if (colonIdx !== -1) {
    const after = trimmed.slice(colonIdx + 1);
    if (/^\d*$/.test(after)) {
      return trimmed.slice(0, colonIdx);
    }
  }
  return trimmed;
}

function inspectRawUrl(rawUrl: string): RawAuthorityInspection {
  const trimmed = rawUrl.trim();
  const schemeMatch = trimmed.match(SCHEME_PREFIX_REGEX);
  const scheme = schemeMatch ? schemeMatch[1]!.toLowerCase() : null;

  if (!scheme) {
    return {
      scheme: null,
      schemeSeparator: null,
      rawAuthority: null,
      rawUserinfo: null,
      rawHostPort: null,
      rawHost: null,
      hasBackslashInAuthority: trimmed.includes("\\"),
      hasMissingDoubleSlash: false,
      hasMultipleAtSigns: false,
      hasConfusableChars: CONFUSABLE_AUTH_CHAR_REGEX.test(trimmed),
      alternateHosts: [],
    };
  }

  const afterColon = trimmed.slice(scheme.length + 1);
  if (OPAQUE_NON_HOST_SCHEMES.has(scheme)) {
    return {
      scheme,
      schemeSeparator: "",
      rawAuthority: null,
      rawUserinfo: null,
      rawHostPort: null,
      rawHost: null,
      hasBackslashInAuthority: false,
      hasMissingDoubleSlash: false,
      hasMultipleAtSigns: false,
      hasConfusableChars: false,
      alternateHosts: [],
    };
  }

  // Extract leading / or \ separator after `scheme:`
  const sepMatch = afterColon.match(/^([/\\]*)/);
  const leadingSlashes = sepMatch ? sepMatch[1]! : "";
  const hasBackslashInSeparator = leadingSlashes.includes("\\");
  const isHttpLike = scheme === "http" || scheme === "https" || scheme === "ws" || scheme === "wss";
  const hasMissingDoubleSlash = isHttpLike && leadingSlashes !== "//" && !hasBackslashInSeparator;

  // For file:///path there is an empty authority (3 leading slashes).
  if (scheme === "file" && leadingSlashes.length >= 3 && !hasBackslashInSeparator) {
    return {
      scheme,
      schemeSeparator: leadingSlashes,
      rawAuthority: "",
      rawUserinfo: null,
      rawHostPort: "",
      rawHost: "",
      hasBackslashInAuthority: false,
      hasMissingDoubleSlash: false,
      hasMultipleAtSigns: false,
      hasConfusableChars: false,
      alternateHosts: [],
    };
  }

  // Consume up to 2 leading slashes/backslashes (standard authority delimiter)
  const sepLen = Math.min(2, leadingSlashes.length);
  const afterSep = afterColon.slice(sepLen);

  // Raw authority extends until the first forward slash, query, or fragment.
  // Deliberately do NOT stop at backslash `\` so we catch `allowed.com\@169.254.169.254`!
  const boundaryIdx = afterSep.search(/[/?#]/);
  const rawAuthority = boundaryIdx === -1 ? afterSep : afterSep.slice(0, boundaryIdx);

  const hasBackslashInAuthority = hasBackslashInSeparator || rawAuthority.includes("\\");
  const hasConfusableChars = CONFUSABLE_AUTH_CHAR_REGEX.test(rawAuthority);

  const atParts = rawAuthority.split("@");
  const hasMultipleAtSigns = atParts.length > 2;
  const rawUserinfo = atParts.length > 1 ? atParts.slice(0, -1).join("@") : null;
  const rawHostPort = atParts[atParts.length - 1] ?? "";
  const rawHost = stripPortFromRawHostPort(rawHostPort);

  // Collect alternate host interpretations across RFC 3986 vs WHATWG parsers when `\` or `@` appear
  const altSet = new Set<string>();
  if (rawHost) {
    altSet.add(rawHost);
  }
  if (rawAuthority.includes("\\")) {
    for (const piece of rawAuthority.split("\\")) {
      const cleaned = piece.replace(/^@+/, "");
      if (cleaned) {
        const pieceAfterAt = cleaned.includes("@")
          ? cleaned.slice(cleaned.lastIndexOf("@") + 1)
          : cleaned;
        const candidate = stripPortFromRawHostPort(pieceAfterAt);
        if (candidate) altSet.add(candidate);
      }
    }
  }

  return {
    scheme,
    schemeSeparator: leadingSlashes.slice(0, sepLen),
    rawAuthority,
    rawUserinfo,
    rawHostPort,
    rawHost: rawHost || null,
    hasBackslashInAuthority,
    hasMissingDoubleSlash,
    hasMultipleAtSigns,
    hasConfusableChars,
    alternateHosts: Array.from(altSet),
  };
}

function highestSeverity(violations: readonly EgressViolation[]): Severity | null {
  if (violations.length === 0) return null;
  let top = violations[0]!.severity;
  for (let i = 1; i < violations.length; i++) {
    const candidate = violations[i]!.severity;
    if (SEVERITY_ORDER[candidate] > SEVERITY_ORDER[top]) {
      top = candidate;
    }
  }
  return top;
}

function sanitizeNormalizedUrl(parsed: URL): string {
  if (!parsed.username && !parsed.password) {
    return parsed.href;
  }
  const clone = new URL(parsed.href);
  if (clone.username) clone.username = "REDACTED";
  if (clone.password) clone.password = "REDACTED";
  return clone.href;
}

function buildSummary(
  action: EgressAction,
  violations: readonly EgressViolation[],
  target: ParsedEgressTarget,
): string {
  if (action === "allow") {
    const dest = target.normalizedHost
      ? `${target.scheme ?? "url"}://${target.normalizedHost}${target.port ? `:${target.port}` : ""}`
      : target.rawUrl;
    return `Allowed egress target (${dest}).`;
  }
  const codes = [...new Set(violations.map((v) => v.code))].join(", ");
  const headline = violations[0]?.message ?? "Egress policy violation";
  return `${action.toUpperCase()} [${codes}]: ${headline}`;
}

function evaluateUrlAgainstPolicy(rawUrl: string, policy: NormalizedPolicy): EgressVerdict {
  const violations: EgressViolation[] = [];
  const pushViolation = (
    code: EgressRuleCode,
    severity: Severity,
    message: string,
    details?: EgressViolationDetails,
  ): void => {
    const action: "warn" | "block" =
      SEVERITY_ORDER[severity] >= SEVERITY_ORDER[policy.failOn] ? "block" : "warn";
    violations.push({ code, severity, action, message, ...(details ? { details } : {}) });
  };

  if (typeof rawUrl !== "string" || rawUrl.trim().length === 0) {
    const emptyTarget: ParsedEgressTarget = {
      rawUrl: typeof rawUrl === "string" ? rawUrl : "",
      normalizedUrl: null,
      scheme: null,
      rawHost: null,
      normalizedHost: null,
      resolvedIp: null,
      ipVersion: null,
      port: null,
      hasUserinfo: false,
      hasBackslashInAuthority: false,
      isObfuscatedIp: false,
    };
    pushViolation("NET004", "high", "Egress URL is empty or not a valid string", {
      reason: "malformed_url",
    });
    return finalizeVerdict(emptyTarget.rawUrl, emptyTarget, violations);
  }

  // 1. Pre-parse raw inspection for control characters, backslashes, userinfo, and confusables
  const hasControlChars = CONTROL_CHAR_REGEX.test(rawUrl);
  const rawInfo = inspectRawUrl(rawUrl);

  if (hasControlChars && policy.blockCredentialsAndConfusion) {
    pushViolation(
      "NET004",
      "critical",
      "URL contains ASCII control characters (CR/LF/TAB/NULL) enabling parser confusion or request smuggling",
      { reason: "control_characters" },
    );
  }

  // 2. Scheme policy check (NET003)
  if (!rawInfo.scheme) {
    pushViolation(
      "NET004",
      "high",
      "URL is missing an explicit URI scheme (scheme-relative or malformed URL)",
      { reason: "malformed_url" },
    );
  } else {
    const scheme = rawInfo.scheme;
    if (policy.requireHttps && scheme === "http") {
      pushViolation(
        "NET003",
        "high",
        'Plaintext "http://" scheme is disallowed when requireHttps is enabled',
        { reason: "insecure_http", scheme },
      );
    } else if (!policy.allowedSchemes.has(scheme)) {
      const isDangerous = DANGEROUS_URI_SCHEMES.has(scheme);
      pushViolation(
        "NET003",
        isDangerous ? "critical" : "high",
        `Disallowed URI scheme "${scheme}:" (permitted: ${Array.from(policy.allowedSchemes).join(", ")})`,
        { reason: "disallowed_scheme", scheme },
      );
    }
  }

  // 3. Raw authority confusion / embedded credentials checks (NET004)
  if (policy.blockCredentialsAndConfusion) {
    if (rawInfo.hasBackslashInAuthority) {
      pushViolation(
        "NET004",
        "critical",
        "URL authority contains backslash (\\) characters causing WHATWG vs RFC 3986 SSRF parser confusion",
        { reason: "authority_confusion" },
      );
    } else if (rawInfo.hasMissingDoubleSlash) {
      pushViolation(
        "NET004",
        "high",
        `Malformed "${rawInfo.scheme}:" authority missing standard "//" delimiter`,
        { reason: "authority_confusion", scheme: rawInfo.scheme ?? undefined },
      );
    }

    if (rawInfo.hasConfusableChars) {
      pushViolation(
        "NET004",
        "high",
        "URL authority contains fullwidth/confusable Unicode dot or delimiter characters",
        { reason: "authority_confusion" },
      );
    }

    if (rawInfo.rawUserinfo !== null) {
      const userinfo = rawInfo.rawUserinfo;
      const hasPassword = userinfo.includes(":");
      const looksLikeDomainSpoof =
        rawInfo.hasMultipleAtSigns ||
        /^[a-z0-9-]+(?:\.[a-z0-9-]+)+(?::\d+)?$/i.test(userinfo.replace(/\\+$/, ""));

      if (rawInfo.hasMultipleAtSigns) {
        pushViolation(
          "NET004",
          "critical",
          "URL authority contains multiple '@' delimiters indicating SSRF authority parser confusion",
          { reason: "authority_confusion" },
        );
      } else if (looksLikeDomainSpoof) {
        pushViolation(
          "NET004",
          "critical",
          "URL authority embeds domain-like userinfo before '@' (classic SSRF host-spoofing pattern)",
          { reason: "authority_confusion" },
        );
      } else if (hasPassword) {
        pushViolation(
          "NET004",
          "critical",
          "URL embeds credentials (username:password@host) in authority; secrets must not appear in URLs",
          { reason: "embedded_credentials" },
        );
      } else {
        pushViolation(
          "NET004",
          "high",
          "URL embeds userinfo (user@host) in authority",
          { reason: "embedded_credentials" },
        );
      }
    }
  }

  // 4. Parse with WHATWG URL
  let parsed: URL | null = null;
  if (rawInfo.scheme) {
    try {
      parsed = new URL(rawUrl.trim());
    } catch {
      parsed = null;
    }
  }

  const isOpaqueScheme = rawInfo.scheme !== null && OPAQUE_NON_HOST_SCHEMES.has(rawInfo.scheme);
  const isLocalFileWithoutHost =
    rawInfo.scheme === "file" &&
    parsed !== null &&
    parsed.hostname === "" &&
    !rawInfo.rawHost;

  if (!parsed && !isOpaqueScheme) {
    pushViolation("NET004", "high", "URL failed strict parsing (malformed syntax or invalid port)", {
      reason: "malformed_url",
      scheme: rawInfo.scheme ?? undefined,
    });
  }

  // Catch userinfo detected by WHATWG parser even if raw inspection missed an edge case
  const hasUserinfo =
    rawInfo.rawUserinfo !== null ||
    Boolean(parsed && (parsed.username.length > 0 || parsed.password.length > 0));
  if (
    policy.blockCredentialsAndConfusion &&
    hasUserinfo &&
    !violations.some((v) => v.code === "NET004" && (v.details?.reason === "embedded_credentials" || v.details?.reason === "authority_confusion"))
  ) {
    pushViolation(
      "NET004",
      parsed?.password ? "critical" : "high",
      "URL embeds userinfo/credentials in authority",
      { reason: "embedded_credentials" },
    );
  }

  const scheme = parsed ? parsed.protocol.replace(/:$/, "").toLowerCase() : rawInfo.scheme;
  const parsedHostname = parsed ? parsed.hostname.toLowerCase() : null;
  const normalizedHost = parsedHostname
    ? parsedHostname.replace(/^\[|\]$/g, "").replace(/\.+$/, "")
    : rawInfo.rawHost
      ? rawInfo.rawHost.toLowerCase().replace(/^\[|\]$/g, "").replace(/\.+$/, "")
      : null;

  const effectivePort: number | null = (() => {
    if (!parsed || isOpaqueScheme || isLocalFileWithoutHost) return null;
    if (parsed.port) {
      const p = Number.parseInt(parsed.port, 10);
      return Number.isInteger(p) && p >= 1 && p <= 65535 ? p : null;
    }
    return scheme && scheme in DEFAULT_SCHEME_PORTS ? DEFAULT_SCHEME_PORTS[scheme]! : null;
  })();

  // Determine IP canonicalization from raw host FIRST (to preserve obfuscation metadata before WHATWG normalizes it)
  const rawIpInfo = rawInfo.rawHost ? parseCanonicalIp(rawInfo.rawHost) : null;
  const parsedIpInfo = parsedHostname ? parseCanonicalIp(parsedHostname) : null;
  const primaryIpInfo = rawIpInfo ?? parsedIpInfo;

  // Build deduplicated list of candidate host/IP pairs (covers backslash / parser-differential secondary hosts too)
  interface HostCandidate {
    readonly raw: string;
    readonly normalized: string;
    readonly ipInfo: CanonicalIpInfo | null;
  }

  const candidates: HostCandidate[] = [];
  const seenCandidates = new Set<string>();
  const addCandidate = (raw: string | null | undefined, preParsedIp?: CanonicalIpInfo | null): void => {
    if (!raw) return;
    const trimmed = raw.trim();
    if (!trimmed) return;
    const norm = trimmed.toLowerCase().replace(/^\[|\]$/g, "").replace(/\.+$/, "");
    if (!norm) return;
    const ip = preParsedIp ?? parseCanonicalIp(trimmed);
    const dedupKey = ip ? `ip:${ip.canonical}` : `host:${norm}`;
    if (seenCandidates.has(dedupKey)) return;
    seenCandidates.add(dedupKey);
    candidates.push({ raw: trimmed, normalized: norm, ipInfo: ip });
  };

  if (rawInfo.rawHost) {
    addCandidate(rawInfo.rawHost, rawIpInfo);
  }
  if (parsedHostname) {
    addCandidate(parsedHostname, parsedIpInfo);
  }
  for (const alt of rawInfo.alternateHosts) {
    addCandidate(alt);
  }

  // 5. Evaluate NET001 (Cloud Metadata) & NET002 (Private/Loopback/Obfuscated Networks) across all candidate hosts
  let emittedMetadata = false;
  let emittedPrivate = false;
  let primaryResolvedIp: string | null = primaryIpInfo?.embeddedIpv4 ?? primaryIpInfo?.canonical ?? null;
  let primaryIpVersion: 4 | 6 | null = primaryIpInfo?.version ?? null;
  let anyObfuscatedIp = Boolean(primaryIpInfo?.isObfuscated);

  if (!isOpaqueScheme && !isLocalFileWithoutHost) {
    for (const candidate of candidates) {
      if (candidate.ipInfo?.isObfuscated) {
        anyObfuscatedIp = true;
      }

      if (candidate.ipInfo) {
        const ip = candidate.ipInfo;
        const effectiveIpv4 = ip.embeddedIpv4 ?? (ip.version === 4 ? ip.canonical : null);
        const metadataIpKey =
          effectiveIpv4 && effectiveIpv4 in CLOUD_METADATA_IPS
            ? effectiveIpv4
            : ip.canonical in CLOUD_METADATA_IPS
              ? ip.canonical
              : null;

        if (metadataIpKey && policy.blockCloudMetadata) {
          primaryResolvedIp = metadataIpKey;
          primaryIpVersion = ip.version;
          if (!emittedMetadata) {
            emittedMetadata = true;
            const obfNote = ip.isObfuscated
              ? ` via obfuscated ${ip.obfuscationKind} representation ("${candidate.raw}")`
              : "";
            pushViolation(
              "NET001",
              "critical",
              `Blocked cloud metadata endpoint ${metadataIpKey} (${CLOUD_METADATA_IPS[metadataIpKey]})${obfNote}`,
              {
                reason: "cloud_metadata",
                host: candidate.normalized,
                canonicalIp: metadataIpKey,
                ipVersion: ip.version,
                ...(ip.obfuscationKind ? { obfuscationKind: ip.obfuscationKind } : {}),
              },
            );
          }
          continue;
        }

        // Check NET002 private/loopback/link-local/unspecified/CGNAT ranges unless IP is explicitly allowlisted
        if (policy.blockPrivateNetworks) {
          const isExplicitlyAllowedIp =
            policy.allowedIps.has(ip.canonical) ||
            (effectiveIpv4 !== null && policy.allowedIps.has(effectiveIpv4));

          if (!isExplicitlyAllowedIp) {
            const ipv4Range = ip.ipv4Octets ? classifyIpv4Range(ip.ipv4Octets) : null;
            const ipv6Range =
              !ipv4Range && ip.ipv6Groups ? classifyIpv6Range(ip.ipv6Groups) : null;
            const rangeMatch = ipv4Range ?? ipv6Range;

            if (rangeMatch) {
              primaryResolvedIp = effectiveIpv4 ?? ip.canonical;
              primaryIpVersion = ip.version;
              if (!emittedPrivate) {
                emittedPrivate = true;
                const obfNote = ip.isObfuscated
                  ? ` via obfuscated ${ip.obfuscationKind} literal ("${candidate.raw}")`
                  : "";
                pushViolation(
                  "NET002",
                  "high",
                  `Blocked private/internal SSRF target ${effectiveIpv4 ?? ip.canonical} in ${rangeMatch.label}${obfNote}`,
                  {
                    reason: rangeMatch.reason,
                    host: candidate.normalized,
                    canonicalIp: effectiveIpv4 ?? ip.canonical,
                    ipVersion: ip.version,
                    ...(ip.obfuscationKind ? { obfuscationKind: ip.obfuscationKind } : {}),
                  },
                );
              }
            }
          }
        }
      } else {
        // Non-IP hostname checks
        const metaHost = isCloudMetadataHostname(candidate.normalized);
        if (metaHost && policy.blockCloudMetadata) {
          if (!emittedMetadata) {
            emittedMetadata = true;
            pushViolation(
              "NET001",
              "critical",
              `Blocked cloud metadata hostname "${candidate.normalized}" (matched ${metaHost})`,
              {
                reason: "cloud_metadata",
                host: candidate.normalized,
                matchedRule: metaHost,
              },
            );
          }
          continue;
        }

        const internalHost = classifyInternalHostname(candidate.normalized);
        if (internalHost) {
          if (internalHost.isMetadata && policy.blockCloudMetadata) {
            if (!emittedMetadata) {
              emittedMetadata = true;
              primaryResolvedIp = internalHost.embeddedIp ?? primaryResolvedIp;
              pushViolation(
                "NET001",
                "critical",
                `Blocked cloud metadata target "${candidate.normalized}" (${internalHost.label})`,
                {
                  reason: "cloud_metadata",
                  host: candidate.normalized,
                  ...(internalHost.embeddedIp ? { canonicalIp: internalHost.embeddedIp, ipVersion: 4 } : {}),
                },
              );
            }
          } else if (policy.blockPrivateNetworks && !emittedPrivate) {
            emittedPrivate = true;
            primaryResolvedIp = internalHost.embeddedIp ?? primaryResolvedIp;
            pushViolation(
              "NET002",
              "high",
              `Blocked internal/loopback SSRF hostname "${candidate.normalized}" (${internalHost.label})`,
              {
                reason: internalHost.reason,
                host: candidate.normalized,
                ...(internalHost.embeddedIp ? { canonicalIp: internalHost.embeddedIp, ipVersion: 4 } : {}),
              },
            );
          }
        }
      }
    }
  }

  // 6. Domain allowlist / denylist & port policy enforcement (NET005)
  if (!isOpaqueScheme && !isLocalFileWithoutHost && normalizedHost) {
    const hostsToCheck = candidates.length > 0
      ? candidates.map((c) => c.normalized)
      : [normalizedHost];

    // Denylist always takes precedence over allowlist
    let matchedDenyRule: string | null = null;
    let deniedHost: string | null = null;
    for (const h of hostsToCheck) {
      for (const pattern of policy.blockedDomains) {
        if (matchesDomainPattern(h, pattern)) {
          matchedDenyRule = pattern;
          deniedHost = h;
          break;
        }
      }
      if (matchedDenyRule) break;
    }

    if (matchedDenyRule && deniedHost) {
      pushViolation(
        "NET005",
        "high",
        `Host "${deniedHost}" is denied by blockedDomains policy ("${matchedDenyRule}")`,
        {
          reason: "domain_blocked",
          host: deniedHost,
          matchedRule: matchedDenyRule,
        },
      );
    } else if (policy.allowedDomains.length > 0) {
      // Every parsed host interpretation must satisfy the allowlist (prevents backslash bypasses)
      const disallowedHost = hostsToCheck.find(
        (h) => !policy.allowedDomains.some((pattern) => matchesDomainPattern(h, pattern)),
      );
      if (disallowedHost) {
        pushViolation(
          "NET005",
          "high",
          `Host "${disallowedHost}" is not permitted by allowedDomains policy`,
          {
            reason: "domain_not_allowed",
            host: disallowedHost,
          },
        );
      }
    }

    // Port restrictions (blockedPorts takes precedence over allowedPorts)
    if (effectivePort !== null) {
      if (policy.blockedPorts.has(effectivePort)) {
        pushViolation(
          "NET005",
          "high",
          `Destination port ${effectivePort} is denied by blockedPorts policy`,
          {
            reason: "port_blocked",
            host: normalizedHost,
            port: effectivePort,
          },
        );
      } else if (policy.allowedPorts.size > 0 && !policy.allowedPorts.has(effectivePort)) {
        pushViolation(
          "NET005",
          "high",
          `Destination port ${effectivePort} is not permitted by allowedPorts policy (${Array.from(policy.allowedPorts).join(", ")})`,
          {
            reason: "port_not_allowed",
            host: normalizedHost,
            port: effectivePort,
          },
        );
      }
    }
  }

  const target: ParsedEgressTarget = {
    rawUrl,
    normalizedUrl: parsed ? sanitizeNormalizedUrl(parsed) : null,
    scheme,
    rawHost: rawInfo.rawHost,
    normalizedHost,
    resolvedIp: primaryResolvedIp,
    ipVersion: primaryIpVersion,
    port: effectivePort,
    hasUserinfo,
    hasBackslashInAuthority: rawInfo.hasBackslashInAuthority,
    isObfuscatedIp: anyObfuscatedIp,
  };

  return finalizeVerdict(rawUrl, target, violations);
}

function finalizeVerdict(
  url: string,
  target: ParsedEgressTarget,
  violations: EgressViolation[],
): EgressVerdict {
  const sortedViolations = [...violations].sort(
    (a, b) =>
      SEVERITY_ORDER[b.severity] - SEVERITY_ORDER[a.severity] ||
      a.code.localeCompare(b.code),
  );
  const blocked = sortedViolations.some((v) => v.action === "block");
  const action: EgressAction = blocked
    ? "block"
    : sortedViolations.length > 0
      ? "warn"
      : "allow";

  return {
    ok: !blocked,
    allowed: !blocked,
    blocked,
    action,
    severity: highestSeverity(sortedViolations),
    url,
    target,
    violations: sortedViolations,
    summary: buildSummary(action, sortedViolations, target),
  };
}

/**
 * Extracts URL-like tokens (including HTTP(S) and dangerous URI schemes) from free-form text
 * or serialized tool payloads for batch egress inspection.
 */
export function extractUrlsFromText(text: string): string[] {
  if (typeof text !== "string" || text.length === 0) return [];
  const urlRegex =
    /\b(?:https?|ftp|ftps|file|gopher|dict|ldaps?|ws|wss|javascript|data|ssh|sftp|smb|tftp):[^\s"'<>)\]]+/gi;
  const seen = new Set<string>();
  const urls: string[] = [];
  let match: RegExpExecArray | null;
  while ((match = urlRegex.exec(text)) !== null) {
    const cleaned = match[0].replace(/[.,;!?]+$/, "");
    if (cleaned && !seen.has(cleaned)) {
      seen.add(cleaned);
      urls.push(cleaned);
    }
  }
  return urls;
}

/**
 * Error thrown by `EgressPolicyGuard.enforceUrl()` and `enforceEgressUrl()`
 * when an outbound URL violates the configured SSRF / network egress policy.
 */
export class EgressPolicyError extends Error {
  constructor(public readonly verdict: EgressVerdict) {
    super(
      `AgentGuard EgressPolicyGuard BLOCKED: ${
        verdict.violations
          .map((v) => `${v.code}(${v.severity}): ${v.message}`)
          .join("; ") || verdict.summary
      }`,
    );
    this.name = "EgressPolicyError";
  }
}

/**
 * Configurable SSRF & Network Egress Policy Guard implementing rules `NET001`–`NET005`.
 */
export class EgressPolicyGuard {
  private readonly policy: NormalizedPolicy;
  private readonly rawOptions: EgressPolicyOptions;

  constructor(options: EgressPolicyOptions = {}) {
    this.policy = normalizePolicy(options);
    this.rawOptions = { ...options };
  }

  /** Evaluates a single outbound URL against the configured egress policy. */
  public checkUrl(url: string): EgressVerdict {
    return evaluateUrlAgainstPolicy(url, this.policy);
  }

  /** Evaluates an outbound URL and throws `EgressPolicyError` when blocked. */
  public enforceUrl(url: string): EgressVerdict {
    const verdict = this.checkUrl(url);
    if (verdict.blocked) {
      throw new EgressPolicyError(verdict);
    }
    return verdict;
  }

  /** Evaluates a batch of outbound URLs and produces an aggregated report. */
  public checkUrls(urls: readonly string[]): EgressBatchReport {
    const results = urls.map((u) => this.checkUrl(u));
    const violations = results.flatMap((r) => r.violations);
    const blockedCount = results.filter((r) => r.action === "block").length;
    const warnedCount = results.filter((r) => r.action === "warn").length;
    const allowedCount = results.filter((r) => r.action === "allow").length;
    const action: EgressAction =
      blockedCount > 0 ? "block" : warnedCount > 0 ? "warn" : "allow";

    return {
      ok: blockedCount === 0,
      action,
      totalUrls: urls.length,
      allowedCount,
      warnedCount,
      blockedCount,
      severity: highestSeverity(violations),
      results,
      violations,
      summary:
        action === "allow"
          ? `All ${urls.length} outbound URL(s) passed egress policy.`
          : `${action.toUpperCase()}: ${blockedCount} blocked, ${warnedCount} warned out of ${urls.length} URL(s).`,
    };
  }

  /** Extracts URLs from free-form text or JSON payloads and checks them against the policy. */
  public extractAndCheckText(text: string): EgressBatchReport {
    return this.checkUrls(extractUrlsFromText(text));
  }

  /** Returns a shallow snapshot of the options used to initialize this guard. */
  public getPolicy(): Readonly<EgressPolicyOptions> {
    return this.rawOptions;
  }
}

/**
 * Convenience entrypoint to evaluate a single outbound URL against SSRF & egress rules (`NET001`–`NET005`).
 */
export function checkEgressUrl(
  url: string,
  options: EgressPolicyOptions = {},
): EgressVerdict {
  return new EgressPolicyGuard(options).checkUrl(url);
}

/**
 * Convenience entrypoint that validates an outbound URL and throws `EgressPolicyError` when blocked.
 */
export function enforceEgressUrl(
  url: string,
  options: EgressPolicyOptions = {},
): EgressVerdict {
  return new EgressPolicyGuard(options).enforceUrl(url);
}

/**
 * Convenience entrypoint to evaluate multiple outbound URLs against SSRF & egress rules (`NET001`–`NET005`).
 */
export function checkEgressUrls(
  urls: readonly string[],
  options: EgressPolicyOptions = {},
): EgressBatchReport {
  return new EgressPolicyGuard(options).checkUrls(urls);
}
