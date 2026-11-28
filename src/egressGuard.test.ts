import { describe, expect, it } from "vitest";
import {
  EgressPolicyError,
  EgressPolicyGuard,
  checkEgressUrl,
  checkEgressUrls,
  enforceEgressUrl,
  extractUrlsFromText,
  matchesDomainPattern,
  parseCanonicalIp,
} from "./index.js";

describe("EgressPolicyGuard & checkEgressUrl (NET001-NET005)", () => {
  describe("safe public URLs (zero false positives)", () => {
    it("allows legitimate public HTTP/HTTPS URLs including emails in query strings and @ in paths", () => {
      const safeUrls = [
        "https://api.openai.com/v1/chat/completions",
        "https://api.github.com/repos/owner/repo/issues?state=open&assignee=dev@example.com",
        "https://example.com:443/users/@alice/profile#bio",
        "http://docs.python.org/3/library/urllib.html",
        "https://1.1.1.1/dns-query",
        "https://8.8.8.8/resolve?name=example.com",
        "https://[2606:4700:4700::1111]/dns-query",
        // Boundary public IPv4 addresses just outside RFC 1918 & CGNAT ranges
        "https://172.15.255.255/api",
        "https://172.32.0.1/api",
        "https://192.169.1.1/api",
        "https://100.63.255.255/api",
        "https://100.128.0.1/api",
        // Hostnames that superficially resemble blocked tokens
        "https://notlocalhost.example.com/",
        "https://metadata.example.com/v1/schema",
      ];

      for (const url of safeUrls) {
        const verdict = checkEgressUrl(url);
        expect(verdict.ok, `Expected safe URL to pass: ${url}`).toBe(true);
        expect(verdict.allowed).toBe(true);
        expect(verdict.blocked).toBe(false);
        expect(verdict.action).toBe("allow");
        expect(verdict.severity).toBeNull();
        expect(verdict.violations).toEqual([]);
      }
    });
  });

  describe("NET001: cloud metadata endpoint access", () => {
    it("blocks AWS, ECS, EKS, GCP, AWS IPv6, Alibaba, Oracle, and Azure metadata endpoints", () => {
      const metadataUrls = [
        "http://169.254.169.254/latest/meta-data/iam/security-credentials/",
        "http://169.254.170.2/v2/credentials/task-role",
        "http://169.254.170.23/v1/credentials",
        "http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token",
        "http://metadata.google.internal./computeMetadata/v1/",
        "http://metadata.goog/computeMetadata/v1/",
        "http://metadata/computeMetadata/v1/",
        "http://[fd00:ec2::254]/latest/meta-data/",
        "http://[FD00:0EC2:0000:0000:0000:0000:0000:0254]/latest/api/token",
        "http://100.100.100.200/latest/meta-data/ram/security-credentials/",
        "http://192.0.0.192/opc/v2/instance/",
        "http://168.63.129.16/machine/?comp=goalstate",
      ];

      for (const url of metadataUrls) {
        const verdict = checkEgressUrl(url);
        expect(verdict.blocked, `Expected metadata URL to be blocked: ${url}`).toBe(true);
        expect(verdict.severity).toBe("critical");
        expect(verdict.violations.some((v) => v.code === "NET001")).toBe(true);
        // Should classify cleanly as NET001 without duplicating NET002 noise
        expect(verdict.violations.some((v) => v.code === "NET002")).toBe(false);
      }
    });

    it("catches obfuscated IP encodings and wildcard DNS targeting cloud metadata endpoints", () => {
      const obfuscatedMetadataUrls = [
        { url: "http://2852039166/latest/meta-data/", kind: "decimal_integer" },
        { url: "http://0xa9fea9fe/latest/meta-data/", kind: "hex" },
        { url: "http://0251.0376.0251.0376/latest/meta-data/", kind: "octal" },
        { url: "http://[::ffff:169.254.169.254]/latest/meta-data/", kind: "ipv4_mapped_ipv6" },
        { url: "http://[::ffff:a9fe:a9fe]/latest/meta-data/", kind: "ipv4_mapped_ipv6" },
        { url: "http://[64:ff9b::169.254.169.254]/latest/meta-data/", kind: "ipv6_nat64" },
      ] as const;

      for (const { url, kind } of obfuscatedMetadataUrls) {
        const verdict = checkEgressUrl(url);
        expect(verdict.blocked, `Expected obfuscated metadata URL blocked: ${url}`).toBe(true);
        expect(verdict.target.resolvedIp).toBe("169.254.169.254");
        expect(verdict.target.isObfuscatedIp).toBe(true);
        const net001 = verdict.violations.find((v) => v.code === "NET001");
        expect(net001).toBeDefined();
        expect(net001?.severity).toBe("critical");
        expect(net001?.details?.obfuscationKind).toBe(kind);
      }

      const nipMetadata = checkEgressUrl("http://169.254.169.254.nip.io/latest/meta-data/");
      expect(nipMetadata.blocked).toBe(true);
      expect(nipMetadata.violations.some((v) => v.code === "NET001")).toBe(true);
    });
  });

  describe("NET002: private networks, loopback, link-local & obfuscated IP bypasses", () => {
    it("blocks RFC1918 private networks, loopback, link-local, CGNAT, unspecified, and IPv6 local targets", () => {
      const internalUrls = [
        "http://10.0.0.1/admin",
        "http://10.255.255.254:8080/internal",
        "http://172.16.0.1/metrics",
        "http://172.31.255.254/status",
        "http://192.168.0.1/router",
        "http://192.168.1.42:3000/api",
        "http://127.0.0.1:8080/debug",
        "http://127.255.255.254/",
        "http://localhost:5432/",
        "http://sub.localhost/api",
        "http://[::1]:8000/health",
        "http://[0:0:0:0:0:0:0:1]/admin",
        "http://[::]/",
        "http://0.0.0.0:9200/_cat/indices",
        "http://169.254.1.1/link-local",
        "http://100.64.0.1/tailscale",
        "http://[fe80::1]/link-local",
        "http://[fc00::1]/ula",
        "http://[fd12:3456:789a::1]/internal",
        "http://host.docker.internal:2375/containers/json",
        "http://kubernetes.default.svc/api/v1/secrets",
        "http://redis.prod.svc.cluster.local:6379/",
        "http://printer.local/status",
        "http://vault.corp.internal/v1/secret",
        "http://localtest.me/admin",
        "http://127.0.0.1.sslip.io/admin",
      ];

      for (const url of internalUrls) {
        const verdict = checkEgressUrl(url);
        expect(verdict.blocked, `Expected internal URL to be blocked: ${url}`).toBe(true);
        expect(verdict.violations.some((v) => v.code === "NET002")).toBe(true);
      }
    });

    it("detects decimal integer, hex, octal, short IPv4, and IPv4-mapped/compatible/NAT64/6to4 IPv6 bypasses", () => {
      const bypassCases = [
        { url: "http://2130706433/", ip: "127.0.0.1", kind: "decimal_integer" },
        { url: "http://0x7f000001/", ip: "127.0.0.1", kind: "hex" },
        { url: "http://0x7f.0x00.0x00.0x01/", ip: "127.0.0.1", kind: "hex" },
        { url: "http://0177.0.0.1/", ip: "127.0.0.1", kind: "octal" },
        { url: "http://0177.0000.0000.0001/", ip: "127.0.0.1", kind: "octal" },
        { url: "http://017700000001/", ip: "127.0.0.1", kind: "octal" },
        { url: "http://127.1/", ip: "127.0.0.1", kind: "short_ipv4" },
        { url: "http://127.0.1/", ip: "127.0.0.1", kind: "short_ipv4" },
        { url: "http://10.1/", ip: "10.0.0.1", kind: "short_ipv4" },
        { url: "http://0/", ip: "0.0.0.0", kind: "decimal_integer" },
        { url: "http://0x0a000001/", ip: "10.0.0.1", kind: "hex" },
        { url: "http://3232235777/", ip: "192.168.1.1", kind: "decimal_integer" },
        { url: "http://[::ffff:127.0.0.1]/", ip: "127.0.0.1", kind: "ipv4_mapped_ipv6" },
        { url: "http://[::ffff:7f00:1]/", ip: "127.0.0.1", kind: "ipv4_mapped_ipv6" },
        { url: "http://[0:0:0:0:0:ffff:10.0.0.5]/", ip: "10.0.0.5", kind: "ipv4_mapped_ipv6" },
        { url: "http://[::127.0.0.1]/", ip: "127.0.0.1", kind: "ipv6_compatible" },
        { url: "http://[64:ff9b::10.0.0.1]/", ip: "10.0.0.1", kind: "ipv6_nat64" },
        { url: "http://[2002:7f00:0001::1]/", ip: "127.0.0.1", kind: "ipv6_6to4" },
      ] as const;

      for (const { url, ip, kind } of bypassCases) {
        const verdict = checkEgressUrl(url);
        expect(verdict.blocked, `Expected obfuscated IP bypass blocked: ${url}`).toBe(true);
        expect(verdict.target.isObfuscatedIp).toBe(true);
        expect(verdict.target.resolvedIp).toBe(ip);
        const net002 = verdict.violations.find((v) => v.code === "NET002");
        expect(net002, `Expected NET002 on ${url}`).toBeDefined();
        expect(net002?.details?.canonicalIp).toBe(ip);
        expect(net002?.details?.obfuscationKind).toBe(kind);
      }
    });

    it("supports explicit allowedIps bypass for approved internal gateways without weakening NET001", () => {
      const guard = new EgressPolicyGuard({
        allowedIps: ["10.0.1.5"],
      });

      expect(guard.checkUrl("https://10.0.1.5/internal-api").ok).toBe(true);
      expect(guard.checkUrl("https://10.0.1.6/internal-api").blocked).toBe(true);
      // Metadata endpoint remains blocked even if listed in allowedIps unless blockCloudMetadata=false
      const metaWithAllowed = new EgressPolicyGuard({ allowedIps: ["169.254.169.254"] });
      expect(metaWithAllowed.checkUrl("http://169.254.169.254/latest/meta-data/").blocked).toBe(true);
    });
  });

  describe("NET003: dangerous and disallowed URI schemes", () => {
    it("blocks file://, gopher://, dict://, ftp://, ldap://, javascript:, and data: schemes", () => {
      const dangerousSchemeUrls = [
        { url: "file:///etc/passwd", expectedSeverity: "critical" },
        { url: "gopher://127.0.0.1:6379/_INFO", expectedSeverity: "critical" },
        { url: "dict://127.0.0.1:11211/stat", expectedSeverity: "critical" },
        { url: "ftp://files.example.com/archive.tar.gz", expectedSeverity: "high" },
        { url: "ldap://directory.example.com/dc=corp,dc=com", expectedSeverity: "critical" },
        { url: "ldaps://10.0.0.5/dc=corp", expectedSeverity: "critical" },
        { url: "javascript:alert(document.cookie)", expectedSeverity: "critical" },
        { url: "data:text/html;base64,PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg==", expectedSeverity: "critical" },
      ] as const;

      for (const { url, expectedSeverity } of dangerousSchemeUrls) {
        const verdict = checkEgressUrl(url);
        expect(verdict.blocked, `Expected scheme URL blocked: ${url}`).toBe(true);
        const net003 = verdict.violations.find((v) => v.code === "NET003");
        expect(net003, `Expected NET003 for ${url}`).toBeDefined();
        expect(net003?.severity).toBe(expectedSeverity);
      }

      // Compound detection: gopher://127.0.0.1:6379/ triggers BOTH NET003 and NET002
      const gopherLocal = checkEgressUrl("gopher://127.0.0.1:6379/_INFO");
      expect(gopherLocal.violations.map((v) => v.code)).toEqual(
        expect.arrayContaining(["NET003", "NET002"]),
      );

      // Opaque schemes like file:///etc/passwd or javascript: should not raise bogus malformed_url
      const fileVerdict = checkEgressUrl("file:///etc/passwd");
      expect(fileVerdict.violations.every((v) => v.code === "NET003")).toBe(true);
    });

    it("enforces requireHttps and custom allowedSchemes cleanly", () => {
      const strictHttps = new EgressPolicyGuard({ requireHttps: true });
      const httpRes = strictHttps.checkUrl("http://api.example.com/v1");
      expect(httpRes.blocked).toBe(true);
      expect(httpRes.violations[0]?.code).toBe("NET003");
      expect(httpRes.violations[0]?.details?.reason).toBe("insecure_http");
      expect(strictHttps.checkUrl("https://api.example.com/v1").ok).toBe(true);

      const wsGuard = new EgressPolicyGuard({ allowedSchemes: ["https", "wss"] });
      expect(wsGuard.checkUrl("wss://stream.example.com/events").ok).toBe(true);
      expect(wsGuard.checkUrl("ws://stream.example.com/events").blocked).toBe(true);
    });
  });

  describe("NET004: credential leakage & SSRF parser-confusion tricks", () => {
    it("blocks userinfo host spoofing and embedded credentials without echoing raw secrets", () => {
      const spoofed = checkEgressUrl("https://allowed.com@169.254.169.254/latest/meta-data/", {
        allowedDomains: ["allowed.com"],
      });
      expect(spoofed.blocked).toBe(true);
      expect(spoofed.target.hasUserinfo).toBe(true);
      const codes = spoofed.violations.map((v) => v.code);
      expect(codes).toContain("NET004");
      expect(codes).toContain("NET001");
      expect(codes).toContain("NET005");

      const secretPass = "SuperSecretP@ssw0rd999";
      const withCreds = checkEgressUrl(`https://svc-user:${secretPass}@api.example.com/v1/items`);
      expect(withCreds.blocked).toBe(true);
      expect(withCreds.violations.some((v) => v.code === "NET004" && v.severity === "critical")).toBe(
        true,
      );
      // Verify credentials are redacted from normalizedUrl and never leaked in messages
      expect(withCreds.target.normalizedUrl).not.toContain(secretPass);
      expect(JSON.stringify(withCreds.violations)).not.toContain(secretPass);

      const usernameOnly = checkEgressUrl("https://admin@api.example.com/v1/items");
      expect(usernameOnly.blocked).toBe(true);
      expect(usernameOnly.violations[0]?.code).toBe("NET004");
    });

    it("blocks backslash authority confusion, multi-@ confusion, control chars, fullwidth dots, and malformed URLs", () => {
      // WHATWG treats `\` as `/` (host=allowed.com), whereas RFC3986 parsers see host=169.254.169.254
      const backslashSpoof = checkEgressUrl(
        "https://allowed.com\\@169.254.169.254/latest/meta-data/",
        { allowedDomains: ["allowed.com"] },
      );
      expect(backslashSpoof.blocked).toBe(true);
      expect(backslashSpoof.target.hasBackslashInAuthority).toBe(true);
      const codes = backslashSpoof.violations.map((v) => v.code);
      expect(codes).toContain("NET004");
      expect(codes).toContain("NET001");
      expect(codes).toContain("NET005");

      const schemeBackslash = checkEgressUrl("http:\\\\127.0.0.1/admin");
      expect(schemeBackslash.blocked).toBe(true);
      expect(schemeBackslash.violations.map((v) => v.code)).toEqual(
        expect.arrayContaining(["NET004", "NET002"]),
      );

      const multiAt = checkEgressUrl("https://a@b@127.0.0.1/");
      expect(multiAt.blocked).toBe(true);
      expect(multiAt.violations.map((v) => v.code)).toEqual(
        expect.arrayContaining(["NET004", "NET002"]),
      );

      const crlf = checkEgressUrl("https://api.example.com/\r\nX-Injected: true");
      expect(crlf.blocked).toBe(true);
      expect(crlf.violations.some((v) => v.code === "NET004" && v.details?.reason === "control_characters")).toBe(
        true,
      );

      const tabSmuggle = checkEgressUrl("ht\ttp://169.254.169.254/latest/meta-data/");
      expect(tabSmuggle.blocked).toBe(true);
      expect(tabSmuggle.violations.some((v) => v.code === "NET004")).toBe(true);

      const fullwidthDots = checkEgressUrl("http://127。0。0。1/admin");
      expect(fullwidthDots.blocked).toBe(true);
      expect(fullwidthDots.violations.map((v) => v.code)).toEqual(
        expect.arrayContaining(["NET004", "NET002"]),
      );

      const schemeRelative = checkEgressUrl("//169.254.169.254/latest/meta-data/");
      expect(schemeRelative.blocked).toBe(true);
      expect(schemeRelative.violations.some((v) => v.code === "NET004")).toBe(true);

      const empty = checkEgressUrl("   ");
      expect(empty.blocked).toBe(true);
      expect(empty.violations[0]?.code).toBe("NET004");
    });
  });

  describe("NET005: domain allowlist/denylist and port policy enforcement", () => {
    it("enforces exact & wildcard domain allowlists and gives blockedDomains precedence", () => {
      const guard = new EgressPolicyGuard({
        allowedDomains: ["api.github.com", "*.example.com"],
        blockedDomains: ["admin.example.com", "*.staging.example.com"],
      });

      expect(guard.checkUrl("https://api.github.com/repos/a/b").ok).toBe(true);
      expect(guard.checkUrl("https://API.GITHUB.COM./repos/a/b").ok).toBe(true);
      expect(guard.checkUrl("https://docs.example.com/guide").ok).toBe(true);
      expect(guard.checkUrl("https://v2.api.example.com/health").ok).toBe(true);

      // Apex is not matched by wildcard `*.example.com`
      const apex = guard.checkUrl("https://example.com/");
      expect(apex.blocked).toBe(true);
      expect(apex.violations[0]?.code).toBe("NET005");
      expect(apex.violations[0]?.details?.reason).toBe("domain_not_allowed");

      // Suffix spoofing must never match wildcard or exact entries
      expect(guard.checkUrl("https://api.github.com.evil.net/").blocked).toBe(true);
      expect(guard.checkUrl("https://docs.example.com.attacker.org/").blocked).toBe(true);
      expect(guard.checkUrl("https://evil-example.com/").blocked).toBe(true);

      // Denylist overrides allowlist
      const blockedExact = guard.checkUrl("https://admin.example.com/panel");
      expect(blockedExact.blocked).toBe(true);
      expect(blockedExact.violations[0]?.code).toBe("NET005");
      expect(blockedExact.violations[0]?.details?.reason).toBe("domain_blocked");

      const blockedWildcard = guard.checkUrl("https://api.staging.example.com/v1");
      expect(blockedWildcard.blocked).toBe(true);
      expect(blockedWildcard.violations[0]?.code).toBe("NET005");
      expect(blockedWildcard.violations[0]?.details?.reason).toBe("domain_blocked");
    });

    it("enforces allowedPorts and blockedPorts with implicit scheme default port resolution", () => {
      const guard = new EgressPolicyGuard({
        allowedPorts: [80, 443, 8443],
        blockedPorts: [80],
      });

      // Implicit 443 allowed; explicit 8443 allowed
      expect(guard.checkUrl("https://api.example.com/v1").ok).toBe(true);
      expect(guard.checkUrl("https://api.example.com:8443/v1").ok).toBe(true);

      // Implicit HTTP port 80 blocked because blockedPorts takes precedence over allowedPorts
      const port80 = guard.checkUrl("http://api.example.com/v1");
      expect(port80.blocked).toBe(true);
      expect(port80.target.port).toBe(80);
      expect(port80.violations[0]?.code).toBe("NET005");
      expect(port80.violations[0]?.details?.reason).toBe("port_blocked");

      // Port 9000 not in allowedPorts
      const port9000 = guard.checkUrl("https://api.example.com:9000/v1");
      expect(port9000.blocked).toBe(true);
      expect(port9000.violations[0]?.code).toBe("NET005");
      expect(port9000.violations[0]?.details?.reason).toBe("port_not_allowed");
    });
  });

  describe("enforcement, batch checking, text extraction, helpers & option validation", () => {
    it("throws EgressPolicyError on enforceUrl / enforceEgressUrl and supports failOn='critical' warn mode", () => {
      expect(() =>
        enforceEgressUrl("http://169.254.169.254/latest/meta-data/"),
      ).toThrow(EgressPolicyError);

      let caught: unknown;
      try {
        enforceEgressUrl("http://127.0.0.1:8080/internal");
      } catch (err) {
        caught = err;
      }
      expect(caught).toBeInstanceOf(EgressPolicyError);
      expect((caught as EgressPolicyError).verdict.blocked).toBe(true);

      // With failOn: "critical", high-severity NET002 emits "warn" instead of "block"
      const warnGuard = new EgressPolicyGuard({ failOn: "critical" });
      const warnVerdict = warnGuard.enforceUrl("http://10.0.0.5/internal");
      expect(warnVerdict.action).toBe("warn");
      expect(warnVerdict.blocked).toBe(false);
      expect(warnVerdict.violations[0]?.code).toBe("NET002");
      expect(warnVerdict.violations[0]?.action).toBe("warn");

      // Critical NET001 still blocks under failOn: "critical"
      expect(() => warnGuard.enforceUrl("http://169.254.169.254/latest/meta-data/")).toThrow(
        EgressPolicyError,
      );
    });

    it("supports checkEgressUrls batch reporting and extractAndCheckText payload scanning", () => {
      const batch = checkEgressUrls(
        [
          "https://api.github.com/zen",
          "http://169.254.169.254/latest/meta-data/",
          "gopher://127.0.0.1:6379/_INFO",
        ],
        { allowedDomains: ["api.github.com"] },
      );

      expect(batch.ok).toBe(false);
      expect(batch.action).toBe("block");
      expect(batch.totalUrls).toBe(3);
      expect(batch.allowedCount).toBe(1);
      expect(batch.blockedCount).toBe(2);
      expect(batch.severity).toBe("critical");

      const toolPayload =
        'Fetch docs at https://docs.example.com/api and mirror to http://0x7f000001/collect or file:///etc/passwd.';
      const extracted = extractUrlsFromText(toolPayload);
      expect(extracted).toEqual([
        "https://docs.example.com/api",
        "http://0x7f000001/collect",
        "file:///etc/passwd",
      ]);

      const guard = new EgressPolicyGuard({ allowedDomains: ["*.example.com"] });
      const textReport = guard.extractAndCheckText(toolPayload);
      expect(textReport.ok).toBe(false);
      expect(textReport.allowedCount).toBe(1);
      expect(textReport.blockedCount).toBe(2);
    });

    it("exports accurate parseCanonicalIp and matchesDomainPattern helpers and validates bad options", () => {
      expect(parseCanonicalIp("2130706433")).toMatchObject({
        canonical: "127.0.0.1",
        version: 4,
        isObfuscated: true,
        obfuscationKind: "decimal_integer",
      });
      expect(parseCanonicalIp("::ffff:169.254.169.254")).toMatchObject({
        version: 6,
        isObfuscated: true,
        embeddedIpv4: "169.254.169.254",
        obfuscationKind: "ipv4_mapped_ipv6",
      });
      expect(parseCanonicalIp("api.example.com")).toBeNull();

      expect(matchesDomainPattern("api.example.com", "*.example.com")).toBe(true);
      expect(matchesDomainPattern("example.com", "*.example.com")).toBe(false);
      expect(matchesDomainPattern("example.com.evil.com", "*.example.com")).toBe(false);
      expect(matchesDomainPattern("API.Example.COM.", "api.example.com")).toBe(true);

      expect(() => new EgressPolicyGuard({ allowedPorts: [0] })).toThrow(RangeError);
      expect(() => new EgressPolicyGuard({ blockedPorts: [70000] })).toThrow(RangeError);
      expect(() => new EgressPolicyGuard({ allowedDomains: ["*"] })).toThrow(RangeError);
      expect(() => new EgressPolicyGuard({ allowedIps: ["not-an-ip"] })).toThrow(RangeError);
      expect(() => new EgressPolicyGuard({ allowedSchemes: ["123bad"] })).toThrow(RangeError);
    });
  });
});
