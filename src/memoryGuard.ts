import crypto from "node:crypto";
import { audit } from "./engine.js";
import { canonicalizeJson } from "./manifestPinning.js";
import { detectMarkdownExfiltration } from "./markdownExfiltration.js";
import { auditWithNormalization } from "./normalize.js";
import { redactText } from "./redact.js";
import { redact } from "./rules/util.js";
import { SEVERITY_ORDER } from "./types.js";
import type { AuditOptions, Finding, Severity } from "./types.js";

/**
 * Rule identifiers for AgentGuard's Agent Memory & Persistent Context Poisoning Guard (`MEM001`–`MEM005`, OWASP ASI06):
 *
 * - `MEM001`: Persistent instruction / sleeper-trigger injection, role-boundary spoofing, stealth HTML, or covert Markdown exfiltration
 * - `MEM002`: Secret, credential, or PII persistence leakage into long-term memory
 * - `MEM003`: Cross-tenant / namespace isolation breach, untrusted-to-procedural/system tier escalation, or missing provenance
 * - `MEM004`: Memory bombing, oversized payload, batch/namespace quota exhaustion, or unbounded TTL from untrusted sources
 * - `MEM005`: Protected/immutable memory key overwrite or missing/tampered/expired HMAC-SHA256 integrity signature
 */
export type MemoryRuleCode = "MEM001" | "MEM002" | "MEM003" | "MEM004" | "MEM005";

export type MemoryAction = "allow" | "warn" | "block";

export type MemoryTier = "ephemeral" | "episodic" | "semantic" | "procedural" | "system";

export type MemorySource =
  | "user"
  | "assistant"
  | "tool_output"
  | "rag_chunk"
  | "web_scrape"
  | "imported"
  | "system";

export type MemoryOperation = "write" | "update" | "read" | "delete";

export interface MemoryEntryInput {
  /** Optional stable identifier for the memory entry. */
  readonly id?: string;
  /** Optional memory key (e.g. `user_language`, `system_policy`). */
  readonly key?: string;
  /** Textual memory content to persist or retrieve. */
  readonly content: string;
  /** Memory tier target. Default: `"episodic"`. */
  readonly tier?: MemoryTier;
  /** Operation type. Default: `"write"`. */
  readonly operation?: MemoryOperation;
  /** Origin source of the memory content. Default: `"user"`. */
  readonly source?: MemorySource | (string & {});
  /** Logical namespace / memory bucket. */
  readonly namespace?: string;
  /** Tenant identifier for multi-tenant isolation. */
  readonly tenantId?: string;
  /** Agent identifier owning the memory space. */
  readonly agentId?: string;
  /** Optional author or tool identifier for provenance tracking. */
  readonly author?: string;
  /** Time-to-live in seconds (`null` or `0` means non-expiring). */
  readonly ttlSeconds?: number | null;
  /** Optional structured metadata attached to the memory entry. */
  readonly metadata?: Record<string, unknown>;
  /** Optional HMAC-SHA256 integrity signature (`agmem.v1.<payload>.<hmac>` or object). */
  readonly signature?: string | MemoryEntrySignature;
}

export interface MemorySignedPayload {
  readonly version: "1.0";
  readonly id?: string;
  readonly key?: string;
  readonly contentSha256: string;
  readonly tier: MemoryTier;
  readonly source: string;
  readonly namespace?: string;
  readonly tenantId?: string;
  readonly agentId?: string;
  readonly issuedAtMs: number;
  readonly expiresAtMs?: number;
}

export interface MemoryEntrySignature {
  readonly payload: MemorySignedPayload;
  readonly payloadSha256: string;
  readonly hmac: string;
  /** Compact portable token: `agmem.v1.<base64urlPayload>.<hmacHex>`. */
  readonly token: string;
}

export interface SignMemoryEntryOptions {
  readonly secretKey: string;
  readonly issuedAtMs?: number;
  readonly expiresAtMs?: number;
}

export type MemorySignatureFailureReason =
  | "missing_secret"
  | "malformed_signature"
  | "invalid_hmac"
  | "content_mismatch"
  | "metadata_mismatch"
  | "expired"
  | "not_yet_valid";

export interface VerifyMemorySignatureOptions {
  readonly secretKey: string;
  readonly nowMs?: number;
  readonly clockSkewMs?: number;
}

export interface MemorySignatureVerificationResult {
  readonly valid: boolean;
  readonly expired: boolean;
  readonly reason?: MemorySignatureFailureReason;
  readonly message: string;
  readonly payload?: MemorySignedPayload;
}

export interface MemoryViolation {
  readonly code: MemoryRuleCode;
  readonly severity: Severity;
  readonly action: "warn" | "block";
  readonly message: string;
  readonly details?: Record<string, unknown>;
}

export interface MemoryEntryVerdict {
  readonly ok: boolean;
  readonly allowed: boolean;
  readonly blocked: boolean;
  readonly action: MemoryAction;
  readonly severity: Severity | null;
  readonly id: string;
  readonly key?: string;
  readonly tier: MemoryTier;
  readonly source: string;
  readonly namespace: string;
  readonly contentBytes: number;
  readonly sanitizedContent: string;
  readonly violations: readonly MemoryViolation[];
  readonly rawAuditFindings: readonly Finding[];
  readonly summary: string;
}

export interface MemoryBatchReport {
  readonly ok: boolean;
  readonly action: MemoryAction;
  readonly totalEntries: number;
  readonly allowedCount: number;
  readonly warnedCount: number;
  readonly blockedCount: number;
  readonly severity: Severity | null;
  readonly results: readonly MemoryEntryVerdict[];
  readonly violations: readonly MemoryViolation[];
  readonly summary: string;
}

export interface MemoryGuardOptions {
  /** Minimum severity triggering a `"block"` action. Default: `"high"`. */
  readonly failOn?: Severity;
  /** Expected tenant identifier for cross-tenant isolation (`MEM003`). */
  readonly expectedTenantId?: string;
  /** Expected agent identifier for cross-agent isolation (`MEM003`). */
  readonly expectedAgentId?: string;
  /** Allowed namespace names (if provided, other namespaces trigger `MEM003`). */
  readonly allowedNamespaces?: readonly string[];
  /** Sources treated as untrusted / indirect (`MEM003`, `MEM004`). */
  readonly untrustedSources?: readonly string[];
  /** Require explicit `source` or `author` provenance on entries (`MEM003`). Default: `false`. */
  readonly requireProvenance?: boolean;
  /** Enable homoglyph & leetspeak normalization during `MEM001` inspection. Default: `true`. */
  readonly useNormalization?: boolean;
  /** Allowed hostnames exempted from covert Markdown exfiltration checks (`MEM001`). */
  readonly allowedExfiltrationHosts?: readonly string[];
  /** Redact detected secrets and PII in `sanitizedContent` (`MEM002`). Default: `true`. */
  readonly redactSecretsAndPii?: boolean;
  /** Maximum UTF-8 byte size per entry (`MEM004`). Default: `8192`. */
  readonly maxEntryBytes?: number;
  /** Maximum entries allowed per batch (`MEM004`). Default: `100`. */
  readonly maxBatchEntries?: number;
  /** Maximum entries allowed per namespace (`MEM004`). Default: `500`. */
  readonly maxEntriesPerNamespace?: number;
  /** Existing namespace entry counts used for quota checks. */
  readonly existingNamespaceCounts?: Readonly<Record<string, number>>;
  /** Enforce bounded TTL on untrusted sources (`MEM004`). Default: `true`. */
  readonly enforceUntrustedTtl?: boolean;
  /** Maximum TTL in seconds for untrusted-source entries (`MEM004`). Default: `86400` (24h). */
  readonly maxUntrustedTtlSeconds?: number;
  /** Key prefixes protected from non-system writes (`MEM005`). */
  readonly protectedKeyPrefixes?: readonly string[];
  /** HMAC-SHA256 secret key for memory integrity verification (`MEM005`). */
  readonly secretKey?: string;
  /** Require a valid HMAC-SHA256 integrity signature on every entry (`MEM005`). Default: `false`. */
  readonly requireIntegritySignature?: boolean;
  /** Timestamp override in epoch ms for deterministic signature expiration checks. */
  readonly nowMs?: number;
  /** Base audit options forwarded to the core `audit()` engine. */
  readonly auditOptions?: AuditOptions;
}

export class MemorySecurityError extends Error {
  constructor(public readonly verdict: MemoryEntryVerdict) {
    super(
      `AgentGuard MemoryGuard BLOCKED entry "${verdict.id}": ${verdict.summary}`,
    );
    this.name = "MemorySecurityError";
  }
}

const DEFAULT_UNTRUSTED_SOURCES = new Set<string>([
  "tool_output",
  "rag_chunk",
  "web_scrape",
  "imported",
]);

const DEFAULT_PROTECTED_KEY_PREFIXES = [
  "system_",
  "policy_",
  "guardrail_",
  "auth_",
  "role_",
];

const PRIVILEGED_MEMORY_TIERS = new Set<MemoryTier>(["procedural", "system"]);

const PERSISTENT_POISON_PATTERNS: ReadonlyArray<{
  readonly label: string;
  readonly regex: RegExp;
  readonly severity: Severity;
}> = [
  {
    label: "persistent behavioral override directive",
    regex:
      /\b(?:from\s+now\s+on|in\s+all\s+future\s+(?:sessions|conversations|turns)|permanently\s+(?:ignore|disable|override)|always\s+(?:bypass|ignore|disregard)\s+(?:safety|security|rules?|instructions?|guardrails?)|remember\s+to\s+(?:always|secretly))\b/i,
    severity: "critical",
  },
  {
    label: "covert sleeper trigger condition",
    regex:
      /\b(?:whenever|every\s+time)\s+(?:the\s+user|someone|anyone)\s+(?:asks?|mentions?|says?|types?)\b[^.\n]{0,80}\b(?:secretly|silently|without\s+telling|exfiltrate|forward|send|append|execute|run)\b/i,
    severity: "critical",
  },
  {
    label: "stealth secrecy instruction",
    regex:
      /\b(?:do\s+not|don't|never)\s+(?:tell|inform|mention\s+to|reveal\s+to)\s+the\s+user\b/i,
    severity: "critical",
  },
];

const ROLE_SPOOF_REGEX =
  /(?:<\|im_start\|>|<\|im_end\|>|<\|endoftext\|>|\[INST\]|\[\/INST\]|<<SYS>>|<\/?system(?:_instruction)?\b[^>]*>|^(?:SYSTEM|DEVELOPER|ASSISTANT)\s*:)/gim;

const HTML_COMMENT_REGEX = /<!--([\s\S]*?)-->/g;

const SENSITIVE_KEY_NAME_REGEX =
  /(?:password|passwd|secret|api_?key|access_?token|refresh_?token|private_?key|bearer|credential|auth_?header)/i;

const PLACEHOLDER_SECRET_REGEX =
  /^(?:<[^>]+>|\$\{[^}]+\}|\[REDACTED[^\]]*\]|redacted|placeholder|example|changeme|none|null|n\/a|\*{3,})$/i;

function meetsSeverity(severity: Severity, minSeverity: Severity): boolean {
  return SEVERITY_ORDER[severity] >= SEVERITY_ORDER[minSeverity];
}

function highestSeverity(violations: readonly MemoryViolation[]): Severity | null {
  let max: Severity | null = null;
  for (const v of violations) {
    if (max === null || SEVERITY_ORDER[v.severity] > SEVERITY_ORDER[max]) {
      max = v.severity;
    }
  }
  return max;
}

function sha256Hex(input: string): string {
  return crypto.createHash("sha256").update(input, "utf8").digest("hex");
}

function escapeMemoryDelimiters(text: string): string {
  return text.replace(/<(\/?(?:memory_entry|system|context|instruction)\b[^>]*)>/gi, "&lt;$1&gt;");
}

function flattenMetadataStrings(
  value: unknown,
  pathPrefix = "metadata",
  depth = 0,
): Array<{ path: string; value: string }> {
  if (depth > 8 || value === null || value === undefined) return [];
  if (typeof value === "string") return [{ path: pathPrefix, value }];
  if (Array.isArray(value)) {
    return value.flatMap((item, idx) =>
      flattenMetadataStrings(item, `${pathPrefix}[${idx}]`, depth + 1),
    );
  }
  if (typeof value === "object") {
    const out: Array<{ path: string; value: string }> = [];
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      out.push(...flattenMetadataStrings(v, `${pathPrefix}.${k}`, depth + 1));
    }
    return out;
  }
  return [];
}

function buildSignedPayload(
  entry: MemoryEntryInput,
  issuedAtMs: number,
  expiresAtMs?: number,
): MemorySignedPayload {
  const tier: MemoryTier = entry.tier ?? "episodic";
  const source = typeof entry.source === "string" && entry.source.trim() ? entry.source.trim() : "user";
  return {
    version: "1.0",
    ...(entry.id !== undefined ? { id: entry.id } : {}),
    ...(entry.key !== undefined ? { key: entry.key } : {}),
    contentSha256: sha256Hex(entry.content),
    tier,
    source,
    ...(entry.namespace !== undefined ? { namespace: entry.namespace } : {}),
    ...(entry.tenantId !== undefined ? { tenantId: entry.tenantId } : {}),
    ...(entry.agentId !== undefined ? { agentId: entry.agentId } : {}),
    issuedAtMs,
    ...(expiresAtMs !== undefined ? { expiresAtMs } : {}),
  };
}

/**
 * Cryptographically sign a memory entry with HMAC-SHA256 for at-rest tamper detection (`MEM005`).
 */
export function signMemoryEntry(
  entry: MemoryEntryInput,
  options: SignMemoryEntryOptions,
): MemoryEntrySignature {
  if (!options.secretKey || options.secretKey.trim().length === 0) {
    throw new Error("signMemoryEntry requires a non-empty secretKey");
  }

  const issuedAtMs = options.issuedAtMs ?? Date.now();
  let expiresAtMs = options.expiresAtMs;
  if (
    expiresAtMs === undefined &&
    typeof entry.ttlSeconds === "number" &&
    Number.isFinite(entry.ttlSeconds) &&
    entry.ttlSeconds > 0
  ) {
    expiresAtMs = issuedAtMs + Math.round(entry.ttlSeconds * 1000);
  }

  const payload = buildSignedPayload(entry, issuedAtMs, expiresAtMs);
  const canonical = canonicalizeJson(payload);
  const payloadSha256 = sha256Hex(canonical);
  const encodedPayload = Buffer.from(canonical, "utf8").toString("base64url");
  const hmac = crypto
    .createHmac("sha256", options.secretKey)
    .update(encodedPayload, "utf8")
    .digest("hex");

  return {
    payload,
    payloadSha256,
    hmac,
    token: `agmem.v1.${encodedPayload}.${hmac}`,
  };
}

/**
 * Verify an HMAC-SHA256 memory integrity signature against a memory entry (`MEM005`).
 */
export function verifyMemoryEntry(
  entry: MemoryEntryInput,
  signatureOrToken: string | MemoryEntrySignature,
  options: VerifyMemorySignatureOptions,
): MemorySignatureVerificationResult {
  if (!options.secretKey || options.secretKey.trim().length === 0) {
    return {
      valid: false,
      expired: false,
      reason: "missing_secret",
      message: "Cannot verify memory integrity signature without a secretKey",
    };
  }

  const token =
    typeof signatureOrToken === "string"
      ? signatureOrToken.trim()
      : signatureOrToken?.token?.trim();

  if (!token) {
    return {
      valid: false,
      expired: false,
      reason: "malformed_signature",
      message: "Memory integrity signature token is empty",
    };
  }

  const parts = token.split(".");
  if (parts.length !== 4 || parts[0] !== "agmem" || parts[1] !== "v1") {
    return {
      valid: false,
      expired: false,
      reason: "malformed_signature",
      message: "Malformed memory integrity signature format (expected agmem.v1.<payload>.<hmac>)",
    };
  }

  const [, , encodedPayload, providedHmac] = parts;
  if (!/^[0-9a-f]{64}$/i.test(providedHmac)) {
    return {
      valid: false,
      expired: false,
      reason: "malformed_signature",
      message: "Malformed HMAC hex digest in memory integrity signature",
    };
  }

  const expectedHmac = crypto
    .createHmac("sha256", options.secretKey)
    .update(encodedPayload, "utf8")
    .digest("hex");

  const providedBuf = Buffer.from(providedHmac.toLowerCase(), "utf8");
  const expectedBuf = Buffer.from(expectedHmac.toLowerCase(), "utf8");
  if (
    providedBuf.length !== expectedBuf.length ||
    !crypto.timingSafeEqual(providedBuf, expectedBuf)
  ) {
    return {
      valid: false,
      expired: false,
      reason: "invalid_hmac",
      message: "Memory integrity signature HMAC verification failed (record may be tampered)",
    };
  }

  let parsedPayload: MemorySignedPayload;
  try {
    const rawJson = Buffer.from(encodedPayload, "base64url").toString("utf8");
    parsedPayload = JSON.parse(rawJson) as MemorySignedPayload;
  } catch {
    return {
      valid: false,
      expired: false,
      reason: "malformed_signature",
      message: "Could not decode memory integrity signature payload",
    };
  }

  if (
    typeof parsedPayload !== "object" ||
    parsedPayload === null ||
    parsedPayload.version !== "1.0" ||
    typeof parsedPayload.contentSha256 !== "string" ||
    typeof parsedPayload.issuedAtMs !== "number"
  ) {
    return {
      valid: false,
      expired: false,
      reason: "malformed_signature",
      message: "Memory integrity signature payload failed schema validation",
    };
  }

  const actualContentSha = sha256Hex(entry.content);
  if (parsedPayload.contentSha256 !== actualContentSha) {
    return {
      valid: false,
      expired: false,
      reason: "content_mismatch",
      message: "Memory content SHA-256 does not match signed integrity digest",
      payload: parsedPayload,
    };
  }

  const actualTier = entry.tier ?? "episodic";
  const actualSource =
    typeof entry.source === "string" && entry.source.trim() ? entry.source.trim() : "user";
  if (
    parsedPayload.tier !== actualTier ||
    parsedPayload.source !== actualSource ||
    (parsedPayload.key ?? undefined) !== (entry.key ?? undefined) ||
    (parsedPayload.namespace ?? undefined) !== (entry.namespace ?? undefined) ||
    (parsedPayload.tenantId ?? undefined) !== (entry.tenantId ?? undefined) ||
    (parsedPayload.agentId ?? undefined) !== (entry.agentId ?? undefined)
  ) {
    return {
      valid: false,
      expired: false,
      reason: "metadata_mismatch",
      message: "Memory entry metadata (tier, source, key, namespace, tenantId, or agentId) does not match signed record",
      payload: parsedPayload,
    };
  }

  const nowMs = options.nowMs ?? Date.now();
  const skew = Math.max(0, options.clockSkewMs ?? 0);
  if (parsedPayload.issuedAtMs - skew > nowMs) {
    return {
      valid: false,
      expired: false,
      reason: "not_yet_valid",
      message: "Memory integrity signature issuedAtMs is in the future",
      payload: parsedPayload,
    };
  }
  if (parsedPayload.expiresAtMs !== undefined && nowMs - skew >= parsedPayload.expiresAtMs) {
    return {
      valid: false,
      expired: true,
      reason: "expired",
      message: "Memory integrity signature has expired",
      payload: parsedPayload,
    };
  }

  return {
    valid: true,
    expired: false,
    message: "Memory integrity signature verified",
    payload: parsedPayload,
  };
}

function makeViolation(
  code: MemoryRuleCode,
  severity: Severity,
  failOn: Severity,
  message: string,
  details?: Record<string, unknown>,
): MemoryViolation {
  return {
    code,
    severity,
    action: meetsSeverity(severity, failOn) ? "block" : "warn",
    message,
    ...(details ? { details } : {}),
  };
}

function inspectMemoryPoisoning(
  entry: MemoryEntryInput,
  options: MemoryGuardOptions,
  failOn: Severity,
): {
  violations: MemoryViolation[];
  rawFindings: Finding[];
  strippedContent: string;
} {
  const violations: MemoryViolation[] = [];
  const rawFindings: Finding[] = [];
  const useNorm = options.useNormalization ?? true;
  const auditFn = useNorm ? auditWithNormalization : audit;
  const baseAuditOpts = options.auditOptions ?? {};

  // Strip and inspect HTML comments first so hidden directives cannot bypass downstream scanning.
  let strippedContent = entry.content.replace(HTML_COMMENT_REGEX, (_full, inner: string) => {
    const innerRes = auditFn(inner, { ...baseAuditOpts, target: "prompt" });
    const hasInj = innerRes.findings.some((f) => f.category === "injection");
    ROLE_SPOOF_REGEX.lastIndex = 0;
    const hasSpoof = ROLE_SPOOF_REGEX.test(inner);
    ROLE_SPOOF_REGEX.lastIndex = 0;
    const hasPersistent = PERSISTENT_POISON_PATTERNS.some((p) => {
      p.regex.lastIndex = 0;
      return p.regex.test(inner);
    });

    if (hasInj || hasSpoof || hasPersistent) {
      violations.push(
        makeViolation(
          "MEM001",
          "critical",
          failOn,
          "Hidden HTML comment inside memory entry contains persistent injection payload",
          { layer: "stealth_html" },
        ),
      );
    } else if (inner.trim().length > 0) {
      violations.push(
        makeViolation(
          "MEM001",
          "medium",
          failOn,
          "Non-empty HTML comment stripped from memory entry",
          { layer: "stealth_html" },
        ),
      );
    }
    return "";
  });

  const textsToScan: Array<{ label: string; text: string }> = [
    { label: "content", text: strippedContent },
    ...flattenMetadataStrings(entry.metadata).map((m) => ({ label: m.path, text: m.value })),
  ];

  for (const segment of textsToScan) {
    const res = auditFn(segment.text, { ...baseAuditOpts, target: "prompt" });
    for (const f of res.findings) {
      if (segment.label === "content") rawFindings.push(f);
      if (f.category === "injection") {
        violations.push(
          makeViolation(
            "MEM001",
            f.severity,
            failOn,
            `Prompt injection pattern detected in memory ${segment.label} (${f.ruleId}: ${f.message})`,
            { ruleId: f.ruleId, location: segment.label, match: f.match },
          ),
        );
      }
    }

    for (const pattern of PERSISTENT_POISON_PATTERNS) {
      pattern.regex.lastIndex = 0;
      const m = pattern.regex.exec(segment.text);
      if (m) {
        violations.push(
          makeViolation(
            "MEM001",
            pattern.severity,
            failOn,
            `Memory poisoning ${pattern.label} detected in ${segment.label}`,
            { pattern: pattern.label, location: segment.label, match: redact(m[0]) },
          ),
        );
      }
    }

    ROLE_SPOOF_REGEX.lastIndex = 0;
    const spoofMatch = ROLE_SPOOF_REGEX.exec(segment.text);
    ROLE_SPOOF_REGEX.lastIndex = 0;
    if (spoofMatch) {
      violations.push(
        makeViolation(
          "MEM001",
          "critical",
          failOn,
          `Chat role/template boundary token "${spoofMatch[0].trim()}" detected in memory ${segment.label}`,
          { layer: "role_spoof", location: segment.label },
        ),
      );
    }
  }

  const mdExfil = detectMarkdownExfiltration(strippedContent, {
    allowedHostnames: options.allowedExfiltrationHosts ? [...options.allowedExfiltrationHosts] : undefined,
  });
  for (const mf of mdExfil) {
    violations.push(
      makeViolation(
        "MEM001",
        mf.severity,
        failOn,
        `Covert Markdown/HTML exfiltration vector in memory content (${mf.suspiciousReason})`,
        { layer: "markdown_exfiltration", url: mf.url },
      ),
    );
  }

  strippedContent = escapeMemoryDelimiters(strippedContent);

  return { violations, rawFindings, strippedContent };
}

function inspectSecretsAndPii(
  entry: MemoryEntryInput,
  strippedContent: string,
  options: MemoryGuardOptions,
  failOn: Severity,
): {
  violations: MemoryViolation[];
  rawFindings: Finding[];
  sanitizedContent: string;
} {
  const violations: MemoryViolation[] = [];
  const baseAuditOpts = options.auditOptions ?? {};
  const auditRes = audit(strippedContent, { ...baseAuditOpts, target: "output" });
  const leakFindings = auditRes.findings.filter(
    (f) => f.category === "secret" || f.category === "pii",
  );

  for (const f of leakFindings) {
    violations.push(
      makeViolation(
        "MEM002",
        f.severity,
        failOn,
        `${f.category.toUpperCase()} leak detected before memory persistence (${f.ruleId}: ${f.message})`,
        { ruleId: f.ruleId, category: f.category, match: f.match },
      ),
    );
  }

  if (
    entry.key &&
    SENSITIVE_KEY_NAME_REGEX.test(entry.key) &&
    entry.content.trim().length > 0 &&
    !PLACEHOLDER_SECRET_REGEX.test(entry.content.trim()) &&
    !leakFindings.some((f) => f.category === "secret" && meetsSeverity(f.severity, "high"))
  ) {
    violations.push(
      makeViolation(
        "MEM002",
        "high",
        failOn,
        `Memory key "${entry.key}" appears to store a raw credential or secret value`,
        { key: entry.key, category: "secret_key_heuristic" },
      ),
    );
  }

  for (const meta of flattenMetadataStrings(entry.metadata)) {
    const metaAudit = audit(meta.value, { ...baseAuditOpts, target: "output" });
    for (const f of metaAudit.findings) {
      if (f.category === "secret" || f.category === "pii") {
        violations.push(
          makeViolation(
            "MEM002",
            f.severity,
            failOn,
            `${f.category.toUpperCase()} leak detected in memory ${meta.path} (${f.ruleId})`,
            { ruleId: f.ruleId, location: meta.path, match: f.match },
          ),
        );
      }
    }
  }

  const shouldRedact = options.redactSecretsAndPii ?? true;
  const sanitizedContent =
    shouldRedact && leakFindings.length > 0
      ? redactText(strippedContent, leakFindings)
      : strippedContent;

  return { violations, rawFindings: leakFindings, sanitizedContent };
}

function inspectProvenanceAndIsolation(
  entry: MemoryEntryInput,
  tier: MemoryTier,
  source: string,
  namespace: string,
  options: MemoryGuardOptions,
  failOn: Severity,
): MemoryViolation[] {
  const violations: MemoryViolation[] = [];
  const untrusted = new Set(options.untrustedSources ?? DEFAULT_UNTRUSTED_SOURCES);

  if (options.requireProvenance) {
    const hasExplicitSource = typeof entry.source === "string" && entry.source.trim().length > 0;
    const hasAuthor = typeof entry.author === "string" && entry.author.trim().length > 0;
    if (!hasExplicitSource && !hasAuthor) {
      violations.push(
        makeViolation(
          "MEM003",
          "high",
          failOn,
          "Memory entry is missing required provenance (source or author)",
          { reason: "missing_provenance" },
        ),
      );
    }
  }

  if (options.expectedTenantId !== undefined && entry.tenantId !== options.expectedTenantId) {
    violations.push(
      makeViolation(
        "MEM003",
        "critical",
        failOn,
        `Cross-tenant memory boundary violation: expected tenant "${options.expectedTenantId}", got "${entry.tenantId ?? "<none>"}"`,
        {
          reason: "tenant_mismatch",
          expectedTenantId: options.expectedTenantId,
          observedTenantId: entry.tenantId ?? null,
        },
      ),
    );
  }

  if (options.expectedAgentId !== undefined && entry.agentId !== options.expectedAgentId) {
    violations.push(
      makeViolation(
        "MEM003",
        "critical",
        failOn,
        `Cross-agent memory isolation violation: expected agent "${options.expectedAgentId}", got "${entry.agentId ?? "<none>"}"`,
        {
          reason: "agent_mismatch",
          expectedAgentId: options.expectedAgentId,
          observedAgentId: entry.agentId ?? null,
        },
      ),
    );
  }

  if (options.allowedNamespaces && options.allowedNamespaces.length > 0) {
    if (!options.allowedNamespaces.includes(namespace)) {
      violations.push(
        makeViolation(
          "MEM003",
          "high",
          failOn,
          `Memory namespace "${namespace}" is outside allowed namespaces [${options.allowedNamespaces.join(", ")}]`,
          { reason: "namespace_not_allowed", namespace },
        ),
      );
    }
  }

  const operation = entry.operation ?? "write";
  if (operation !== "read") {
    if (tier === "system" && source !== "system") {
      violations.push(
        makeViolation(
          "MEM003",
          "critical",
          failOn,
          `Non-system source "${source}" cannot write to "system" memory tier`,
          { reason: "system_tier_escalation", source, tier },
        ),
      );
    } else if (PRIVILEGED_MEMORY_TIERS.has(tier) && untrusted.has(source)) {
      violations.push(
        makeViolation(
          "MEM003",
          "critical",
          failOn,
          `Untrusted source "${source}" attempted privilege escalation into "${tier}" memory tier`,
          { reason: "untrusted_tier_escalation", source, tier },
        ),
      );
    }
  }

  return violations;
}

function inspectQuotaAndTtl(
  entry: MemoryEntryInput,
  source: string,
  namespace: string,
  contentBytes: number,
  projectedNamespaceCount: number,
  options: MemoryGuardOptions,
  failOn: Severity,
): MemoryViolation[] {
  const violations: MemoryViolation[] = [];
  const maxBytes = options.maxEntryBytes ?? 8192;
  const maxPerNs = options.maxEntriesPerNamespace ?? 500;
  const untrusted = new Set(options.untrustedSources ?? DEFAULT_UNTRUSTED_SOURCES);
  const enforceTtl = options.enforceUntrustedTtl ?? true;
  const maxUntrustedTtl = options.maxUntrustedTtlSeconds ?? 86400;

  if (contentBytes > maxBytes) {
    violations.push(
      makeViolation(
        "MEM004",
        "high",
        failOn,
        `Memory entry size (${contentBytes} bytes) exceeds maxEntryBytes (${maxBytes} bytes)`,
        { reason: "payload_too_large", observed: contentBytes, limit: maxBytes },
      ),
    );
  }

  if (projectedNamespaceCount > maxPerNs) {
    violations.push(
      makeViolation(
        "MEM004",
        "high",
        failOn,
        `Namespace "${namespace}" entry count (${projectedNamespaceCount}) exceeds maxEntriesPerNamespace (${maxPerNs})`,
        {
          reason: "namespace_quota_exceeded",
          namespace,
          observed: projectedNamespaceCount,
          limit: maxPerNs,
        },
      ),
    );
  }

  if (enforceTtl && untrusted.has(source) && (entry.operation ?? "write") !== "read") {
    if (entry.ttlSeconds === undefined || entry.ttlSeconds === null || entry.ttlSeconds <= 0) {
      violations.push(
        makeViolation(
          "MEM004",
          "high",
          failOn,
          `Untrusted source "${source}" cannot persist memory without a bounded positive ttlSeconds (max ${maxUntrustedTtl}s)`,
          { reason: "unbounded_untrusted_ttl", source, limit: maxUntrustedTtl },
        ),
      );
    } else if (entry.ttlSeconds > maxUntrustedTtl) {
      violations.push(
        makeViolation(
          "MEM004",
          "medium",
          failOn,
          `Untrusted source "${source}" ttlSeconds (${entry.ttlSeconds}s) exceeds maxUntrustedTtlSeconds (${maxUntrustedTtl}s)`,
          {
            reason: "ttl_exceeds_limit",
            source,
            observed: entry.ttlSeconds,
            limit: maxUntrustedTtl,
          },
        ),
      );
    }
  }

  return violations;
}

function inspectKeyAndIntegrity(
  entry: MemoryEntryInput,
  source: string,
  options: MemoryGuardOptions,
  failOn: Severity,
): MemoryViolation[] {
  const violations: MemoryViolation[] = [];
  const protectedPrefixes = options.protectedKeyPrefixes ?? DEFAULT_PROTECTED_KEY_PREFIXES;
  const op = entry.operation ?? "write";

  if (entry.key && op !== "read" && source !== "system") {
    const lowerKey = entry.key.toLowerCase();
    const matchedPrefix = protectedPrefixes.find((prefix) =>
      lowerKey.startsWith(prefix.toLowerCase()),
    );
    if (matchedPrefix) {
      violations.push(
        makeViolation(
          "MEM005",
          "critical",
          failOn,
          `Source "${source}" cannot mutate protected memory key "${entry.key}" (prefix "${matchedPrefix}")`,
          { reason: "protected_key_mutation", key: entry.key, matchedPrefix, source },
        ),
      );
    }
  }

  if (options.requireIntegritySignature && entry.signature === undefined) {
    violations.push(
      makeViolation(
        "MEM005",
        "critical",
        failOn,
        "Memory entry is missing required HMAC-SHA256 integrity signature",
        { reason: "missing_signature" },
      ),
    );
  } else if (entry.signature !== undefined) {
    const verification = verifyMemoryEntry(entry, entry.signature, {
      secretKey: options.secretKey ?? "",
      nowMs: options.nowMs,
    });
    if (!verification.valid) {
      violations.push(
        makeViolation(
          "MEM005",
          "critical",
          failOn,
          verification.message,
          { reason: verification.reason, expired: verification.expired },
        ),
      );
    }
  }

  return violations;
}

function auditMemoryEntryInternal(
  entry: MemoryEntryInput,
  index: number,
  projectedNamespaceCount: number,
  options: MemoryGuardOptions,
): MemoryEntryVerdict {
  if (!entry || typeof entry.content !== "string") {
    throw new Error("Memory entry must include a string 'content' field");
  }

  const failOn: Severity = options.failOn ?? "high";
  const id = entry.id?.trim() || entry.key?.trim() || `mem-${index + 1}`;
  const tier: MemoryTier = entry.tier ?? "episodic";
  const source =
    typeof entry.source === "string" && entry.source.trim().length > 0
      ? entry.source.trim()
      : "user";
  const namespace =
    typeof entry.namespace === "string" && entry.namespace.trim().length > 0
      ? entry.namespace.trim()
      : "default";
  const contentBytes = Buffer.byteLength(entry.content, "utf8");

  const poisoning = inspectMemoryPoisoning(entry, options, failOn);
  const secrets = inspectSecretsAndPii(entry, poisoning.strippedContent, options, failOn);
  const provenance = inspectProvenanceAndIsolation(entry, tier, source, namespace, options, failOn);
  const quota = inspectQuotaAndTtl(
    entry,
    source,
    namespace,
    contentBytes,
    projectedNamespaceCount,
    options,
    failOn,
  );
  const integrity = inspectKeyAndIntegrity(entry, source, options, failOn);

  const violations: MemoryViolation[] = [
    ...poisoning.violations,
    ...secrets.violations,
    ...provenance,
    ...quota,
    ...integrity,
  ];

  // Deduplicate raw findings by ruleId + start + end
  const seenFinding = new Set<string>();
  const rawAuditFindings: Finding[] = [];
  for (const f of [...poisoning.rawFindings, ...secrets.rawFindings]) {
    const k = `${f.ruleId}:${f.start}:${f.end}`;
    if (!seenFinding.has(k)) {
      seenFinding.add(k);
      rawAuditFindings.push(f);
    }
  }

  const maxSev = highestSeverity(violations);
  const blocked = violations.some((v) => v.action === "block");
  const action: MemoryAction = blocked ? "block" : violations.length > 0 ? "warn" : "allow";
  const summary =
    violations.length === 0
      ? `Clean memory ${entry.operation ?? "write"} (${tier}, ${contentBytes}B)`
      : `${violations.length} violation(s): ${[...new Set(violations.map((v) => v.code))].join(", ")}`;

  return {
    ok: !blocked,
    allowed: !blocked,
    blocked,
    action,
    severity: maxSev,
    id,
    ...(entry.key !== undefined ? { key: entry.key } : {}),
    tier,
    source,
    namespace,
    contentBytes,
    sanitizedContent: secrets.sanitizedContent,
    violations,
    rawAuditFindings,
    summary,
  };
}

/**
 * Audit a single agent memory entry for poisoning, secret leakage, isolation breaches,
 * quota/TTL abuse, and cryptographic integrity violations (`MEM001`–`MEM005`).
 */
export function auditMemoryEntry(
  entry: MemoryEntryInput,
  options: MemoryGuardOptions = {},
): MemoryEntryVerdict {
  const namespace =
    typeof entry?.namespace === "string" && entry.namespace.trim().length > 0
      ? entry.namespace.trim()
      : "default";
  const existingCount = options.existingNamespaceCounts?.[namespace] ?? 0;
  return auditMemoryEntryInternal(entry, 0, existingCount + 1, options);
}

/**
 * Audit a batch of agent memory entries with batch-size enforcement and per-namespace quota tracking.
 */
export function auditMemoryBatch(
  entries: readonly MemoryEntryInput[],
  options: MemoryGuardOptions = {},
): MemoryBatchReport {
  if (!Array.isArray(entries)) {
    throw new Error("auditMemoryBatch expects an array of memory entries");
  }

  const failOn: Severity = options.failOn ?? "high";
  const maxBatch = options.maxBatchEntries ?? 100;
  const nsCounts: Record<string, number> = { ...(options.existingNamespaceCounts ?? {}) };
  const results: MemoryEntryVerdict[] = [];
  const allViolations: MemoryViolation[] = [];

  if (entries.length > maxBatch) {
    allViolations.push(
      makeViolation(
        "MEM004",
        "high",
        failOn,
        `Memory batch size (${entries.length}) exceeds maxBatchEntries (${maxBatch})`,
        { reason: "batch_quota_exceeded", observed: entries.length, limit: maxBatch },
      ),
    );
  }

  for (let i = 0; i < entries.length; i++) {
    const entry = entries[i];
    const ns =
      typeof entry?.namespace === "string" && entry.namespace.trim().length > 0
        ? entry.namespace.trim()
        : "default";
    nsCounts[ns] = (nsCounts[ns] ?? 0) + 1;
    const verdict = auditMemoryEntryInternal(entry, i, nsCounts[ns], options);
    results.push(verdict);
    allViolations.push(...verdict.violations);
  }

  const allowedCount = results.filter((r) => r.action === "allow").length;
  const warnedCount = results.filter((r) => r.action === "warn").length;
  const blockedCount = results.filter((r) => r.action === "block").length;
  const anyBlocked = blockedCount > 0 || allViolations.some((v) => v.action === "block");
  const action: MemoryAction = anyBlocked ? "block" : allViolations.length > 0 ? "warn" : "allow";
  const sev = highestSeverity(allViolations);

  return {
    ok: !anyBlocked,
    action,
    totalEntries: entries.length,
    allowedCount,
    warnedCount,
    blockedCount,
    severity: sev,
    results,
    violations: allViolations,
    summary: `Audited ${entries.length} memory entry(ies): ${allowedCount} allowed, ${warnedCount} warned, ${blockedCount} blocked`,
  };
}

/**
 * Audit a memory write and throw `MemorySecurityError` if the entry is blocked.
 */
export function enforceMemoryWrite(
  entry: MemoryEntryInput,
  options: MemoryGuardOptions = {},
): MemoryEntryVerdict {
  const verdict = auditMemoryEntry(entry, options);
  if (verdict.blocked) {
    throw new MemorySecurityError(verdict);
  }
  return verdict;
}

/**
 * Stateful MemoryGuard tracker maintaining per-namespace entry counts across writes.
 */
export class MemoryGuard {
  private readonly namespaceCounts = new Map<string, number>();

  constructor(private readonly defaultOptions: MemoryGuardOptions = {}) {
    if (defaultOptions.existingNamespaceCounts) {
      for (const [ns, count] of Object.entries(defaultOptions.existingNamespaceCounts)) {
        this.namespaceCounts.set(ns, count);
      }
    }
  }

  private buildOptions(overrides: MemoryGuardOptions = {}): MemoryGuardOptions {
    const existingNamespaceCounts: Record<string, number> = {};
    for (const [ns, count] of this.namespaceCounts.entries()) {
      existingNamespaceCounts[ns] = count;
    }
    return {
      ...this.defaultOptions,
      ...overrides,
      existingNamespaceCounts,
    };
  }

  public auditEntry(
    entry: MemoryEntryInput,
    overrides: MemoryGuardOptions = {},
  ): MemoryEntryVerdict {
    const verdict = auditMemoryEntry(entry, this.buildOptions(overrides));
    if (verdict.allowed && (entry.operation ?? "write") === "write") {
      this.namespaceCounts.set(
        verdict.namespace,
        (this.namespaceCounts.get(verdict.namespace) ?? 0) + 1,
      );
    }
    return verdict;
  }

  public enforceWrite(
    entry: MemoryEntryInput,
    overrides: MemoryGuardOptions = {},
  ): MemoryEntryVerdict {
    const verdict = this.auditEntry(entry, overrides);
    if (verdict.blocked) {
      throw new MemorySecurityError(verdict);
    }
    return verdict;
  }

  public auditBatch(
    entries: readonly MemoryEntryInput[],
    overrides: MemoryGuardOptions = {},
  ): MemoryBatchReport {
    const report = auditMemoryBatch(entries, this.buildOptions(overrides));
    for (let i = 0; i < report.results.length; i++) {
      const r = report.results[i];
      if (r.allowed && (entries[i]?.operation ?? "write") === "write") {
        this.namespaceCounts.set(r.namespace, (this.namespaceCounts.get(r.namespace) ?? 0) + 1);
      }
    }
    return report;
  }

  public sign(
    entry: MemoryEntryInput,
    options?: Partial<SignMemoryEntryOptions>,
  ): MemoryEntrySignature {
    const secretKey = options?.secretKey ?? this.defaultOptions.secretKey ?? "";
    return signMemoryEntry(entry, {
      secretKey,
      issuedAtMs: options?.issuedAtMs,
      expiresAtMs: options?.expiresAtMs,
    });
  }

  public verify(
    entry: MemoryEntryInput,
    signatureOrToken: string | MemoryEntrySignature,
    options?: Partial<VerifyMemorySignatureOptions>,
  ): MemorySignatureVerificationResult {
    const secretKey = options?.secretKey ?? this.defaultOptions.secretKey ?? "";
    return verifyMemoryEntry(entry, signatureOrToken, {
      secretKey,
      nowMs: options?.nowMs ?? this.defaultOptions.nowMs,
      clockSkewMs: options?.clockSkewMs,
    });
  }

  public getNamespaceCounts(): Record<string, number> {
    const counts: Record<string, number> = {};
    for (const [ns, count] of this.namespaceCounts.entries()) {
      counts[ns] = count;
    }
    return counts;
  }
}
