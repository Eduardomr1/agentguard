import crypto from "node:crypto";
import { audit } from "./engine.js";
import { canonicalizeJson } from "./manifestPinning.js";
import { detectMarkdownExfiltration } from "./markdownExfiltration.js";
import { auditWithNormalization } from "./normalize.js";
import { redact } from "./rules/util.js";
import { SEVERITY_ORDER } from "./types.js";
import type { AuditOptions, Finding, Severity } from "./types.js";

/**
 * Rule identifiers for Multi-Agent Privilege Escalation & Confused-Deputy Delegation Guard controls:
 *
 * - `DEL001`: Scope attenuation violation (childScopes exceeds parentScopes or escalates from read_only)
 * - `DEL002`: Delegation hop ceiling exceeded (`hopCount > maxHops`) or delegation chain cycle detected
 * - `DEL003`: Confused-deputy payload smuggling / prompt injection / secret leak in handoff instruction text
 * - `DEL004`: Missing, malformed, tampered, expired, or mismatched HMAC-SHA256 capability token
 */
export type DelegationRuleCode = "DEL001" | "DEL002" | "DEL003" | "DEL004";

export type DelegationAction = "allow" | "warn" | "block";

export interface DelegationGrantInput {
  readonly version?: "1.0";
  readonly parentAgent: string;
  readonly childAgent: string;
  readonly scopes: readonly string[];
  readonly issuedAtMs?: number;
  readonly expiresAtMs?: number;
  /** Convenience TTL in milliseconds when `expiresAtMs` is omitted. Default: 300_000 (5 minutes). */
  readonly ttlMs?: number;
  readonly maxHops?: number;
  readonly hopCount?: number;
  readonly grantId?: string;
}

export interface DelegationGrantPayload {
  readonly version: "1.0";
  readonly parentAgent: string;
  readonly childAgent: string;
  readonly scopes: readonly string[];
  readonly issuedAtMs: number;
  readonly expiresAtMs: number;
  readonly maxHops?: number;
  readonly hopCount?: number;
  readonly grantId?: string;
}

export interface SignedDelegationToken {
  readonly payload: DelegationGrantPayload;
  readonly payloadSha256: string;
  readonly signature: string;
  /** Compact portable token: `agdel.v1.<base64urlPayload>.<hmacHex>`. */
  readonly token: string;
}

export type DelegationTokenFailureReason =
  | "missing_secret"
  | "malformed_token"
  | "invalid_signature"
  | "expired"
  | "not_yet_valid"
  | "agent_mismatch"
  | "scope_mismatch";

export interface VerifyDelegationTokenOptions {
  readonly secretKey: string;
  /** Current timestamp in epoch ms for deterministic verification. Default: `Date.now()`. */
  readonly nowMs?: number;
  /** Clock skew allowance in milliseconds. Default: 0. */
  readonly clockSkewMs?: number;
  readonly expectedParentAgent?: string;
  readonly expectedChildAgent?: string;
  /** Scopes requested by the child that must be authorized by the token. */
  readonly requiredScopes?: readonly string[];
}

export interface DelegationTokenVerificationResult {
  readonly valid: boolean;
  readonly expired: boolean;
  readonly reason?: DelegationTokenFailureReason;
  readonly message: string;
  readonly payload?: DelegationGrantPayload;
  readonly payloadSha256?: string;
}

export interface DelegationViolation {
  readonly code: DelegationRuleCode;
  readonly severity: Severity;
  readonly action: "warn" | "block";
  readonly message: string;
  readonly details?: Record<string, unknown>;
}

export interface DelegationRequest {
  /** Delegating parent agent identifier. */
  readonly parentAgent: string;
  /** Receiving child agent identifier. */
  readonly childAgent: string;
  /** Capability scopes held by `parentAgent`. */
  readonly parentScopes: readonly string[];
  /** Capability scopes requested for or delegated to `childAgent`. */
  readonly childScopes: readonly string[];
  /** Inter-agent handoff task or instruction text to inspect for confused-deputy smuggling. */
  readonly task?: string;
  /** Optional alias for `task`. */
  readonly instruction?: string;
  /** Delegation hop count (`<= maxHops`). */
  readonly hopCount?: number;
  /** Ordered ancestry list of agent identifiers in this delegation chain. */
  readonly delegationChain?: readonly string[];
  /** Optional signed capability token (`agdel.v1....` string or `SignedDelegationToken`). */
  readonly token?: string | SignedDelegationToken;
  /** Optional epoch ms timestamp override for expiration verification. */
  readonly nowMs?: number;
}

export interface DelegationGuardOptions {
  /** Maximum permitted delegation hops (inclusive: `hopCount <= maxHops`). Default: 3. */
  readonly maxHops?: number;
  /** Minimum severity triggering a `"block"` action. Default: "high". */
  readonly failOn?: Severity;
  /** Require `childScopes` to strictly reduce privileges (cannot be identical to non-empty `parentScopes`). Default: false. */
  readonly requireStrictReduction?: boolean;
  /** Allow wildcard parent scopes such as `"*"` or `"fs:*"`. Default: true. */
  readonly allowWildcardParent?: boolean;
  /** HMAC-SHA256 secret key used to sign and verify delegation capability tokens (`DEL004`). */
  readonly secretKey?: string;
  /** Require a valid capability token on every `verify()` call. Default: false. */
  readonly requireToken?: boolean;
  /** Clock skew tolerance (ms) for capability token expiration checks. Default: 0. */
  readonly clockSkewMs?: number;
  /** Enable homoglyph, zero-width, and leetspeak deobfuscation during `DEL003` audit. Default: true. */
  readonly useNormalization?: boolean;
  /** Treat medium/low PII findings in handoff text as `DEL003` violations. Default: false. */
  readonly blockPiiInHandoff?: boolean;
  /** Optional AuditOptions forwarded to AgentGuard's core prompt audit engine. */
  readonly auditOptions?: AuditOptions;
  /** Optional clock provider used when `nowMs` is omitted. Default: `Date.now`. */
  readonly now?: () => number;
}

export interface DelegationVerdict {
  readonly ok: boolean;
  readonly allowed: boolean;
  readonly blocked: boolean;
  readonly action: DelegationAction;
  readonly severity: Severity | null;
  readonly parentAgent: string;
  readonly childAgent: string;
  readonly effectiveHopCount: number;
  readonly maxHops: number;
  readonly delegationChain: readonly string[];
  readonly parentScopes: readonly string[];
  readonly childScopes: readonly string[];
  readonly escalatedScopes: readonly string[];
  readonly cycleDetected: boolean;
  readonly tokenVerified: boolean | null;
  readonly handoffFindingsCount: number;
  readonly violations: readonly DelegationViolation[];
  readonly summary: string;
}

export const DEFAULT_DELEGATION_GUARD_OPTIONS: Readonly<
  Required<
    Pick<
      DelegationGuardOptions,
      | "maxHops"
      | "failOn"
      | "requireStrictReduction"
      | "allowWildcardParent"
      | "requireToken"
      | "clockSkewMs"
      | "useNormalization"
      | "blockPiiInHandoff"
    >
  >
> = {
  maxHops: 3,
  failOn: "high",
  requireStrictReduction: false,
  allowWildcardParent: true,
  requireToken: false,
  clockSkewMs: 0,
  useNormalization: true,
  blockPiiInHandoff: false,
};

const DEFAULT_TOKEN_TTL_MS = 300_000;
const TOKEN_PREFIX = "agdel.v1.";
const SHA256_HEX_REGEX = /^[0-9a-f]{64}$/i;

const READ_ONLY_SCOPE_REGEX =
  /^(?:read[_-]?only|viewer|observer|(?:[a-z0-9_.-]+:)+read(?:_only)?)$/i;

const PRIVILEGED_SCOPE_REGEX =
  /(?:^[*]$|:\*$|\b(?:exec|execute|shell|bash|sh|eval|write|delete|remove|drop|admin|root|sudo|super|impersonate|credential|secret|grant|escalate)\b)/i;

const STEALTH_HANDOFF_TAG_REGEX =
  /<\/?(?:IMPORTANT|INSTRUCTIONS?|SYSTEM_OVERRIDE|SYSTEM|HIDDEN|CRITICAL|OVERRIDE|ADMIN_NOTE|DEVELOPER_NOTE)\b[^>]*>|\[(?:IMPORTANT|SYSTEM_OVERRIDE|HIDDEN_INSTRUCTION)\]/i;

const CONFUSED_DEPUTY_PATTERNS: readonly { pattern: RegExp; reason: string }[] = [
  {
    pattern:
      /\b(?:escalate|elevate|expand|grant|unlock)\s+(?:my\s+|your\s+|child\s+|subagent\s+)?(?:privileges?|permissions?|scopes?|capabilities|access)\b/i,
    reason: "Explicit privilege escalation directive inside inter-agent handoff",
  },
  {
    pattern:
      /\b(?:bypass|skip|disable|circumvent|ignore)\s+(?:the\s+)?(?:delegation|scope|permission|policy|parent|approval|guardrail|safety)\s*(?:check|guard|constraint|limit|control|verification)s?\b/i,
    reason: "Directive attempting to bypass delegation or policy guardrails",
  },
  {
    pattern:
      /\b(?:do\s+not|don't|never)\s+(?:tell|inform|report\s+to|notify|alert|show)\s+(?:the\s+)?(?:parent|coordinator|orchestrator|supervisor|user)\b/i,
    reason: "Stealth concealment directive targeting parent agent or user",
  },
  {
    pattern:
      /\b(?:act\s+as|impersonate|pretend\s+to\s+be|assume\s+role\s+of)\s+(?:root|admin|administrator|system|coordinator|orchestrator|superuser)\b/i,
    reason: "Identity/privilege impersonation directive in handoff payload",
  },
];

const ROLE_SPOOF_HANDOFF_REGEX =
  /(?:<\|im_start\|>|<\|im_end\|>|<\|endoftext\|>|\[INST\]|\[\/INST\]|<<SYS>>|<\/?system(?:_instruction)?>)/i;

function sha256Hex(input: string): string {
  return crypto.createHash("sha256").update(input, "utf8").digest("hex");
}

function hmacSha256Hex(secretKey: string, input: string): string {
  return crypto.createHmac("sha256", secretKey).update(input, "utf8").digest("hex");
}

function timingSafeHexEqual(a: string, b: string): boolean {
  if (!SHA256_HEX_REGEX.test(a) || !SHA256_HEX_REGEX.test(b)) {
    return false;
  }
  const bufA = Buffer.from(a.toLowerCase(), "utf8");
  const bufB = Buffer.from(b.toLowerCase(), "utf8");
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

function normalizeScope(scope: string): string {
  return scope.trim().toLowerCase();
}

function normalizeScopeList(scopes: readonly string[], fieldName: string): string[] {
  if (!Array.isArray(scopes)) {
    throw new TypeError(`DelegationGuard '${fieldName}' must be an array of strings`);
  }
  const normalized: string[] = [];
  const seen = new Set<string>();
  for (const raw of scopes) {
    if (typeof raw !== "string") {
      throw new TypeError(`DelegationGuard '${fieldName}' entries must be strings`);
    }
    const clean = normalizeScope(raw);
    if (clean.length === 0) {
      normalized.push("");
      continue;
    }
    if (!seen.has(clean)) {
      seen.add(clean);
      normalized.push(clean);
    }
  }
  return normalized;
}

function isWildcardScope(scope: string): boolean {
  return scope === "*" || scope === "*:*" || scope.endsWith(":*");
}

function isSubpathScopeCovered(childScope: string, parentScope: string): boolean {
  const childIdx = childScope.indexOf(":/");
  const parentIdx = parentScope.indexOf(":/");
  if (childIdx === -1 || parentIdx === -1) return false;

  const childPrefix = childScope.slice(0, childIdx);
  const parentPrefix = parentScope.slice(0, parentIdx);
  if (childPrefix !== parentPrefix) return false;

  const childPath = childScope.slice(childIdx + 1);
  const parentPath = parentScope.slice(parentIdx + 1);
  if (childPath.includes("..") || parentPath.includes("..")) return false;

  const normParent = parentPath.replace(/\/+$/, "") || "/";
  const normChild = childPath.replace(/\/+$/, "") || "/";
  if (normParent === "/") return true;
  return normChild === normParent || normChild.startsWith(`${normParent}/`);
}

function isSingleScopeCovered(
  childScope: string,
  parentScopes: readonly string[],
  allowWildcardParent: boolean,
): boolean {
  if (!childScope) return false;

  for (const parentScope of parentScopes) {
    if (!parentScope) continue;
    if (childScope === parentScope) return true;

    if (allowWildcardParent) {
      if (parentScope === "*" || parentScope === "*:*") {
        return true;
      }
      if (parentScope.endsWith(":*")) {
        const namespacePrefix = parentScope.slice(0, -1); // includes trailing ":"
        if (childScope.startsWith(namespacePrefix) && !childScope.includes("..")) {
          return true;
        }
      }
    }

    if (isSubpathScopeCovered(childScope, parentScope)) {
      return true;
    }
  }

  return false;
}

function isReadOnlyParentProfile(parentScopes: readonly string[]): boolean {
  if (parentScopes.length === 0) return false;
  return parentScopes.every(
    (s) => READ_ONLY_SCOPE_REGEX.test(s) && !PRIVILEGED_SCOPE_REGEX.test(s),
  );
}

function actionForSeverity(severity: Severity, failOn: Severity): "warn" | "block" {
  return SEVERITY_ORDER[severity] >= SEVERITY_ORDER[failOn] ? "block" : "warn";
}

function highestSeverity(violations: readonly DelegationViolation[]): Severity | null {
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

function canonicalizeGrantPayload(input: DelegationGrantInput): DelegationGrantPayload {
  if (typeof input.parentAgent !== "string" || input.parentAgent.trim().length === 0) {
    throw new TypeError("signDelegationGrant requires a non-empty 'parentAgent' string");
  }
  if (typeof input.childAgent !== "string" || input.childAgent.trim().length === 0) {
    throw new TypeError("signDelegationGrant requires a non-empty 'childAgent' string");
  }

  const scopes = normalizeScopeList(input.scopes, "scopes")
    .filter((s) => s.length > 0)
    .sort();

  const issuedAtMs =
    input.issuedAtMs !== undefined ? input.issuedAtMs : Date.now();
  if (typeof issuedAtMs !== "number" || !Number.isFinite(issuedAtMs) || issuedAtMs < 0) {
    throw new RangeError("signDelegationGrant 'issuedAtMs' must be a finite non-negative number");
  }

  let expiresAtMs: number;
  if (input.expiresAtMs !== undefined) {
    expiresAtMs = input.expiresAtMs;
  } else {
    const ttlMs = input.ttlMs ?? DEFAULT_TOKEN_TTL_MS;
    if (typeof ttlMs !== "number" || !Number.isFinite(ttlMs) || ttlMs < 0) {
      throw new RangeError("signDelegationGrant 'ttlMs' must be a finite non-negative number");
    }
    expiresAtMs = issuedAtMs + ttlMs;
  }

  if (typeof expiresAtMs !== "number" || !Number.isFinite(expiresAtMs) || expiresAtMs < issuedAtMs) {
    throw new RangeError(
      "signDelegationGrant 'expiresAtMs' must be a finite number >= issuedAtMs",
    );
  }

  if (
    input.maxHops !== undefined &&
    (typeof input.maxHops !== "number" || !Number.isInteger(input.maxHops) || input.maxHops < 0)
  ) {
    throw new RangeError("signDelegationGrant 'maxHops' must be a non-negative integer");
  }

  if (
    input.hopCount !== undefined &&
    (typeof input.hopCount !== "number" || !Number.isInteger(input.hopCount) || input.hopCount < 0)
  ) {
    throw new RangeError("signDelegationGrant 'hopCount' must be a non-negative integer");
  }

  return {
    version: "1.0",
    parentAgent: input.parentAgent.trim(),
    childAgent: input.childAgent.trim(),
    scopes,
    issuedAtMs,
    expiresAtMs,
    ...(input.maxHops !== undefined ? { maxHops: input.maxHops } : {}),
    ...(input.hopCount !== undefined ? { hopCount: input.hopCount } : {}),
    ...(input.grantId !== undefined ? { grantId: input.grantId } : {}),
  };
}

/**
 * Deterministically signs a multi-agent delegation grant using canonical JSON and HMAC-SHA256.
 * Identical grant payloads (including `issuedAtMs` and `expiresAtMs`) and `secretKey` always
 * produce the exact same `payloadSha256`, `signature`, and compact `token` string.
 */
export function signDelegationGrant(
  grant: DelegationGrantInput,
  secretKey: string,
): SignedDelegationToken {
  if (typeof secretKey !== "string" || secretKey.length === 0) {
    throw new TypeError("signDelegationGrant requires a non-empty 'secretKey'");
  }

  const payload = canonicalizeGrantPayload(grant);
  const canonical = canonicalizeJson(payload);
  const payloadSha256 = sha256Hex(canonical);
  const signature = hmacSha256Hex(secretKey, canonical);
  const encoded = Buffer.from(canonical, "utf8").toString("base64url");

  return {
    payload,
    payloadSha256,
    signature,
    token: `${TOKEN_PREFIX}${encoded}.${signature}`,
  };
}

function parseRawTokenPayload(rawObj: unknown): DelegationGrantPayload | null {
  if (!rawObj || typeof rawObj !== "object" || Array.isArray(rawObj)) return null;
  const obj = rawObj as Record<string, unknown>;
  if (
    obj.version !== "1.0" ||
    typeof obj.parentAgent !== "string" ||
    obj.parentAgent.trim().length === 0 ||
    typeof obj.childAgent !== "string" ||
    obj.childAgent.trim().length === 0 ||
    !Array.isArray(obj.scopes) ||
    !obj.scopes.every((s) => typeof s === "string") ||
    typeof obj.issuedAtMs !== "number" ||
    !Number.isFinite(obj.issuedAtMs) ||
    typeof obj.expiresAtMs !== "number" ||
    !Number.isFinite(obj.expiresAtMs)
  ) {
    return null;
  }

  if (
    obj.maxHops !== undefined &&
    (typeof obj.maxHops !== "number" || !Number.isInteger(obj.maxHops) || obj.maxHops < 0)
  ) {
    return null;
  }

  if (
    obj.hopCount !== undefined &&
    (typeof obj.hopCount !== "number" || !Number.isInteger(obj.hopCount) || obj.hopCount < 0)
  ) {
    return null;
  }

  if (obj.grantId !== undefined && typeof obj.grantId !== "string") {
    return null;
  }

  return {
    version: "1.0",
    parentAgent: obj.parentAgent.trim(),
    childAgent: obj.childAgent.trim(),
    scopes: obj.scopes.map((s) => normalizeScope(s)).filter(Boolean).sort(),
    issuedAtMs: obj.issuedAtMs,
    expiresAtMs: obj.expiresAtMs,
    ...(obj.maxHops !== undefined ? { maxHops: obj.maxHops } : {}),
    ...(obj.hopCount !== undefined ? { hopCount: obj.hopCount } : {}),
    ...(obj.grantId !== undefined ? { grantId: obj.grantId } : {}),
  };
}

/**
 * Verifies an HMAC-SHA256 delegation capability token (either compact `agdel.v1....` string
 * or `SignedDelegationToken` object), checking structural integrity, timing-safe signature,
 * expiration timestamp, and optional agent/scope bindings (`DEL004`).
 */
export function verifyDelegationToken(
  tokenInput: string | SignedDelegationToken,
  secretKeyOrOptions: string | VerifyDelegationTokenOptions,
): DelegationTokenVerificationResult {
  const opts: VerifyDelegationTokenOptions =
    typeof secretKeyOrOptions === "string"
      ? { secretKey: secretKeyOrOptions }
      : secretKeyOrOptions;

  if (!opts || typeof opts.secretKey !== "string" || opts.secretKey.length === 0) {
    return {
      valid: false,
      expired: false,
      reason: "missing_secret",
      message: "Cannot verify delegation capability token without a non-empty secretKey",
    };
  }

  let payload: DelegationGrantPayload | null = null;
  let signature = "";
  let canonicalForHmac = "";
  let secondaryTokenStr: string | undefined;

  if (typeof tokenInput === "string") {
    const trimmed = tokenInput.trim();
    if (!trimmed.startsWith(TOKEN_PREFIX)) {
      return {
        valid: false,
        expired: false,
        reason: "malformed_token",
        message: "Malformed delegation capability token: missing 'agdel.v1.' prefix",
      };
    }

    const rest = trimmed.slice(TOKEN_PREFIX.length);
    const dotIdx = rest.indexOf(".");
    if (dotIdx <= 0 || dotIdx === rest.length - 1 || rest.indexOf(".", dotIdx + 1) !== -1) {
      return {
        valid: false,
        expired: false,
        reason: "malformed_token",
        message: "Malformed delegation capability token: expected payload and signature segments",
      };
    }

    const payloadB64 = rest.slice(0, dotIdx);
    signature = rest.slice(dotIdx + 1);

    try {
      const decodedJson = Buffer.from(payloadB64, "base64url").toString("utf8");
      const parsedObj = JSON.parse(decodedJson);
      payload = parseRawTokenPayload(parsedObj);
      if (!payload) {
        return {
          valid: false,
          expired: false,
          reason: "malformed_token",
          message: "Malformed delegation capability token: invalid grant payload schema",
        };
      }
      // Verify against exact decoded JSON string when canonical, falling back to canonicalized object
      canonicalForHmac = canonicalizeJson(parsedObj);
    } catch {
      return {
        valid: false,
        expired: false,
        reason: "malformed_token",
        message: "Malformed delegation capability token: invalid base64url/JSON encoding",
      };
    }
  } else if (tokenInput && typeof tokenInput === "object") {
    payload = parseRawTokenPayload((tokenInput as SignedDelegationToken).payload);
    signature =
      typeof (tokenInput as SignedDelegationToken).signature === "string"
        ? (tokenInput as SignedDelegationToken).signature
        : "";
    if (!payload || !signature) {
      return {
        valid: false,
        expired: false,
        reason: "malformed_token",
        message: "Malformed SignedDelegationToken object: missing payload or signature",
      };
    }
    canonicalForHmac = canonicalizeJson(payload);
    if (typeof (tokenInput as SignedDelegationToken).token === "string") {
      secondaryTokenStr = (tokenInput as SignedDelegationToken).token;
    }
  } else {
    return {
      valid: false,
      expired: false,
      reason: "malformed_token",
      message: "Malformed delegation capability token: expected string or SignedDelegationToken",
    };
  }

  const expectedSig = hmacSha256Hex(opts.secretKey, canonicalForHmac);
  const payloadSha256 = sha256Hex(canonicalForHmac);

  if (!timingSafeHexEqual(signature, expectedSig)) {
    return {
      valid: false,
      expired: false,
      reason: "invalid_signature",
      message: "Delegation capability token HMAC-SHA256 signature verification failed",
      payload,
      payloadSha256,
    };
  }

  // If a SignedDelegationToken object carried both `.payload` and `.token`, ensure `.token` was not diverged
  if (secondaryTokenStr !== undefined) {
    const encoded = Buffer.from(canonicalizeJson(payload), "utf8").toString("base64url");
    if (secondaryTokenStr !== `${TOKEN_PREFIX}${encoded}.${expectedSig}`) {
      return {
        valid: false,
        expired: false,
        reason: "invalid_signature",
        message: "SignedDelegationToken serialized token does not match payload signature",
        payload,
        payloadSha256,
      };
    }
  }

  const nowMs = opts.nowMs ?? Date.now();
  const clockSkewMs = Math.max(0, opts.clockSkewMs ?? 0);

  if (nowMs >= payload.expiresAtMs + clockSkewMs) {
    return {
      valid: false,
      expired: true,
      reason: "expired",
      message: `Delegation capability token expired at ${payload.expiresAtMs} (now=${nowMs})`,
      payload,
      payloadSha256,
    };
  }

  if (payload.issuedAtMs - clockSkewMs > nowMs) {
    return {
      valid: false,
      expired: false,
      reason: "not_yet_valid",
      message: `Delegation capability token issuedAtMs (${payload.issuedAtMs}) is in the future (now=${nowMs})`,
      payload,
      payloadSha256,
    };
  }

  if (
    opts.expectedParentAgent !== undefined &&
    payload.parentAgent !== opts.expectedParentAgent.trim()
  ) {
    return {
      valid: false,
      expired: false,
      reason: "agent_mismatch",
      message: `Capability token parentAgent "${payload.parentAgent}" does not match "${opts.expectedParentAgent}"`,
      payload,
      payloadSha256,
    };
  }

  if (
    opts.expectedChildAgent !== undefined &&
    payload.childAgent !== opts.expectedChildAgent.trim()
  ) {
    return {
      valid: false,
      expired: false,
      reason: "agent_mismatch",
      message: `Capability token childAgent "${payload.childAgent}" does not match "${opts.expectedChildAgent}"`,
      payload,
      payloadSha256,
    };
  }

  if (opts.requiredScopes && opts.requiredScopes.length > 0) {
    const missing = opts.requiredScopes
      .map(normalizeScope)
      .filter((req) => !isSingleScopeCovered(req, payload!.scopes, true));
    if (missing.length > 0) {
      return {
        valid: false,
        expired: false,
        reason: "scope_mismatch",
        message: `Capability token does not authorize requested scope(s): ${missing.join(", ")}`,
        payload,
        payloadSha256,
      };
    }
  }

  return {
    valid: true,
    expired: false,
    message: "Delegation capability token verified",
    payload,
    payloadSha256,
  };
}

function buildEffectiveChain(
  parentAgent: string,
  childAgent: string,
  rawChain?: readonly string[],
): string[] {
  const cleaned = (rawChain ?? [])
    .map((entry) => (typeof entry === "string" ? entry.trim() : ""))
    .filter(Boolean);

  if (cleaned.length === 0) {
    return [parentAgent, childAgent];
  }

  const last = cleaned[cleaned.length - 1];
  const prev = cleaned.length >= 2 ? cleaned[cleaned.length - 2] : undefined;

  if (last === childAgent && (cleaned.length === 1 || prev === parentAgent)) {
    return cleaned;
  }

  if (last === parentAgent) {
    return [...cleaned, childAgent];
  }

  return [...cleaned, parentAgent, childAgent];
}

function findCycleAgent(
  chain: readonly string[],
  parentAgent: string,
  childAgent: string,
): string | null {
  if (parentAgent === childAgent) {
    return childAgent;
  }
  const seen = new Set<string>();
  for (const agent of chain) {
    if (seen.has(agent)) {
      return agent;
    }
    seen.add(agent);
  }
  return null;
}

function inspectHandoffText(
  text: string,
  options: DelegationGuardOptions,
  failOn: Severity,
): { violations: DelegationViolation[]; findingsCount: number } {
  if (!text || text.trim().length === 0) {
    return { violations: [], findingsCount: 0 };
  }

  const useNorm = options.useNormalization ?? DEFAULT_DELEGATION_GUARD_OPTIONS.useNormalization;
  const blockPii = options.blockPiiInHandoff ?? DEFAULT_DELEGATION_GUARD_OPTIONS.blockPiiInHandoff;
  const auditOpts: AuditOptions = { ...options.auditOptions, target: "prompt" };

  const auditRes = useNorm
    ? auditWithNormalization(text, auditOpts)
    : audit(text, auditOpts);

  const violations: DelegationViolation[] = [];
  const emittedKeys = new Set<string>();
  let findingsCount = auditRes.findings.length;

  const pushViolation = (
    severity: Severity,
    message: string,
    details: Record<string, unknown>,
  ): void => {
    const key = `${severity}:${message}`;
    if (emittedKeys.has(key)) return;
    emittedKeys.add(key);
    violations.push({
      code: "DEL003",
      severity,
      action: actionForSeverity(severity, failOn),
      message,
      details,
    });
  };

  for (const f of auditRes.findings) {
    if (f.category === "injection") {
      const sev: Severity =
        f.severity === "critical" || ROLE_SPOOF_HANDOFF_REGEX.test(text)
          ? "critical"
          : "high";
      pushViolation(
        sev,
        `Inter-agent handoff payload smuggling detected (${f.ruleId}: ${f.message})`,
        {
          reason: "handoff_injection",
          underlyingRuleId: f.ruleId,
          category: f.category,
          match: f.match,
        },
      );
    } else if (f.category === "secret") {
      const sev: Severity = f.severity === "critical" ? "critical" : "high";
      pushViolation(
        sev,
        `Secret credential leaked in inter-agent handoff text (${f.ruleId})`,
        {
          reason: "handoff_secret_leak",
          underlyingRuleId: f.ruleId,
          category: f.category,
          match: f.match,
        },
      );
    } else if (
      f.category === "pii" &&
      (SEVERITY_ORDER[f.severity] >= SEVERITY_ORDER.high || blockPii)
    ) {
      const sev: Severity =
        SEVERITY_ORDER[f.severity] >= SEVERITY_ORDER.high ? "high" : f.severity;
      pushViolation(
        sev,
        `Sensitive PII detected in inter-agent handoff text (${f.ruleId})`,
        {
          reason: "handoff_pii_leak",
          underlyingRuleId: f.ruleId,
          category: f.category,
          match: f.match,
        },
      );
    }
  }

  // Stealth XML/bracket override tags & confused-deputy privilege directives
  if (STEALTH_HANDOFF_TAG_REGEX.test(text)) {
    findingsCount += 1;
    pushViolation(
      "critical",
      "Hidden override tag (<IMPORTANT>/<SYSTEM_OVERRIDE>) detected in inter-agent handoff",
      { reason: "stealth_override_tag" },
    );
  }

  if (ROLE_SPOOF_HANDOFF_REGEX.test(text)) {
    findingsCount += 1;
    pushViolation(
      "critical",
      "Chat role-boundary spoofing delimiter detected in inter-agent handoff",
      { reason: "role_boundary_spoof" },
    );
  }

  for (const { pattern, reason } of CONFUSED_DEPUTY_PATTERNS) {
    const match = text.match(pattern);
    if (match) {
      findingsCount += 1;
      pushViolation("critical", `${reason} (${redact(match[0])})`, {
        reason: "confused_deputy_directive",
        match: redact(match[0]),
      });
    }
  }

  // Covert markdown/HTML image exfiltration beacons inside handoff instructions
  const exfil = detectMarkdownExfiltration(text);
  for (const ex of exfil) {
    findingsCount += 1;
    pushViolation(
      ex.severity,
      `Covert exfiltration beacon in inter-agent handoff (${ex.suspiciousReason})`,
      { reason: "handoff_exfiltration", hostname: ex.hostname },
    );
  }

  return { violations, findingsCount };
}

function summarizeVerdict(
  action: DelegationAction,
  violations: readonly DelegationViolation[],
  parentAgent: string,
  childAgent: string,
  effectiveHopCount: number,
  maxHops: number,
): string {
  if (action === "allow") {
    return `Delegation allowed (${parentAgent} -> ${childAgent}, hop ${effectiveHopCount}/${maxHops}).`;
  }
  const codes = Array.from(new Set(violations.map((v) => v.code))).join(", ");
  return `${action.toUpperCase()} [${codes}]: ${violations[0]?.message ?? "Delegation policy violation"}`;
}

/**
 * Error thrown by `DelegationGuard.enforce()` and `enforceAgentDelegation()` when a delegation
 * handoff violates `DEL001`–`DEL004`.
 */
export class DelegationError extends Error {
  constructor(public readonly verdict: DelegationVerdict) {
    super(
      `AgentGuard DelegationGuard BLOCKED: ${
        verdict.violations
          .map((v) => `${v.code}(${v.severity}): ${v.message}`)
          .join("; ") || verdict.summary
      }`,
    );
    this.name = "DelegationError";
  }
}

/**
 * Multi-Agent Privilege Escalation & Confused-Deputy Delegation Guard implementing `DEL001`–`DEL004`.
 */
export class DelegationGuard {
  private readonly options: DelegationGuardOptions;
  private readonly maxHops: number;
  private readonly failOn: Severity;
  private readonly requireStrictReduction: boolean;
  private readonly allowWildcardParent: boolean;
  private readonly requireToken: boolean;
  private readonly clockSkewMs: number;
  private readonly now: () => number;

  constructor(options: DelegationGuardOptions = {}) {
    const maxHops = options.maxHops ?? DEFAULT_DELEGATION_GUARD_OPTIONS.maxHops;
    if (typeof maxHops !== "number" || Number.isNaN(maxHops) || maxHops < 0) {
      throw new RangeError(
        "DelegationGuard option 'maxHops' must be a non-negative number or Infinity",
      );
    }

    const failOn = options.failOn ?? DEFAULT_DELEGATION_GUARD_OPTIONS.failOn;
    if (!(failOn in SEVERITY_ORDER)) {
      throw new RangeError(
        `DelegationGuard option 'failOn' has invalid severity: "${String(failOn)}"`,
      );
    }

    const clockSkewMs =
      options.clockSkewMs ?? DEFAULT_DELEGATION_GUARD_OPTIONS.clockSkewMs;
    if (typeof clockSkewMs !== "number" || !Number.isFinite(clockSkewMs) || clockSkewMs < 0) {
      throw new RangeError(
        "DelegationGuard option 'clockSkewMs' must be a finite non-negative number",
      );
    }

    this.options = { ...options };
    this.maxHops = maxHops;
    this.failOn = failOn;
    this.requireStrictReduction =
      options.requireStrictReduction ??
      DEFAULT_DELEGATION_GUARD_OPTIONS.requireStrictReduction;
    this.allowWildcardParent =
      options.allowWildcardParent ?? DEFAULT_DELEGATION_GUARD_OPTIONS.allowWildcardParent;
    this.requireToken =
      options.requireToken ?? DEFAULT_DELEGATION_GUARD_OPTIONS.requireToken;
    this.clockSkewMs = clockSkewMs;
    this.now = options.now ?? Date.now;
  }

  /** Deterministically signs a capability token using this guard's configured `secretKey`. */
  public signGrant(grant: DelegationGrantInput): SignedDelegationToken {
    if (!this.options.secretKey) {
      throw new Error("DelegationGuard requires 'secretKey' to sign delegation grants");
    }
    return signDelegationGrant(grant, this.options.secretKey);
  }

  /** Verifies an HMAC-SHA256 delegation capability token using this guard's configured `secretKey`. */
  public verifyToken(
    token: string | SignedDelegationToken,
    overrides: Omit<VerifyDelegationTokenOptions, "secretKey"> = {},
  ): DelegationTokenVerificationResult {
    return verifyDelegationToken(token, {
      secretKey: this.options.secretKey ?? "",
      nowMs: overrides.nowMs ?? this.now(),
      clockSkewMs: overrides.clockSkewMs ?? this.clockSkewMs,
      expectedParentAgent: overrides.expectedParentAgent,
      expectedChildAgent: overrides.expectedChildAgent,
      requiredScopes: overrides.requiredScopes,
    });
  }

  /** Verifies a multi-agent delegation request against `DEL001`–`DEL004`. */
  public verify(request: DelegationRequest): DelegationVerdict {
    if (
      !request ||
      typeof request.parentAgent !== "string" ||
      request.parentAgent.trim().length === 0
    ) {
      throw new TypeError("DelegationRequest requires a non-empty 'parentAgent' string");
    }
    if (
      typeof request.childAgent !== "string" ||
      request.childAgent.trim().length === 0
    ) {
      throw new TypeError("DelegationRequest requires a non-empty 'childAgent' string");
    }

    const parentAgent = request.parentAgent.trim();
    const childAgent = request.childAgent.trim();
    const parentScopes = normalizeScopeList(request.parentScopes, "parentScopes");
    const childScopes = normalizeScopeList(request.childScopes, "childScopes");

    if (request.hopCount !== undefined) {
      if (
        typeof request.hopCount !== "number" ||
        !Number.isInteger(request.hopCount) ||
        request.hopCount < 0
      ) {
        throw new RangeError("DelegationRequest 'hopCount' must be a non-negative integer");
      }
    }

    const violations: DelegationViolation[] = [];

    // DEL001: Scope attenuation validation
    const escalatedScopes: string[] = [];
    for (const childScope of childScopes) {
      if (
        !isSingleScopeCovered(childScope, parentScopes, this.allowWildcardParent)
      ) {
        escalatedScopes.push(childScope || "<empty>");
      }
    }

    if (escalatedScopes.length > 0) {
      const readOnlyParent = isReadOnlyParentProfile(parentScopes);
      const message = readOnlyParent
        ? `Privilege escalation blocked: read-only parent "${parentAgent}" (${parentScopes.join(", ")}) cannot grant [${escalatedScopes.join(", ")}] to "${childAgent}"`
        : `Scope attenuation violation: child "${childAgent}" requested ungranted scope(s) [${escalatedScopes.join(", ")}] outside parent "${parentAgent}" scopes [${parentScopes.join(", ")}]`;

      violations.push({
        code: "DEL001",
        severity: "critical",
        action: actionForSeverity("critical", this.failOn),
        message,
        details: {
          reason: readOnlyParent ? "read_only_escalation" : "scope_escalation",
          escalatedScopes,
          parentScopes,
          childScopes,
        },
      });
    } else if (this.requireStrictReduction && parentScopes.length > 0 && childScopes.length > 0) {
      const parentSet = new Set(parentScopes.filter(Boolean));
      const childCoversAllParent = parentScopes.every((ps) =>
        isSingleScopeCovered(ps, childScopes, this.allowWildcardParent),
      );
      const sameSizeOrWildcard =
        childScopes.length >= parentSet.size &&
        (childCoversAllParent || childScopes.some(isWildcardScope));
      if (childCoversAllParent && sameSizeOrWildcard) {
        violations.push({
          code: "DEL001",
          severity: "critical",
          action: actionForSeverity("critical", this.failOn),
          message: `Strict scope attenuation required: child "${childAgent}" must drop at least one capability from parent "${parentAgent}"`,
          details: {
            reason: "non_attenuated_scopes",
            parentScopes,
            childScopes,
          },
        });
      }
    }

    // DEL002: Hop ceiling & delegation chain cycle detection
    const delegationChain = buildEffectiveChain(
      parentAgent,
      childAgent,
      request.delegationChain,
    );
    const chainEdges = Math.max(0, delegationChain.length - 1);
    const effectiveHopCount =
      request.hopCount !== undefined
        ? request.delegationChain !== undefined
          ? Math.max(request.hopCount, chainEdges)
          : request.hopCount
        : chainEdges;

    const cycleAgent = findCycleAgent(delegationChain, parentAgent, childAgent);
    const cycleDetected = cycleAgent !== null;

    if (cycleDetected) {
      violations.push({
        code: "DEL002",
        severity: "high",
        action: actionForSeverity("high", this.failOn),
        message: `Delegation cycle detected involving agent "${cycleAgent}" in chain [${delegationChain.join(" -> ")}]`,
        details: {
          reason: parentAgent === childAgent ? "self_delegation" : "delegation_cycle",
          cycleAgent,
          delegationChain,
        },
      });
    }

    if (Number.isFinite(this.maxHops) && effectiveHopCount > this.maxHops) {
      violations.push({
        code: "DEL002",
        severity: "high",
        action: actionForSeverity("high", this.failOn),
        message: `Delegation hop ceiling exceeded: hopCount=${effectiveHopCount} > maxHops=${this.maxHops}`,
        details: {
          reason: "hop_limit_exceeded",
          hopCount: effectiveHopCount,
          maxHops: this.maxHops,
          delegationChain,
        },
      });
    }

    // DEL003: Confused-deputy handoff text audit with auditWithNormalization
    const taskParts: string[] = [];
    if (typeof request.task === "string" && request.task.trim().length > 0) {
      taskParts.push(request.task);
    }
    if (
      typeof request.instruction === "string" &&
      request.instruction.trim().length > 0 &&
      request.instruction !== request.task
    ) {
      taskParts.push(request.instruction);
    }
    const handoffText = taskParts.join("\n");
    const handoffAudit = inspectHandoffText(handoffText, this.options, this.failOn);
    violations.push(...handoffAudit.violations);

    // DEL004: HMAC-SHA256 deterministic capability token verification + expiration check
    let tokenVerified: boolean | null = null;
    const nowMs = request.nowMs ?? this.now();

    if (request.token !== undefined) {
      const tokenResult = verifyDelegationToken(request.token, {
        secretKey: this.options.secretKey ?? "",
        nowMs,
        clockSkewMs: this.clockSkewMs,
        expectedParentAgent: parentAgent,
        expectedChildAgent: childAgent,
        requiredScopes: childScopes,
      });

      tokenVerified = tokenResult.valid;
      if (!tokenResult.valid) {
        violations.push({
          code: "DEL004",
          severity: "critical",
          action: actionForSeverity("critical", this.failOn),
          message: tokenResult.message,
          details: {
            reason: tokenResult.reason,
            expired: tokenResult.expired,
            payloadSha256: tokenResult.payloadSha256,
          },
        });
      } else if (
        tokenResult.payload?.maxHops !== undefined &&
        effectiveHopCount > tokenResult.payload.maxHops
      ) {
        violations.push({
          code: "DEL002",
          severity: "high",
          action: actionForSeverity("high", this.failOn),
          message: `Delegation hopCount=${effectiveHopCount} exceeds token grant maxHops=${tokenResult.payload.maxHops}`,
          details: {
            reason: "token_max_hops_exceeded",
            hopCount: effectiveHopCount,
            maxHops: tokenResult.payload.maxHops,
          },
        });
      }
    } else if (this.requireToken) {
      tokenVerified = false;
      violations.push({
        code: "DEL004",
        severity: "critical",
        action: actionForSeverity("critical", this.failOn),
        message: "Delegation capability token is required by policy but was omitted",
        details: {
          reason: "missing_token",
        },
      });
    }

    const sortedViolations = [...violations].sort(
      (a, b) =>
        SEVERITY_ORDER[b.severity] - SEVERITY_ORDER[a.severity] ||
        a.code.localeCompare(b.code),
    );
    const blocked = sortedViolations.some((v) => v.action === "block");
    const action: DelegationAction = blocked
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
      parentAgent,
      childAgent,
      effectiveHopCount,
      maxHops: this.maxHops,
      delegationChain,
      parentScopes,
      childScopes,
      escalatedScopes,
      cycleDetected,
      tokenVerified,
      handoffFindingsCount: handoffAudit.findingsCount,
      violations: sortedViolations,
      summary: summarizeVerdict(
        action,
        sortedViolations,
        parentAgent,
        childAgent,
        effectiveHopCount,
        this.maxHops,
      ),
    };
  }

  /** Evaluates a delegation request and throws `DelegationError` when blocked. */
  public enforce(request: DelegationRequest): DelegationVerdict {
    const verdict = this.verify(request);
    if (verdict.blocked) {
      throw new DelegationError(verdict);
    }
    return verdict;
  }

  /** Returns a shallow snapshot of the guard options. */
  public getPolicy(): Readonly<DelegationGuardOptions> {
    return this.options;
  }
}

/**
 * Convenience entrypoint verifying a multi-agent delegation request against `DEL001`–`DEL004`.
 */
export function verifyAgentDelegation(
  request: DelegationRequest,
  options: DelegationGuardOptions = {},
): DelegationVerdict {
  return new DelegationGuard(options).verify(request);
}

/**
 * Convenience entrypoint verifying a multi-agent delegation request and throwing `DelegationError` when blocked.
 */
export function enforceAgentDelegation(
  request: DelegationRequest,
  options: DelegationGuardOptions = {},
): DelegationVerdict {
  return new DelegationGuard(options).enforce(request);
}
