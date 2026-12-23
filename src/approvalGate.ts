import crypto from "node:crypto";
import { canonicalizeJson } from "./manifestPinning.js";

/**
 * Rule identifiers for Human-in-the-Loop (HITL) Cryptographic Approval Gate:
 *
 * - `HITL001`: High-impact action requires explicit human approval grant
 * - `HITL002`: Missing, malformed, expired, tampered, or argument-mismatched HMAC-SHA256 approval grant
 * - `HITL003`: Single-use approval nonce replay detected
 */
export type ApprovalRuleCode = "HITL001" | "HITL002" | "HITL003";

export type ApprovalAction = "allow" | "block";

export interface ApprovalGrantInput {
  readonly action: string;
  readonly arguments?: unknown;
  readonly approver: string;
  readonly reason?: string;
  readonly nonce?: string;
  readonly issuedAtMs?: number;
  readonly expiresAtMs?: number;
  /** Convenience TTL in ms when `expiresAtMs` is omitted. Default: 300_000 (5 min). */
  readonly ttlMs?: number;
}

export interface ApprovalGrantPayload {
  readonly version: "1.0";
  readonly action: string;
  readonly argumentsSha256: string;
  readonly approver: string;
  readonly reason?: string;
  readonly nonce: string;
  readonly issuedAtMs: number;
  readonly expiresAtMs: number;
}

export interface SignedApprovalGrant {
  readonly payload: ApprovalGrantPayload;
  readonly hmac: string;
  /** Compact portable token: `aghitl.v1.<base64urlPayload>.<hmacHex>`. */
  readonly token: string;
}

export type ApprovalGrantFailureReason =
  | "missing_secret"
  | "malformed_token"
  | "invalid_hmac"
  | "action_mismatch"
  | "arguments_mismatch"
  | "approver_not_allowed"
  | "expired"
  | "not_yet_valid"
  | "nonce_replayed";

export interface ApprovalVerificationResult {
  readonly valid: boolean;
  readonly expired: boolean;
  readonly reason?: ApprovalGrantFailureReason;
  readonly message: string;
  readonly payload?: ApprovalGrantPayload;
}

export interface ApprovalViolation {
  readonly code: ApprovalRuleCode;
  readonly message: string;
  readonly reason?: ApprovalGrantFailureReason | "approval_required";
}

export interface ApprovalRequest {
  readonly action: string;
  readonly arguments?: unknown;
  readonly approvalToken?: string | SignedApprovalGrant;
  readonly nowMs?: number;
}

export interface ApprovalGateOptions {
  /** Action names or wildcard patterns (e.g. `delete_*`) requiring HITL approval. */
  readonly requireApprovalFor?: readonly string[];
  /** HMAC-SHA256 signing secret key. */
  readonly secretKey?: string;
  /** Optional allowlist of authorized approver identities (e.g. `alice@corp.com`). */
  readonly allowedApprovers?: readonly string[];
  /** Enforce single-use nonce consumption in `ApprovalGate`. Default: `true`. */
  readonly singleUse?: boolean;
  /** Clock skew allowance in milliseconds. Default: 0. */
  readonly clockSkewMs?: number;
  /** Timestamp override in epoch ms for deterministic tests. */
  readonly nowMs?: number;
}

export interface ConsumedNonceEntry {
  readonly nonce: string;
  readonly expiresAtMs: number;
}

export interface ApprovalVerdict {
  readonly ok: boolean;
  readonly allowed: boolean;
  readonly blocked: boolean;
  readonly decision: ApprovalAction;
  readonly action: string;
  readonly requiresApproval: boolean;
  readonly approver?: string;
  readonly nonce?: string;
  readonly expiresAtMs?: number;
  readonly violations: readonly ApprovalViolation[];
  readonly summary: string;
}

export class ApprovalError extends Error {
  constructor(public readonly verdict: ApprovalVerdict) {
    super(`AgentGuard ApprovalGate BLOCKED "${verdict.action}": ${verdict.summary}`);
    this.name = "ApprovalError";
  }
}

function hashArguments(args: unknown): string {
  const normalized = args === undefined ? {} : args;
  return crypto
    .createHash("sha256")
    .update(canonicalizeJson(normalized), "utf8")
    .digest("hex");
}

function matchesWildcard(value: string, pattern: string): boolean {
  const escaped = pattern.replace(/[.+?^${}()|[\]\\]/g, "\\$&").replace(/\*/g, ".*");
  return new RegExp(`^${escaped}$`, "i").test(value);
}

/**
 * Create an action- and argument-bound HMAC-SHA256 HITL approval grant.
 */
export function signApprovalGrant(
  input: ApprovalGrantInput,
  secretKey: string,
): SignedApprovalGrant {
  if (!input.action || !input.action.trim()) {
    throw new Error("signApprovalGrant requires a non-empty action name");
  }
  if (!input.approver || !input.approver.trim()) {
    throw new Error("signApprovalGrant requires a non-empty approver identifier");
  }
  if (!secretKey || !secretKey.trim()) {
    throw new Error("signApprovalGrant requires a non-empty secretKey");
  }

  const issuedAtMs = input.issuedAtMs ?? Date.now();
  const ttlMs = input.ttlMs ?? 300_000;
  const expiresAtMs = input.expiresAtMs ?? issuedAtMs + ttlMs;
  const nonce = input.nonce?.trim() || crypto.randomBytes(12).toString("hex");

  const payload: ApprovalGrantPayload = {
    version: "1.0",
    action: input.action.trim(),
    argumentsSha256: hashArguments(input.arguments),
    approver: input.approver.trim(),
    ...(input.reason ? { reason: input.reason } : {}),
    nonce,
    issuedAtMs,
    expiresAtMs,
  };

  const encoded = Buffer.from(canonicalizeJson(payload), "utf8").toString("base64url");
  const hmac = crypto.createHmac("sha256", secretKey).update(encoded, "utf8").digest("hex");

  return {
    payload,
    hmac,
    token: `aghitl.v1.${encoded}.${hmac}`,
  };
}

/**
 * Verify an HMAC-SHA256 HITL approval token against an action and its arguments.
 */
export function verifyApprovalGrant(
  tokenOrGrant: string | SignedApprovalGrant,
  expected: {
    readonly action: string;
    readonly arguments?: unknown;
    readonly secretKey: string;
    readonly allowedApprovers?: readonly string[];
    readonly nowMs?: number;
    readonly clockSkewMs?: number;
  },
): ApprovalVerificationResult {
  if (!expected.secretKey || !expected.secretKey.trim()) {
    return {
      valid: false,
      expired: false,
      reason: "missing_secret",
      message: "Cannot verify approval token without a secretKey",
    };
  }

  const token =
    typeof tokenOrGrant === "string" ? tokenOrGrant.trim() : tokenOrGrant?.token?.trim();
  if (!token) {
    return {
      valid: false,
      expired: false,
      reason: "malformed_token",
      message: "Approval token is empty",
    };
  }

  const parts = token.split(".");
  if (parts.length !== 4 || parts[0] !== "aghitl" || parts[1] !== "v1") {
    return {
      valid: false,
      expired: false,
      reason: "malformed_token",
      message: "Malformed approval token format (expected aghitl.v1.<payload>.<hmac>)",
    };
  }

  const [, , encoded, providedHmac] = parts;
  if (!/^[0-9a-f]{64}$/i.test(providedHmac)) {
    return {
      valid: false,
      expired: false,
      reason: "malformed_token",
      message: "Malformed HMAC hex digest in approval token",
    };
  }

  const expectedHmac = crypto
    .createHmac("sha256", expected.secretKey)
    .update(encoded, "utf8")
    .digest("hex");
  const a = Buffer.from(providedHmac.toLowerCase(), "utf8");
  const b = Buffer.from(expectedHmac.toLowerCase(), "utf8");
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
    return {
      valid: false,
      expired: false,
      reason: "invalid_hmac",
      message: "Approval token HMAC signature verification failed",
    };
  }

  let payload: ApprovalGrantPayload;
  try {
    payload = JSON.parse(Buffer.from(encoded, "base64url").toString("utf8")) as ApprovalGrantPayload;
  } catch {
    return {
      valid: false,
      expired: false,
      reason: "malformed_token",
      message: "Could not decode approval token payload",
    };
  }

  if (
    !payload ||
    payload.version !== "1.0" ||
    typeof payload.action !== "string" ||
    typeof payload.argumentsSha256 !== "string" ||
    typeof payload.approver !== "string" ||
    typeof payload.nonce !== "string" ||
    typeof payload.issuedAtMs !== "number" ||
    typeof payload.expiresAtMs !== "number"
  ) {
    return {
      valid: false,
      expired: false,
      reason: "malformed_token",
      message: "Approval token payload failed schema validation",
    };
  }

  if (payload.action !== expected.action) {
    return {
      valid: false,
      expired: false,
      reason: "action_mismatch",
      message: `Approval token bound to action "${payload.action}", not "${expected.action}"`,
      payload,
    };
  }

  const actualArgsHash = hashArguments(expected.arguments);
  if (payload.argumentsSha256 !== actualArgsHash) {
    return {
      valid: false,
      expired: false,
      reason: "arguments_mismatch",
      message: "Approval token arguments SHA-256 does not match requested arguments",
      payload,
    };
  }

  if (
    expected.allowedApprovers &&
    expected.allowedApprovers.length > 0 &&
    !expected.allowedApprovers.includes(payload.approver)
  ) {
    return {
      valid: false,
      expired: false,
      reason: "approver_not_allowed",
      message: `Approver "${payload.approver}" is not in allowedApprovers`,
      payload,
    };
  }

  const nowMs = expected.nowMs ?? Date.now();
  const skew = Math.max(0, expected.clockSkewMs ?? 0);
  if (payload.issuedAtMs - skew > nowMs) {
    return {
      valid: false,
      expired: false,
      reason: "not_yet_valid",
      message: "Approval token issuedAtMs is in the future",
      payload,
    };
  }
  if (nowMs - skew >= payload.expiresAtMs) {
    return {
      valid: false,
      expired: true,
      reason: "expired",
      message: "Approval token has expired",
      payload,
    };
  }

  return {
    valid: true,
    expired: false,
    message: "Approval token verified",
    payload,
  };
}

/**
 * Stateless evaluation of a high-impact action against HITL approval rules.
 */
export function evaluateApprovalRequest(
  request: ApprovalRequest,
  options: ApprovalGateOptions = {},
): ApprovalVerdict {
  const patterns = options.requireApprovalFor ?? [];
  const requiresApproval = patterns.some((p) => matchesWildcard(request.action, p));

  if (!requiresApproval && request.approvalToken === undefined) {
    return {
      ok: true,
      allowed: true,
      blocked: false,
      decision: "allow",
      action: request.action,
      requiresApproval: false,
      violations: [],
      summary: `Action "${request.action}" does not require HITL approval`,
    };
  }

  if (request.approvalToken === undefined) {
    return {
      ok: false,
      allowed: false,
      blocked: true,
      decision: "block",
      action: request.action,
      requiresApproval: true,
      violations: [
        {
          code: "HITL001",
          reason: "approval_required",
          message: `Action "${request.action}" requires an explicit signed HITL approval grant`,
        },
      ],
      summary: `HITL approval required for "${request.action}"`,
    };
  }

  const verification = verifyApprovalGrant(request.approvalToken, {
    action: request.action,
    arguments: request.arguments,
    secretKey: options.secretKey ?? "",
    allowedApprovers: options.allowedApprovers,
    nowMs: request.nowMs ?? options.nowMs,
    clockSkewMs: options.clockSkewMs,
  });

  if (!verification.valid || !verification.payload) {
    return {
      ok: false,
      allowed: false,
      blocked: true,
      decision: "block",
      action: request.action,
      requiresApproval,
      violations: [
        {
          code: "HITL002",
          reason: verification.reason,
          message: verification.message,
        },
      ],
      summary: verification.message,
    };
  }

  return {
    ok: true,
    allowed: true,
    blocked: false,
    decision: "allow",
    action: request.action,
    requiresApproval,
    approver: verification.payload.approver,
    nonce: verification.payload.nonce,
    expiresAtMs: verification.payload.expiresAtMs,
    violations: [],
    summary: `Action "${request.action}" approved by ${verification.payload.approver}`,
  };
}

/**
 * Enforce HITL approval statelessly and throw `ApprovalError` if blocked.
 */
export function enforceApproval(
  request: ApprovalRequest,
  options: ApprovalGateOptions = {},
): ApprovalVerdict {
  const verdict = evaluateApprovalRequest(request, options);
  if (verdict.blocked) {
    throw new ApprovalError(verdict);
  }
  return verdict;
}

/**
 * Stateful Human-in-the-Loop Approval Gate with single-use nonce replay protection (`HITL003`).
 */
export class ApprovalGate {
  private readonly consumedNonces = new Map<string, number>();

  constructor(private readonly options: ApprovalGateOptions = {}) {}

  public sign(input: ApprovalGrantInput): SignedApprovalGrant {
    return signApprovalGrant(input, this.options.secretKey ?? "");
  }

  public evaluate(
    request: ApprovalRequest,
    overrides: ApprovalGateOptions = {},
  ): ApprovalVerdict {
    const merged: ApprovalGateOptions = { ...this.options, ...overrides };
    const nowMs = request.nowMs ?? merged.nowMs ?? Date.now();
    const clockSkewMs = Math.max(0, merged.clockSkewMs ?? 0);
    this.pruneExpiredNonces(nowMs - clockSkewMs);

    const verdict = evaluateApprovalRequest(request, merged);
    if (!verdict.ok || !verdict.nonce) {
      return verdict;
    }

    const singleUse = merged.singleUse ?? true;
    if (singleUse && this.consumedNonces.has(verdict.nonce)) {
      return {
        ok: false,
        allowed: false,
        blocked: true,
        decision: "block",
        action: request.action,
        requiresApproval: verdict.requiresApproval,
        approver: verdict.approver,
        nonce: verdict.nonce,
        violations: [
          {
            code: "HITL003",
            reason: "nonce_replayed",
            message: `Approval nonce "${verdict.nonce}" has already been consumed (replay blocked)`,
          },
        ],
        summary: `Approval nonce "${verdict.nonce}" replay blocked`,
      };
    }

    if (singleUse && verdict.expiresAtMs !== undefined) {
      this.consumedNonces.set(verdict.nonce, verdict.expiresAtMs);
    }

    return verdict;
  }

  public getConsumedNonceCount(): number {
    return this.consumedNonces.size;
  }

  /**
   * Export active (non-expired) consumed nonces for external persistence across restarts.
   */
  public exportConsumedNonces(nowMs: number = this.options.nowMs ?? Date.now()): ConsumedNonceEntry[] {
    const clockSkewMs = Math.max(0, this.options.clockSkewMs ?? 0);
    this.pruneExpiredNonces(nowMs - clockSkewMs);
    return Array.from(this.consumedNonces.entries()).map(([nonce, expiresAtMs]) => ({
      nonce,
      expiresAtMs,
    }));
  }

  /**
   * Hydrate consumed nonces from external storage, ignoring already-expired or malformed entries.
   */
  public importConsumedNonces(
    entries: readonly ConsumedNonceEntry[],
    nowMs: number = this.options.nowMs ?? Date.now(),
  ): number {
    const clockSkewMs = Math.max(0, this.options.clockSkewMs ?? 0);
    const cutoff = nowMs - clockSkewMs;
    let imported = 0;

    for (const entry of entries) {
      if (
        !entry ||
        typeof entry.nonce !== "string" ||
        entry.nonce.trim().length === 0 ||
        typeof entry.expiresAtMs !== "number" ||
        !Number.isFinite(entry.expiresAtMs) ||
        entry.expiresAtMs <= cutoff
      ) {
        continue;
      }
      const existing = this.consumedNonces.get(entry.nonce) ?? -Infinity;
      this.consumedNonces.set(entry.nonce, Math.max(existing, entry.expiresAtMs));
      imported++;
    }

    return imported;
  }

  public enforce(
    request: ApprovalRequest,
    overrides: ApprovalGateOptions = {},
  ): ApprovalVerdict {
    const verdict = this.evaluate(request, overrides);
    if (verdict.blocked) {
      throw new ApprovalError(verdict);
    }
    return verdict;
  }

  private pruneExpiredNonces(nowMs: number): void {
    for (const [nonce, expiresAt] of this.consumedNonces.entries()) {
      if (expiresAt <= nowMs) {
        this.consumedNonces.delete(nonce);
      }
    }
  }
}
