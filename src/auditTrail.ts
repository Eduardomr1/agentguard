import crypto from "node:crypto";
import { audit } from "./engine.js";
import { canonicalizeJson } from "./manifestPinning.js";
import { redactText } from "./redact.js";
import { SEVERITY_ORDER } from "./types.js";
import type { Finding, Severity } from "./types.js";

/**
 * Genesis `prevHash` constant (64 zero hex characters) used for sequence 0 of an audit trail.
 */
export const AUDIT_TRAIL_GENESIS_HASH = "0".repeat(64);

/**
 * Built-in and extensible audit trail event categories for AI agent compliance logging.
 */
export type AuditTrailEventType =
  | "prompt_audit"
  | "output_audit"
  | "tool_call"
  | "memory_write"
  | "shell_exec"
  | "patch_audit"
  | "delegation"
  | "approval"
  | "boundary_check"
  | (string & {});

/**
 * Policy decision recorded for an audit trail event.
 */
export type AuditTrailVerdict = "allow" | "warn" | "block";

/**
 * Rule identifiers for AgentGuard's Tamper-Evident Audit Trail verification (`TRL001`–`TRL004`):
 *
 * - `TRL001` (critical): Payload tampering (`entryHash` mismatch against recomputed SHA-256) or malformed entry
 * - `TRL002` (critical): Chain linkage break (`prevHash` mismatch or invalid genesis) or non-consecutive sequence gap
 * - `TRL003` (critical): Missing or invalid HMAC-SHA256 cryptographic seal (`timingSafeEqual`)
 * - `TRL004` (high): Non-monotonic timestamp rollback or unredacted secret/PII leaked into persisted entry
 */
export type AuditTrailRuleCode = "TRL001" | "TRL002" | "TRL003" | "TRL004";

/**
 * Specific machine-readable failure reason attached to an {@link AuditTrailViolation}.
 */
export type AuditTrailViolationReason =
  | "hash_mismatch"
  | "malformed_entry"
  | "sequence_gap"
  | "broken_chain"
  | "invalid_genesis"
  | "missing_signature"
  | "missing_secret_key"
  | "invalid_signature"
  | "timestamp_rollback"
  | "leaked_secret";

/**
 * Single integrity or compliance finding emitted by {@link verifyAuditTrail}.
 */
export interface AuditTrailViolation {
  readonly code: AuditTrailRuleCode;
  readonly severity: Severity;
  readonly seq: number;
  readonly index: number;
  readonly reason: AuditTrailViolationReason;
  readonly message: string;
}

/**
 * Options controlling forensic verification in {@link verifyAuditTrail}.
 */
export interface AuditTrailVerificationOptions {
  /** HMAC-SHA256 secret key used to verify `hmac` seals (`TRL003`). */
  readonly secretKey?: string;
  /** Require every entry to carry a valid HMAC-SHA256 seal (`TRL003`). Default: `false`. */
  readonly requireSignature?: boolean;
  /** Require non-decreasing timestamps (`timestampMs >= prev.timestampMs`, `TRL004`). Default: `true`. */
  readonly enforceMonotonicTimestamps?: boolean;
  /** Scan persisted `summary` and `metadata` strings for unredacted secrets/PII (`TRL004`). Default: `true`. */
  readonly scanForLeakedSecrets?: boolean;
  /** Expected genesis `prevHash` on seq 0. Default: 64 zeros (`AUDIT_TRAIL_GENESIS_HASH`). */
  readonly expectedGenesisHash?: string;
}

/**
 * Forensic verification report returned by {@link verifyAuditTrail}.
 */
export interface AuditTrailVerificationResult {
  readonly ok: boolean;
  readonly valid: boolean;
  readonly totalEntries: number;
  readonly verifiedEntries: number;
  readonly firstBrokenSeq: number | null;
  readonly headHash: string;
  readonly violations: readonly AuditTrailViolation[];
  readonly summary: string;
}

/**
 * Filter criteria accepted by {@link queryAuditTrail}.
 */
export interface AuditTrailQueryFilter {
  readonly eventType?: AuditTrailEventType | readonly AuditTrailEventType[];
  readonly verdict?: AuditTrailVerdict | readonly AuditTrailVerdict[];
  readonly actor?: string;
  readonly sessionId?: string;
  readonly ruleCode?: string;
  readonly fromMs?: number;
  readonly toMs?: number;
  readonly limit?: number;
}

/**
 * Frequency count for a single rule code in {@link AuditTrailSummary.topRuleCodes}.
 */
export interface AuditTrailRuleCount {
  readonly ruleCode: string;
  readonly count: number;
}

/**
 * Compliance analytics overview returned by {@link summarizeAuditTrail}.
 */
export interface AuditTrailSummary {
  readonly totalEntries: number;
  readonly byVerdict: Readonly<Record<AuditTrailVerdict, number>>;
  readonly byEventType: Readonly<Record<string, number>>;
  readonly byRuleCode: Readonly<Record<string, number>>;
  readonly topRuleCodes: readonly AuditTrailRuleCount[];
  readonly blockRate: number;
  readonly firstTimestampMs: number | null;
  readonly lastTimestampMs: number | null;
  readonly durationMs: number;
  readonly uniqueActors: readonly string[];
  readonly uniqueSessions: readonly string[];
  readonly headHash: string;
}

/**
 * Input payload accepted when appending a new event to an {@link AuditTrail}.
 */
export interface AuditTrailEntryInput {
  readonly eventType: AuditTrailEventType;
  readonly verdict: AuditTrailVerdict;
  readonly actor?: string;
  readonly sessionId?: string;
  readonly ruleCodes?: readonly string[];
  readonly summary?: string;
  readonly metadata?: Readonly<Record<string, unknown>>;
  readonly timestampMs?: number;
}

/**
 * Unsigned audit trail entry fields hashed with SHA-256 over canonical JSON.
 */
export interface UnsignedAuditTrailEntry {
  readonly seq: number;
  readonly timestampMs: number;
  readonly eventType: AuditTrailEventType;
  readonly verdict: AuditTrailVerdict;
  readonly actor?: string;
  readonly sessionId?: string;
  readonly ruleCodes: readonly string[];
  readonly summary?: string;
  readonly metadata: Readonly<Record<string, unknown>>;
  readonly prevHash: string;
}

/**
 * Persisted, cryptographically hash-chained (and optionally HMAC-SHA256 sealed) audit trail entry.
 */
export interface AuditTrailEntry extends UnsignedAuditTrailEntry {
  readonly entryHash: string;
  readonly hmac?: string;
}

/**
 * Configuration options for {@link AuditTrail}.
 */
export interface AuditTrailOptions {
  /** Optional HMAC-SHA256 signing key. When provided, each entry receives an `hmac` seal over `entryHash`. */
  readonly secretKey?: string;
  /** Automatically redact secrets and PII in `summary` and `metadata` before hashing. Default: `true`. */
  readonly redactSecrets?: boolean;
  /** Optional default actor identifier applied when omitted on append. */
  readonly defaultActor?: string;
  /** Optional default session identifier applied when omitted on append. */
  readonly defaultSessionId?: string;
  /** Optional custom genesis `prevHash` for seq 0. Default: 64 zeros (`AUDIT_TRAIL_GENESIS_HASH`). */
  readonly genesisHash?: string;
  /** Optional clock callback returning epoch milliseconds (defaults to `Date.now`). */
  readonly clock?: () => number;
}

/**
 * Result returned by {@link AuditTrail.append}, including the persisted entry and redaction tally.
 */
export interface AuditTrailAppendResult {
  readonly entry: AuditTrailEntry;
  readonly redactedCount: number;
}

/**
 * Result returned by {@link redactTrailString} and {@link redactTrailValue}.
 */
export interface TrailRedactionResult<T> {
  readonly value: T;
  readonly redactedCount: number;
}

const MAX_REDACTION_DEPTH = 16;

function countMergedSensitiveSpans(findings: readonly Finding[]): number {
  const spans = findings
    .filter((f) => f.category === "secret" || f.category === "pii")
    .sort(
      (a, b) =>
        a.start - b.start ||
        b.end - a.end ||
        SEVERITY_ORDER[b.severity] - SEVERITY_ORDER[a.severity],
    );

  let pos = 0;
  let count = 0;
  for (const f of spans) {
    if (f.start < pos) continue;
    count++;
    pos = f.end;
  }
  return count;
}

/**
 * Masks detected secrets and PII inside a string using AgentGuard's output auditor and `redactText`,
 * returning both the redacted text and the exact count of replaced sensitive spans.
 */
export function redactTrailString(text: string): TrailRedactionResult<string> {
  if (!text) {
    return { value: text, redactedCount: 0 };
  }
  const result = audit(text, { target: "output" });
  const sensitiveFindings = result.findings.filter(
    (f) => f.category === "secret" || f.category === "pii",
  );
  if (sensitiveFindings.length === 0) {
    return { value: text, redactedCount: 0 };
  }
  const redactedCount = countMergedSensitiveSpans(sensitiveFindings);
  const redacted = redactText(text, sensitiveFindings);
  return { value: redacted, redactedCount };
}

function redactTrailValueInternal(
  value: unknown,
  depth: number,
  seen: WeakSet<object>,
): TrailRedactionResult<unknown> {
  if (depth > MAX_REDACTION_DEPTH) {
    return { value: "[TRUNCATED]", redactedCount: 0 };
  }
  if (typeof value === "string") {
    return redactTrailString(value);
  }
  if (value === null || value === undefined || typeof value !== "object") {
    return { value, redactedCount: 0 };
  }
  if (value instanceof Date) {
    return { value: value.toISOString(), redactedCount: 0 };
  }
  if (seen.has(value)) {
    return { value: "[Circular]", redactedCount: 0 };
  }

  seen.add(value);
  let totalRedacted = 0;

  if (Array.isArray(value)) {
    const cloned = value.map((item) => {
      const res = redactTrailValueInternal(item, depth + 1, seen);
      totalRedacted += res.redactedCount;
      return res.value;
    });
    seen.delete(value);
    return { value: cloned, redactedCount: totalRedacted };
  }

  const out: Record<string, unknown> = {};
  for (const [key, prop] of Object.entries(value as Record<string, unknown>)) {
    if (prop === undefined) continue;
    const res = redactTrailValueInternal(prop, depth + 1, seen);
    totalRedacted += res.redactedCount;
    out[key] = res.value;
  }
  seen.delete(value);
  return { value: out, redactedCount: totalRedacted };
}

/**
 * Recursively walks string values inside an arbitrary JSON-compatible structure,
 * masking raw secrets and PII while preserving non-string primitives and safely handling cycles.
 */
export function redactTrailValue<T>(value: T): TrailRedactionResult<T> {
  const res = redactTrailValueInternal(value, 0, new WeakSet<object>());
  return { value: res.value as T, redactedCount: res.redactedCount };
}

function clonePlainValueInternal(
  value: unknown,
  depth: number,
  seen: WeakSet<object>,
): unknown {
  if (depth > MAX_REDACTION_DEPTH) return "[TRUNCATED]";
  if (value === null || value === undefined || typeof value !== "object") {
    return value;
  }
  if (value instanceof Date) {
    return value.toISOString();
  }
  if (seen.has(value)) {
    return "[Circular]";
  }
  seen.add(value);
  if (Array.isArray(value)) {
    const out = value.map((item) => clonePlainValueInternal(item, depth + 1, seen));
    seen.delete(value);
    return out;
  }
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
    if (v === undefined) continue;
    out[k] = clonePlainValueInternal(v, depth + 1, seen);
  }
  seen.delete(value);
  return out;
}

/**
 * Computes the deterministic SHA-256 hex digest over `canonicalizeJson` of all fields on an
 * audit trail entry except `entryHash` and `hmac`.
 */
export function computeAuditTrailEntryHash(
  entry: UnsignedAuditTrailEntry | AuditTrailEntry | Readonly<Record<string, unknown>>,
): string {
  const record = entry as Record<string, unknown>;
  const payload: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(record)) {
    if (key === "entryHash" || key === "hmac" || value === undefined) {
      continue;
    }
    payload[key] = value;
  }
  return crypto
    .createHash("sha256")
    .update(canonicalizeJson(payload), "utf8")
    .digest("hex");
}

/**
 * Computes an HMAC-SHA256 hex seal over an audit trail entry's `entryHash`.
 */
export function computeAuditTrailHmac(entryHash: string, secretKey: string): string {
  if (!secretKey || !secretKey.trim()) {
    throw new Error("computeAuditTrailHmac requires a non-empty secretKey");
  }
  return crypto
    .createHmac("sha256", secretKey)
    .update(entryHash, "utf8")
    .digest("hex");
}

/**
 * Serializes audit trail entries into newline-delimited JSON (JSONL) suitable for append-only logs.
 */
export function serializeAuditTrailJsonl(entries: readonly AuditTrailEntry[]): string {
  return entries.map((entry) => JSON.stringify(entry)).join("\n");
}

/**
 * Parses either a newline-delimited JSONL string or a JSON array string into audit trail entries.
 */
export function parseAuditTrailJsonl(jsonl: string): AuditTrailEntry[] {
  const trimmed = jsonl.trim();
  if (!trimmed) {
    return [];
  }

  if (trimmed.startsWith("[")) {
    let parsed: unknown;
    try {
      parsed = JSON.parse(trimmed);
    } catch (err) {
      throw new Error(`Invalid JSON array: ${(err as Error).message}`);
    }
    if (!Array.isArray(parsed)) {
      throw new Error("Expected JSON array of audit trail entries");
    }
    return parsed as AuditTrailEntry[];
  }

  const lines = trimmed.split(/\r?\n/).filter((line) => line.trim().length > 0);
  return lines.map((line, idx) => {
    try {
      return JSON.parse(line) as AuditTrailEntry;
    } catch (err) {
      throw new Error(`Invalid JSONL at line ${idx + 1}: ${(err as Error).message}`);
    }
  });
}

/**
 * Cryptographically hash-chained, tamper-evident, secret-redacted audit trail logger
 * for AI agent compliance (SOC2 / EU AI Act / OWASP Agentic Logging).
 */
export class AuditTrail {
  public readonly genesisHash: string;
  private readonly items: AuditTrailEntry[] = [];
  private readonly secretKey: string;
  private readonly redactSecrets: boolean;
  private readonly defaultActor?: string;
  private readonly defaultSessionId?: string;
  private readonly clock: () => number;

  constructor(options: AuditTrailOptions = {}) {
    this.genesisHash = options.genesisHash ?? AUDIT_TRAIL_GENESIS_HASH;
    this.secretKey = options.secretKey?.trim() ?? "";
    this.redactSecrets = options.redactSecrets ?? true;
    this.defaultActor = options.defaultActor?.trim() || undefined;
    this.defaultSessionId = options.defaultSessionId?.trim() || undefined;
    this.clock = options.clock ?? (() => Date.now());
  }

  /** Number of entries currently recorded in this audit trail. */
  public get length(): number {
    return this.items.length;
  }

  /** SHA-256 `entryHash` of the most recent entry, or `genesisHash` when empty. */
  public get headHash(): string {
    return this.items.length > 0
      ? this.items[this.items.length - 1]!.entryHash
      : this.genesisHash;
  }

  /** Returns a shallow readonly snapshot of all recorded entries in sequence order. */
  public entries(): readonly AuditTrailEntry[] {
    return this.items.slice();
  }

  /**
   * Appends a new event to the hash chain, optionally redacting raw secrets/PII from
   * `summary` and `metadata` before computing its SHA-256 `entryHash` and optional HMAC seal.
   */
  public append(input: AuditTrailEntryInput): AuditTrailAppendResult {
    const seq = this.items.length;
    const prevHash = this.headHash;
    const timestampMs = input.timestampMs ?? this.clock();

    let redactedCount = 0;

    let summary = input.summary;
    if (summary !== undefined && this.redactSecrets) {
      const redactedSummary = redactTrailString(summary);
      summary = redactedSummary.value;
      redactedCount += redactedSummary.redactedCount;
    }

    const rawMetadata = input.metadata ?? {};
    let metadata: Readonly<Record<string, unknown>>;
    if (this.redactSecrets) {
      const redactedMeta = redactTrailValue(rawMetadata);
      metadata = redactedMeta.value;
      redactedCount += redactedMeta.redactedCount;
    } else {
      metadata = clonePlainValueInternal(rawMetadata, 0, new WeakSet<object>()) as Readonly<
        Record<string, unknown>
      >;
    }

    const actor = input.actor !== undefined ? input.actor : this.defaultActor;
    const sessionId = input.sessionId !== undefined ? input.sessionId : this.defaultSessionId;
    const ruleCodes = Array.from(new Set(input.ruleCodes ?? []));

    const unsigned: UnsignedAuditTrailEntry = {
      seq,
      timestampMs,
      eventType: input.eventType,
      verdict: input.verdict,
      ...(actor !== undefined ? { actor } : {}),
      ...(sessionId !== undefined ? { sessionId } : {}),
      ruleCodes,
      ...(summary !== undefined ? { summary } : {}),
      metadata,
      prevHash,
    };

    const entryHash = computeAuditTrailEntryHash(unsigned);
    const entry: AuditTrailEntry = this.secretKey
      ? { ...unsigned, entryHash, hmac: computeAuditTrailHmac(entryHash, this.secretKey) }
      : { ...unsigned, entryHash };

    this.items.push(entry);
    return { entry, redactedCount };
  }

  /** Serializes all recorded entries as newline-delimited JSON (JSONL). */
  public toJsonl(): string {
    return serializeAuditTrailJsonl(this.items);
  }

  /** Verifies this trail's cryptographic chain, HMAC seals, timestamps, and secret hygiene. */
  public verify(options: AuditTrailVerificationOptions = {}): AuditTrailVerificationResult {
    return verifyAuditTrail(this.items, {
      secretKey: options.secretKey ?? (this.secretKey || undefined),
      requireSignature: options.requireSignature ?? Boolean(this.secretKey),
      enforceMonotonicTimestamps: options.enforceMonotonicTimestamps,
      scanForLeakedSecrets: options.scanForLeakedSecrets,
      expectedGenesisHash: options.expectedGenesisHash ?? this.genesisHash,
    });
  }

  /** Filters recorded trail entries using {@link queryAuditTrail}. */
  public query(filter: AuditTrailQueryFilter = {}): AuditTrailEntry[] {
    return queryAuditTrail(this.items, filter);
  }

  /** Computes compliance analytics over recorded trail entries using {@link summarizeAuditTrail}. */
  public summarize(): AuditTrailSummary {
    return summarizeAuditTrail(this.items);
  }

  /** Rehydrates an {@link AuditTrail} from JSONL or a JSON array string without mutating hashes. */
  public static fromJsonl(jsonl: string, options: AuditTrailOptions = {}): AuditTrail {
    const trail = new AuditTrail(options);
    const parsed = parseAuditTrailJsonl(jsonl);
    trail.hydrateEntries(parsed);
    return trail;
  }

  /** @internal Hydrates pre-existing entries without recomputing chain hashes. */
  protected hydrateEntries(entries: readonly AuditTrailEntry[]): void {
    this.items.push(...entries);
  }
}

/** Alias for {@link AuditTrail} highlighting tamper-evident cryptographic logging. */
export const TamperEvidentAuditTrail = AuditTrail;
export type TamperEvidentAuditTrail = AuditTrail;

function timingSafeHexEquals(aHex: string, bHex: string): boolean {
  if (!/^[0-9a-f]{64}$/i.test(aHex) || !/^[0-9a-f]{64}$/i.test(bHex)) {
    return false;
  }
  const a = Buffer.from(aHex.toLowerCase(), "hex");
  const b = Buffer.from(bHex.toLowerCase(), "hex");
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function isValidAuditTrailEntryShape(candidate: unknown): candidate is AuditTrailEntry {
  if (!isPlainObject(candidate)) {
    return false;
  }
  return (
    typeof candidate.seq === "number" &&
    Number.isInteger(candidate.seq) &&
    candidate.seq >= 0 &&
    typeof candidate.timestampMs === "number" &&
    Number.isFinite(candidate.timestampMs) &&
    typeof candidate.eventType === "string" &&
    candidate.eventType.length > 0 &&
    (candidate.verdict === "allow" ||
      candidate.verdict === "warn" ||
      candidate.verdict === "block") &&
    (candidate.actor === undefined || typeof candidate.actor === "string") &&
    (candidate.sessionId === undefined || typeof candidate.sessionId === "string") &&
    Array.isArray(candidate.ruleCodes) &&
    candidate.ruleCodes.every((c) => typeof c === "string") &&
    (candidate.summary === undefined || typeof candidate.summary === "string") &&
    (candidate.metadata === undefined || isPlainObject(candidate.metadata)) &&
    typeof candidate.prevHash === "string" &&
    typeof candidate.entryHash === "string" &&
    (candidate.hmac === undefined || typeof candidate.hmac === "string")
  );
}

function collectLabeledStrings(
  value: unknown,
  fieldPath: string,
  out: Array<{ fieldPath: string; text: string }>,
  depth = 0,
): void {
  if (depth > MAX_REDACTION_DEPTH) return;
  if (typeof value === "string") {
    if (value.length > 0) {
      out.push({ fieldPath, text: value });
    }
    return;
  }
  if (Array.isArray(value)) {
    for (let idx = 0; idx < value.length; idx++) {
      collectLabeledStrings(value[idx], `${fieldPath}[${idx}]`, out, depth + 1);
    }
    return;
  }
  if (isPlainObject(value)) {
    for (const [k, v] of Object.entries(value)) {
      collectLabeledStrings(v, `${fieldPath}.${k}`, out, depth + 1);
    }
  }
}

/**
 * Forensically verifies a sequence of audit trail entries for:
 * - `TRL001` (critical): SHA-256 payload tampering or malformed entry schema
 * - `TRL002` (critical): Broken `prevHash` chain linkage, bad genesis hash, or sequence gap
 * - `TRL003` (critical): Missing or invalid HMAC-SHA256 seal (verified with `crypto.timingSafeEqual`)
 * - `TRL004` (high): Non-monotonic timestamp rollback or unredacted secret/PII leakage
 */
export function verifyAuditTrail(
  entries: readonly unknown[],
  options: AuditTrailVerificationOptions = {},
): AuditTrailVerificationResult {
  const expectedGenesis = options.expectedGenesisHash ?? AUDIT_TRAIL_GENESIS_HASH;
  const requireSignature = options.requireSignature ?? false;
  const enforceMonotonicTimestamps = options.enforceMonotonicTimestamps ?? true;
  const scanForLeakedSecrets = options.scanForLeakedSecrets ?? true;
  const secretKey = options.secretKey?.trim() || "";

  const violations: AuditTrailViolation[] = [];
  let expectedPrevHash = expectedGenesis;
  let prevTimestampMs: number | null = null;
  let verifiedEntries = 0;
  let firstBrokenSeq: number | null = null;
  let lastValidHash = expectedGenesis;

  for (let i = 0; i < entries.length; i++) {
    const raw = entries[i];
    if (!isValidAuditTrailEntryShape(raw)) {
      if (firstBrokenSeq === null) {
        firstBrokenSeq = i;
      }
      violations.push({
        code: "TRL001",
        severity: "critical",
        seq: i,
        index: i,
        reason: "malformed_entry",
        message: `Audit trail entry at index ${i} failed structural schema validation`,
      });
      expectedPrevHash =
        isPlainObject(raw) && typeof raw.entryHash === "string" ? raw.entryHash : "";
      continue;
    }

    let entryValid = true;
    const recordFailure = (): void => {
      entryValid = false;
      if (firstBrokenSeq === null) {
        firstBrokenSeq = i;
      }
    };

    // TRL002: Strictly consecutive 0-based sequence numbers
    if (raw.seq !== i) {
      recordFailure();
      violations.push({
        code: "TRL002",
        severity: "critical",
        seq: raw.seq,
        index: i,
        reason: "sequence_gap",
        message: `Audit trail entry at index ${i} has non-consecutive seq=${raw.seq} (expected ${i})`,
      });
    }

    // TRL002: Genesis hash or prior entryHash linkage
    if (raw.prevHash !== expectedPrevHash) {
      recordFailure();
      const isGenesis = i === 0;
      violations.push({
        code: "TRL002",
        severity: "critical",
        seq: raw.seq,
        index: i,
        reason: isGenesis ? "invalid_genesis" : "broken_chain",
        message: isGenesis
          ? `Audit trail genesis entry seq=${raw.seq} prevHash does not match expected genesis hash`
          : `Audit trail entry seq=${raw.seq} prevHash does not match previous entryHash`,
      });
    }

    // TRL001: Recomputed SHA-256 over canonicalized payload (all fields except entryHash & hmac)
    const expectedHash = computeAuditTrailEntryHash(raw);
    if (!timingSafeHexEquals(raw.entryHash, expectedHash)) {
      recordFailure();
      violations.push({
        code: "TRL001",
        severity: "critical",
        seq: raw.seq,
        index: i,
        reason: "hash_mismatch",
        message: `Audit trail entry seq=${raw.seq} SHA-256 entryHash mismatch (payload tampered)`,
      });
    }

    // TRL003: HMAC-SHA256 seal verification using constant-time comparison
    const hasHmac = typeof raw.hmac === "string" && raw.hmac.length > 0;
    if (requireSignature && !hasHmac) {
      recordFailure();
      violations.push({
        code: "TRL003",
        severity: "critical",
        seq: raw.seq,
        index: i,
        reason: "missing_signature",
        message: `Audit trail entry seq=${raw.seq} is missing required HMAC-SHA256 seal`,
      });
    } else if (hasHmac) {
      if (!secretKey) {
        recordFailure();
        violations.push({
          code: "TRL003",
          severity: "critical",
          seq: raw.seq,
          index: i,
          reason: "missing_secret_key",
          message: `Audit trail entry seq=${raw.seq} carries an HMAC seal but no secretKey was supplied`,
        });
      } else {
        const expectedHmac = computeAuditTrailHmac(raw.entryHash, secretKey);
        if (!timingSafeHexEquals(raw.hmac!, expectedHmac)) {
          recordFailure();
          violations.push({
            code: "TRL003",
            severity: "critical",
            seq: raw.seq,
            index: i,
            reason: "invalid_signature",
            message: `Audit trail entry seq=${raw.seq} failed HMAC-SHA256 seal verification`,
          });
        }
      }
    }

    // TRL004: Monotonic timestamp check
    if (enforceMonotonicTimestamps && prevTimestampMs !== null && raw.timestampMs < prevTimestampMs) {
      recordFailure();
      violations.push({
        code: "TRL004",
        severity: "high",
        seq: raw.seq,
        index: i,
        reason: "timestamp_rollback",
        message: `Audit trail entry seq=${raw.seq} timestamp rollback detected (${raw.timestampMs} < previous ${prevTimestampMs})`,
      });
    }

    // TRL004: Unredacted secret/PII leakage scan
    if (scanForLeakedSecrets) {
      const labeled: Array<{ fieldPath: string; text: string }> = [];
      if (typeof raw.summary === "string" && raw.summary.length > 0) {
        labeled.push({ fieldPath: "summary", text: raw.summary });
      }
      if (raw.metadata !== undefined) {
        collectLabeledStrings(raw.metadata, "metadata", labeled);
      }
      for (const { fieldPath, text } of labeled) {
        const scan = audit(text, { target: "output" });
        const sensitive = scan.findings.filter(
          (f) => f.category === "secret" || f.category === "pii",
        );
        if (sensitive.length > 0) {
          recordFailure();
          const first = sensitive[0]!;
          violations.push({
            code: "TRL004",
            severity: "high",
            seq: raw.seq,
            index: i,
            reason: "leaked_secret",
            message: `Audit trail entry seq=${raw.seq} leaked unredacted ${first.category} (${first.ruleId}) in ${fieldPath}: ${first.match}`,
          });
        }
      }
    }

    if (entryValid) {
      verifiedEntries++;
    }
    prevTimestampMs = raw.timestampMs;
    expectedPrevHash = raw.entryHash;
    lastValidHash = raw.entryHash;
  }

  const ok = violations.length === 0;
  const summary =
    entries.length === 0
      ? "Verified 0 audit trail entries (empty trail)"
      : ok
        ? `Verified ${entries.length} audit trail entr${entries.length === 1 ? "y" : "ies"} with intact SHA-256 chain (head ${lastValidHash.slice(0, 12)})`
        : `Audit trail verification FAILED at seq=${firstBrokenSeq} with ${violations.length} violation(s): ${violations[0]!.code} — ${violations[0]!.message}`;

  return {
    ok,
    valid: ok,
    totalEntries: entries.length,
    verifiedEntries,
    firstBrokenSeq,
    headHash: lastValidHash,
    violations,
    summary,
  };
}

/**
 * Filters audit trail entries by eventType, verdict, actor, sessionId, ruleCode, timestamp window, and limit.
 */
export function queryAuditTrail(
  entries: readonly AuditTrailEntry[],
  filter: AuditTrailQueryFilter = {},
): AuditTrailEntry[] {
  const eventTypes =
    filter.eventType === undefined
      ? null
      : new Set(Array.isArray(filter.eventType) ? filter.eventType : [filter.eventType]);
  const verdicts =
    filter.verdict === undefined
      ? null
      : new Set(Array.isArray(filter.verdict) ? filter.verdict : [filter.verdict]);

  const matched: AuditTrailEntry[] = [];
  const limit = filter.limit !== undefined ? Math.max(0, Math.floor(filter.limit)) : undefined;

  for (const entry of entries) {
    if (limit !== undefined && matched.length >= limit) {
      break;
    }
    if (eventTypes !== null && !eventTypes.has(entry.eventType)) continue;
    if (verdicts !== null && !verdicts.has(entry.verdict)) continue;
    if (filter.actor !== undefined && entry.actor !== filter.actor) continue;
    if (filter.sessionId !== undefined && entry.sessionId !== filter.sessionId) continue;
    if (filter.ruleCode !== undefined && !entry.ruleCodes.includes(filter.ruleCode)) continue;
    if (filter.fromMs !== undefined && entry.timestampMs < filter.fromMs) continue;
    if (filter.toMs !== undefined && entry.timestampMs > filter.toMs) continue;
    matched.push(entry);
  }

  return matched;
}

/**
 * Computes compliance summary statistics across audit trail entries, including counts by verdict
 * and eventType, ranked top rule codes, block rate, unique actors/sessions, and time span.
 */
export function summarizeAuditTrail(entries: readonly unknown[]): AuditTrailSummary {
  const byVerdict: Record<AuditTrailVerdict, number> = {
    allow: 0,
    warn: 0,
    block: 0,
  };
  const byEventType: Record<string, number> = {};
  const byRuleCode: Record<string, number> = {};
  const actors = new Set<string>();
  const sessions = new Set<string>();
  let firstTimestampMs: number | null = null;
  let lastTimestampMs: number | null = null;
  let validCount = 0;
  let headHash = AUDIT_TRAIL_GENESIS_HASH;

  for (const raw of entries) {
    if (!isValidAuditTrailEntryShape(raw)) continue;
    validCount++;
    byVerdict[raw.verdict]++;
    byEventType[raw.eventType] = (byEventType[raw.eventType] ?? 0) + 1;

    for (const code of raw.ruleCodes) {
      byRuleCode[code] = (byRuleCode[code] ?? 0) + 1;
    }

    if (raw.actor) actors.add(raw.actor);
    if (raw.sessionId) sessions.add(raw.sessionId);

    if (firstTimestampMs === null || raw.timestampMs < firstTimestampMs) {
      firstTimestampMs = raw.timestampMs;
    }
    if (lastTimestampMs === null || raw.timestampMs > lastTimestampMs) {
      lastTimestampMs = raw.timestampMs;
    }
    headHash = raw.entryHash;
  }

  const topRuleCodes: AuditTrailRuleCount[] = Object.entries(byRuleCode)
    .map(([ruleCode, count]) => ({ ruleCode, count }))
    .sort((a, b) => b.count - a.count || a.ruleCode.localeCompare(b.ruleCode));

  const blockRate = validCount > 0 ? byVerdict.block / validCount : 0;
  const durationMs =
    firstTimestampMs !== null && lastTimestampMs !== null
      ? Math.max(0, lastTimestampMs - firstTimestampMs)
      : 0;

  return {
    totalEntries: entries.length,
    byVerdict,
    byEventType,
    byRuleCode,
    topRuleCodes,
    blockRate,
    firstTimestampMs,
    lastTimestampMs,
    durationMs,
    uniqueActors: [...actors],
    uniqueSessions: [...sessions],
    headHash,
  };
}
