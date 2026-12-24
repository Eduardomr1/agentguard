import crypto from "node:crypto";
import { audit } from "./engine.js";
import { canonicalizeJson } from "./manifestPinning.js";
import { redactText } from "./redact.js";
import { SEVERITY_ORDER } from "./types.js";
import type { Finding } from "./types.js";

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
