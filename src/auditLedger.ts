import crypto from "node:crypto";
import { audit } from "./engine.js";
import { canonicalizeJson } from "./manifestPinning.js";
import { redactText } from "./redact.js";
import type { AuditResult, Severity, Target } from "./types.js";

/**
 * Rule identifiers for AgentGuard's Tamper-Evident Cryptographic Security Audit Ledger (`LED001`–`LED004`):
 *
 * - `LED001`: Entry SHA-256 hash mismatch (payload modified after recording)
 * - `LED002`: Broken `prevHash` chain link or non-monotonic sequence index (deleted, spliced, or reordered entry)
 * - `LED003`: Missing or invalid HMAC-SHA256 attestation signature
 * - `LED004`: Malformed entry schema or raw secret/PII leakage detected in persisted ledger content
 */
export type LedgerRuleCode = "LED001" | "LED002" | "LED003" | "LED004";

export type LedgerEventKind =
  | "prompt_audit"
  | "output_audit"
  | "tool_call"
  | "shell_command"
  | "code_patch"
  | "egress"
  | "delegation"
  | "memory"
  | "approval"
  | "custom";

export type LedgerDecision = "allow" | "warn" | "block";

export const LEDGER_GENESIS_HASH = "0".repeat(64);

export interface AuditLedgerEntryInput {
  readonly kind: LedgerEventKind;
  readonly decision: LedgerDecision;
  readonly actor?: string;
  readonly target?: string;
  readonly ruleCodes?: readonly string[];
  readonly severity?: Severity | null;
  readonly summary: string;
  readonly metadata?: Readonly<Record<string, unknown>>;
  readonly timestampMs?: number;
}

export interface UnsignedAuditLedgerEntry {
  readonly version: "1.0";
  readonly seq: number;
  readonly timestampMs: number;
  readonly kind: LedgerEventKind;
  readonly decision: LedgerDecision;
  readonly actor: string;
  readonly target: string;
  readonly ruleCodes: readonly string[];
  readonly severity: Severity | null;
  readonly summary: string;
  readonly metadata: Readonly<Record<string, unknown>>;
  readonly prevHash: string;
}

export interface AuditLedgerEntry extends UnsignedAuditLedgerEntry {
  readonly entryHash: string;
  readonly hmac?: string;
}

export interface AuditLedgerOptions {
  /** Optional HMAC-SHA256 signing secret key for cryptographic attestation. */
  readonly secretKey?: string;
  /** Default actor identifier when omitted on append. Default: `"agent"`. */
  readonly defaultActor?: string;
  /** Automatically redact secrets and PII from summary and metadata before hashing. Default: `true`. */
  readonly autoRedact?: boolean;
  /** Maximum in-memory entries retained before ignoring older cap checks (0 = unlimited). Default: 0. */
  readonly maxEntries?: number;
}

export interface LedgerVerificationOptions {
  /** Secret key used to verify HMAC-SHA256 signatures when present or required. */
  readonly secretKey?: string;
  /** Require every entry to carry a valid HMAC-SHA256 signature (`LED003`). Default: `false`. */
  readonly requireHmac?: boolean;
  /** Scan persisted summaries and metadata for raw leaked secrets/PII (`LED004`). Default: `true`. */
  readonly checkLeaks?: boolean;
  /** Expected genesis `prevHash` for seq 0. Default: 64 zeros. */
  readonly expectedGenesisHash?: string;
}

export interface LedgerViolation {
  readonly code: LedgerRuleCode;
  readonly severity: Severity;
  readonly seq: number | null;
  readonly index: number;
  readonly message: string;
  readonly reason:
    | "hash_mismatch"
    | "broken_chain"
    | "invalid_sequence"
    | "missing_hmac"
    | "invalid_hmac"
    | "missing_secret_key"
    | "malformed_entry"
    | "raw_secret_leak";
}

export interface LedgerVerificationResult {
  readonly ok: boolean;
  readonly valid: boolean;
  readonly totalEntries: number;
  readonly verifiedEntries: number;
  readonly headHash: string;
  readonly violations: readonly LedgerViolation[];
  readonly summary: string;
}

export interface GuardVerdictLike {
  readonly ok?: boolean;
  readonly blocked?: boolean;
  readonly action?: string;
  readonly severity?: Severity | null;
  readonly summary?: string;
  readonly violations?: readonly { readonly code?: string; readonly ruleId?: string }[];
}

function redactStringSecrets(text: string): string {
  if (!text) return text;
  const res = audit(text, {
    target: "prompt",
    policy: { categories: ["secret", "pii"] },
  });
  return res.findings.length > 0 ? redactText(text, res.findings) : text;
}

function sanitizeMetadataValue(value: unknown, depth: number): unknown {
  if (depth > 8) return "[TRUNCATED]";
  if (typeof value === "string") {
    return redactStringSecrets(value);
  }
  if (Array.isArray(value)) {
    return value.map((item) => sanitizeMetadataValue(item, depth + 1));
  }
  if (value && typeof value === "object") {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      if (v !== undefined) {
        out[k] = sanitizeMetadataValue(v, depth + 1);
      }
    }
    return out;
  }
  return value;
}

function collectStringsFromUnknown(value: unknown, out: string[], depth = 0): void {
  if (depth > 8) return;
  if (typeof value === "string") {
    out.push(value);
    return;
  }
  if (Array.isArray(value)) {
    for (const item of value) collectStringsFromUnknown(item, out, depth + 1);
    return;
  }
  if (value && typeof value === "object") {
    for (const v of Object.values(value as Record<string, unknown>)) {
      collectStringsFromUnknown(v, out, depth + 1);
    }
  }
}

/**
 * Compute deterministic SHA-256 hex digest over a canonicalized unsigned ledger entry.
 */
export function computeLedgerEntryHash(entry: UnsignedAuditLedgerEntry): string {
  return crypto
    .createHash("sha256")
    .update(canonicalizeJson(entry), "utf8")
    .digest("hex");
}

/**
 * Compute HMAC-SHA256 hex signature over a ledger `entryHash`.
 */
export function signLedgerEntryHash(entryHash: string, secretKey: string): string {
  if (!secretKey || !secretKey.trim()) {
    throw new Error("signLedgerEntryHash requires a non-empty secretKey");
  }
  return crypto
    .createHmac("sha256", secretKey)
    .update(entryHash, "utf8")
    .digest("hex");
}

function timingSafeHexEquals(aHex: string, bHex: string): boolean {
  if (!/^[0-9a-f]{64}$/i.test(aHex) || !/^[0-9a-f]{64}$/i.test(bHex)) {
    return false;
  }
  const a = Buffer.from(aHex.toLowerCase(), "utf8");
  const b = Buffer.from(bHex.toLowerCase(), "utf8");
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

function extractUnsignedPayload(entry: AuditLedgerEntry): UnsignedAuditLedgerEntry {
  return {
    version: entry.version,
    seq: entry.seq,
    timestampMs: entry.timestampMs,
    kind: entry.kind,
    decision: entry.decision,
    actor: entry.actor,
    target: entry.target,
    ruleCodes: entry.ruleCodes,
    severity: entry.severity,
    summary: entry.summary,
    metadata: entry.metadata,
    prevHash: entry.prevHash,
  };
}

function isValidLedgerEntryShape(candidate: unknown): candidate is AuditLedgerEntry {
  if (!candidate || typeof candidate !== "object" || Array.isArray(candidate)) {
    return false;
  }
  const e = candidate as Record<string, unknown>;
  return (
    e.version === "1.0" &&
    typeof e.seq === "number" &&
    Number.isInteger(e.seq) &&
    e.seq >= 0 &&
    typeof e.timestampMs === "number" &&
    Number.isFinite(e.timestampMs) &&
    typeof e.kind === "string" &&
    (e.decision === "allow" || e.decision === "warn" || e.decision === "block") &&
    typeof e.actor === "string" &&
    typeof e.target === "string" &&
    Array.isArray(e.ruleCodes) &&
    e.ruleCodes.every((c) => typeof c === "string") &&
    (e.severity === null ||
      e.severity === "low" ||
      e.severity === "medium" ||
      e.severity === "high" ||
      e.severity === "critical") &&
    typeof e.summary === "string" &&
    e.metadata !== null &&
    typeof e.metadata === "object" &&
    !Array.isArray(e.metadata) &&
    typeof e.prevHash === "string" &&
    typeof e.entryHash === "string" &&
    (e.hmac === undefined || typeof e.hmac === "string")
  );
}

/**
 * Verify a sequence of audit ledger entries for cryptographic hash integrity (`LED001`),
 * unbroken hash-chain linkage and monotonic sequence (`LED002`), HMAC-SHA256 attestation
 * (`LED003`), and schema/raw-secret hygiene (`LED004`).
 */
export function verifyAuditLedger(
  entries: readonly unknown[],
  options: LedgerVerificationOptions = {},
): LedgerVerificationResult {
  const expectedGenesis = options.expectedGenesisHash ?? LEDGER_GENESIS_HASH;
  const requireHmac = options.requireHmac ?? false;
  const checkLeaks = options.checkLeaks ?? true;
  const secretKey = options.secretKey?.trim() || "";

  const violations: LedgerViolation[] = [];
  let expectedPrevHash = expectedGenesis;
  let verifiedEntries = 0;

  for (let i = 0; i < entries.length; i++) {
    const raw = entries[i];
    if (!isValidLedgerEntryShape(raw)) {
      violations.push({
        code: "LED004",
        severity: "critical",
        seq: null,
        index: i,
        reason: "malformed_entry",
        message: `Ledger entry at index ${i} failed structural schema validation`,
      });
      continue;
    }

    let entryValid = true;

    if (raw.seq !== i) {
      entryValid = false;
      violations.push({
        code: "LED002",
        severity: "critical",
        seq: raw.seq,
        index: i,
        reason: "invalid_sequence",
        message: `Ledger entry at index ${i} has non-monotonic seq ${raw.seq} (expected ${i})`,
      });
    }

    if (raw.prevHash !== expectedPrevHash) {
      entryValid = false;
      violations.push({
        code: "LED002",
        severity: "critical",
        seq: raw.seq,
        index: i,
        reason: "broken_chain",
        message: `Ledger entry seq=${raw.seq} prevHash does not match previous entryHash`,
      });
    }

    const expectedHash = computeLedgerEntryHash(extractUnsignedPayload(raw));
    if (!timingSafeHexEquals(raw.entryHash, expectedHash)) {
      entryValid = false;
      violations.push({
        code: "LED001",
        severity: "critical",
        seq: raw.seq,
        index: i,
        reason: "hash_mismatch",
        message: `Ledger entry seq=${raw.seq} SHA-256 entryHash mismatch (payload tampered)`,
      });
    }

    const hasHmac = typeof raw.hmac === "string" && raw.hmac.length > 0;
    if (requireHmac && !hasHmac) {
      entryValid = false;
      violations.push({
        code: "LED003",
        severity: "critical",
        seq: raw.seq,
        index: i,
        reason: "missing_hmac",
        message: `Ledger entry seq=${raw.seq} is missing required HMAC-SHA256 signature`,
      });
    } else if (hasHmac) {
      if (!secretKey) {
        entryValid = false;
        violations.push({
          code: "LED003",
          severity: "high",
          seq: raw.seq,
          index: i,
          reason: "missing_secret_key",
          message: `Ledger entry seq=${raw.seq} contains an HMAC signature but no secretKey was supplied`,
        });
      } else {
        const expectedHmac = signLedgerEntryHash(raw.entryHash, secretKey);
        if (!timingSafeHexEquals(raw.hmac!, expectedHmac)) {
          entryValid = false;
          violations.push({
            code: "LED003",
            severity: "critical",
            seq: raw.seq,
            index: i,
            reason: "invalid_hmac",
            message: `Ledger entry seq=${raw.seq} failed HMAC-SHA256 signature verification`,
          });
        }
      }
    }

    if (checkLeaks) {
      const texts: string[] = [raw.summary];
      collectStringsFromUnknown(raw.metadata, texts);
      const leakCheck = audit(texts.join("\n"), {
        target: "prompt",
        policy: { categories: ["secret", "pii"] },
      });
      if (leakCheck.findings.length > 0) {
        entryValid = false;
        const first = leakCheck.findings[0]!;
        violations.push({
          code: "LED004",
          severity: "high",
          seq: raw.seq,
          index: i,
          reason: "raw_secret_leak",
          message: `Ledger entry seq=${raw.seq} contains unredacted ${first.category} (${first.ruleId}): ${first.match}`,
        });
      }
    }

    if (entryValid) {
      verifiedEntries++;
    }
    expectedPrevHash = raw.entryHash;
  }

  const headHash =
    entries.length > 0 && isValidLedgerEntryShape(entries[entries.length - 1])
      ? (entries[entries.length - 1] as AuditLedgerEntry).entryHash
      : expectedGenesis;

  const ok = violations.length === 0;
  return {
    ok,
    valid: ok,
    totalEntries: entries.length,
    verifiedEntries,
    headHash,
    violations,
    summary: ok
      ? `Verified ${entries.length} ledger entr${entries.length === 1 ? "y" : "ies"} with intact SHA-256 chain (head ${headHash.slice(0, 12)})`
      : `Ledger verification FAILED with ${violations.length} violation(s): ${violations[0]!.code} — ${violations[0]!.message}`,
  };
}

/**
 * Append-only, tamper-evident SHA-256 hash-chained (and optionally HMAC-SHA256 signed)
 * security audit ledger for AgentGuard verdicts.
 */
export class AuditLedger {
  private readonly items: AuditLedgerEntry[] = [];
  private readonly secretKey: string;
  private readonly defaultActor: string;
  private readonly autoRedact: boolean;
  private readonly maxEntries: number;

  constructor(options: AuditLedgerOptions = {}) {
    this.secretKey = options.secretKey?.trim() ?? "";
    this.defaultActor = options.defaultActor?.trim() || "agent";
    this.autoRedact = options.autoRedact ?? true;
    this.maxEntries = Math.max(0, options.maxEntries ?? 0);
  }

  public get length(): number {
    return this.items.length;
  }

  public get headHash(): string {
    return this.items.length > 0
      ? this.items[this.items.length - 1]!.entryHash
      : LEDGER_GENESIS_HASH;
  }

  public entries(): readonly AuditLedgerEntry[] {
    return this.items;
  }

  public append(input: AuditLedgerEntryInput): AuditLedgerEntry {
    if (this.maxEntries > 0 && this.items.length >= this.maxEntries) {
      throw new Error(`AuditLedger reached maxEntries capacity (${this.maxEntries})`);
    }

    const seq = this.items.length;
    const prevHash = this.headHash;
    const timestampMs = input.timestampMs ?? Date.now();
    const summary = this.autoRedact ? redactStringSecrets(input.summary) : input.summary;
    const rawMeta = input.metadata ?? {};
    const metadata = (
      this.autoRedact ? sanitizeMetadataValue(rawMeta, 0) : { ...rawMeta }
    ) as Readonly<Record<string, unknown>>;

    const unsigned: UnsignedAuditLedgerEntry = {
      version: "1.0",
      seq,
      timestampMs,
      kind: input.kind,
      decision: input.decision,
      actor: input.actor?.trim() || this.defaultActor,
      target: input.target?.trim() || input.kind,
      ruleCodes: Array.from(new Set(input.ruleCodes ?? [])),
      severity: input.severity ?? null,
      summary,
      metadata,
      prevHash,
    };

    const entryHash = computeLedgerEntryHash(unsigned);
    const entry: AuditLedgerEntry = this.secretKey
      ? { ...unsigned, entryHash, hmac: signLedgerEntryHash(entryHash, this.secretKey) }
      : { ...unsigned, entryHash };

    this.items.push(entry);
    return entry;
  }

  /**
   * Convenience adapter to record a core `audit()` result (`prompt`, `output`, or `tool`).
   */
  public recordAuditResult(
    target: Target,
    result: AuditResult,
    extra: {
      readonly actor?: string;
      readonly targetLabel?: string;
      readonly metadata?: Readonly<Record<string, unknown>>;
      readonly timestampMs?: number;
    } = {},
  ): AuditLedgerEntry {
    const kind: LedgerEventKind =
      target === "output" ? "output_audit" : target === "tool" ? "tool_call" : "prompt_audit";
    const ruleCodes = result.findings.map((f) => f.ruleId);
    const topSeverity = result.findings.length > 0 ? result.findings[0]!.severity : null;
    const decision: LedgerDecision = result.ok ? "allow" : "block";
    const summary = result.ok
      ? `Clean ${target} audit (0 findings)`
      : `Audit flagged ${result.findings.length} finding(s): ${ruleCodes.slice(0, 5).join(", ")}`;

    return this.append({
      kind,
      decision,
      actor: extra.actor,
      target: extra.targetLabel ?? target,
      ruleCodes,
      severity: topSeverity,
      summary,
      metadata: {
        findingsCount: result.findings.length,
        ...(extra.metadata ?? {}),
      },
      timestampMs: extra.timestampMs,
    });
  }

  /**
   * Convenience adapter to record verdicts from any AgentGuard guard (`ShellSandboxGuard`,
   * `CodePatchGuard`, `EgressPolicyGuard`, `ToolCallPolicyGuard`, `DelegationGuard`, `MemoryGuard`, `ApprovalGate`).
   */
  public recordGuardVerdict(
    kind: LedgerEventKind,
    verdict: GuardVerdictLike,
    extra: {
      readonly actor?: string;
      readonly target?: string;
      readonly metadata?: Readonly<Record<string, unknown>>;
      readonly timestampMs?: number;
    } = {},
  ): AuditLedgerEntry {
    const decision: LedgerDecision =
      verdict.action === "block" || verdict.blocked === true
        ? "block"
        : verdict.action === "warn"
          ? "warn"
          : verdict.ok === false
            ? "block"
            : "allow";

    const ruleCodes = (verdict.violations ?? [])
      .map((v) => v.code ?? v.ruleId ?? "")
      .filter(Boolean);

    return this.append({
      kind,
      decision,
      actor: extra.actor,
      target: extra.target ?? kind,
      ruleCodes,
      severity: verdict.severity ?? null,
      summary: verdict.summary ?? `${kind} verdict: ${decision}`,
      metadata: {
        violationsCount: verdict.violations?.length ?? 0,
        ...(extra.metadata ?? {}),
      },
      timestampMs: extra.timestampMs,
    });
  }

  public verify(options: LedgerVerificationOptions = {}): LedgerVerificationResult {
    return verifyAuditLedger(this.items, {
      secretKey: options.secretKey ?? (this.secretKey || undefined),
      requireHmac: options.requireHmac ?? Boolean(this.secretKey),
      checkLeaks: options.checkLeaks,
      expectedGenesisHash: options.expectedGenesisHash,
    });
  }

  public query(filter: LedgerQueryFilter = {}): AuditLedgerEntry[] {
    return queryLedgerEntries(this.items, filter);
  }

  public summarize(): LedgerSummary {
    return summarizeAuditLedger(this.items);
  }

  public toJsonl(): string {
    return serializeLedgerJsonl(this.items);
  }

  public static fromJsonl(
    jsonl: string,
    options: AuditLedgerOptions = {},
  ): AuditLedger {
    const ledger = new AuditLedger(options);
    const parsed = parseLedgerJsonl(jsonl);
    ledger.hydrateEntries(parsed as AuditLedgerEntry[]);
    return ledger;
  }

  /** @internal Hydrates a ledger from already-parsed entries without recomputing hashes. */
  protected hydrateEntries(entries: readonly AuditLedgerEntry[]): void {
    this.items.push(...entries);
  }
}

export interface LedgerQueryFilter {
  readonly kind?: LedgerEventKind;
  readonly decision?: LedgerDecision;
  readonly actor?: string;
  readonly ruleCode?: string;
  readonly sinceMs?: number;
  readonly untilMs?: number;
}

export interface LedgerSummary {
  readonly totalEntries: number;
  readonly allowCount: number;
  readonly warnCount: number;
  readonly blockCount: number;
  readonly byKind: Readonly<Record<string, number>>;
  readonly byRuleCode: Readonly<Record<string, number>>;
  readonly firstTimestampMs: number | null;
  readonly lastTimestampMs: number | null;
  readonly headHash: string;
}

/**
 * Filter ledger entries by event kind, decision, actor, rule code, or timestamp range.
 */
export function queryLedgerEntries(
  entries: readonly AuditLedgerEntry[],
  filter: LedgerQueryFilter = {},
): AuditLedgerEntry[] {
  return entries.filter((entry) => {
    if (filter.kind !== undefined && entry.kind !== filter.kind) return false;
    if (filter.decision !== undefined && entry.decision !== filter.decision) return false;
    if (filter.actor !== undefined && entry.actor !== filter.actor) return false;
    if (filter.ruleCode !== undefined && !entry.ruleCodes.includes(filter.ruleCode)) return false;
    if (filter.sinceMs !== undefined && entry.timestampMs < filter.sinceMs) return false;
    if (filter.untilMs !== undefined && entry.timestampMs > filter.untilMs) return false;
    return true;
  });
}

/**
 * Compute aggregate compliance statistics across ledger entries.
 */
export function summarizeAuditLedger(entries: readonly unknown[]): LedgerSummary {
  let allowCount = 0;
  let warnCount = 0;
  let blockCount = 0;
  const byKind: Record<string, number> = {};
  const byRuleCode: Record<string, number> = {};
  let firstTimestampMs: number | null = null;
  let lastTimestampMs: number | null = null;
  let headHash = LEDGER_GENESIS_HASH;

  for (const raw of entries) {
    if (!isValidLedgerEntryShape(raw)) continue;
    if (raw.decision === "allow") allowCount++;
    else if (raw.decision === "warn") warnCount++;
    else blockCount++;

    byKind[raw.kind] = (byKind[raw.kind] ?? 0) + 1;
    for (const code of raw.ruleCodes) {
      byRuleCode[code] = (byRuleCode[code] ?? 0) + 1;
    }

    if (firstTimestampMs === null || raw.timestampMs < firstTimestampMs) {
      firstTimestampMs = raw.timestampMs;
    }
    if (lastTimestampMs === null || raw.timestampMs > lastTimestampMs) {
      lastTimestampMs = raw.timestampMs;
    }
    headHash = raw.entryHash;
  }

  return {
    totalEntries: entries.length,
    allowCount,
    warnCount,
    blockCount,
    byKind,
    byRuleCode,
    firstTimestampMs,
    lastTimestampMs,
    headHash,
  };
}

/**
 * Serialize ledger entries into newline-delimited JSON (JSONL).
 */
export function serializeLedgerJsonl(entries: readonly AuditLedgerEntry[]): string {
  return entries.map((e) => JSON.stringify(e)).join("\n");
}

/**
 * Parse newline-delimited JSON (JSONL) or a JSON array into raw ledger entry objects.
 */
export function parseLedgerJsonl(content: string): unknown[] {
  const trimmed = content.trim();
  if (!trimmed) return [];

  if (trimmed.startsWith("[")) {
    const parsed = JSON.parse(trimmed) as unknown;
    if (!Array.isArray(parsed)) {
      throw new Error("Expected JSON array of ledger entries");
    }
    return parsed;
  }

  const lines = trimmed.split(/\r?\n/).filter((line) => line.trim().length > 0);
  return lines.map((line, idx) => {
    try {
      return JSON.parse(line) as unknown;
    } catch (err) {
      throw new Error(
        `Invalid JSONL at line ${idx + 1}: ${(err as Error).message}`,
      );
    }
  });
}

/**
 * Render an executive Markdown compliance report for an audit ledger verification.
 */
export function formatLedgerSummaryMarkdown(
  summary: LedgerSummary,
  verification: LedgerVerificationResult,
): string {
  const statusBadge = verification.ok ? "VERIFIED (INTACT)" : "TAMPERED / INVALID";
  const lines: string[] = [
    "# AgentGuard Cryptographic Audit Ledger Report",
    "",
    `- **Chain Status:** ${statusBadge}`,
    `- **Entries Verified:** ${verification.verifiedEntries} / ${verification.totalEntries}`,
    `- **Chain Head Hash:** \`${verification.headHash}\``,
    `- **Decisions:** Allow: ${summary.allowCount} | Warn: ${summary.warnCount} | Block: ${summary.blockCount}`,
  ];

  if (summary.firstTimestampMs !== null && summary.lastTimestampMs !== null) {
    lines.push(
      `- **Time Range:** ${new Date(summary.firstTimestampMs).toISOString()} → ${new Date(summary.lastTimestampMs).toISOString()}`,
    );
  }

  const ruleEntries = Object.entries(summary.byRuleCode).sort((a, b) => b[1] - a[1]);
  if (ruleEntries.length > 0) {
    lines.push("", "## Triggered Rule Codes", "", "| Rule | Count |", "|---|---|");
    for (const [code, count] of ruleEntries) {
      lines.push(`| \`${code}\` | ${count} |`);
    }
  }

  if (verification.violations.length > 0) {
    lines.push("", "## Integrity Violations", "");
    for (const v of verification.violations) {
      lines.push(
        `- **[${v.severity.toUpperCase()}] \`${v.code}\`** (index ${v.index}, seq ${v.seq ?? "n/a"}): ${v.message}`,
      );
    }
  }

  return lines.join("\n") + "\n";
}
