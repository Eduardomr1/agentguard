import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { describe, expect, it } from "vitest";
import {
  AUDIT_TRAIL_GENESIS_HASH,
  AuditTrail,
  TamperEvidentAuditTrail,
  computeAuditTrailEntryHash,
  computeAuditTrailHmac,
  parseAuditTrailJsonl,
  queryAuditTrail,
  redactTrailString,
  redactTrailValue,
  serializeAuditTrailJsonl,
  summarizeAuditTrail,
  verifyAuditTrail,
  type AuditTrailEntry,
} from "./auditTrail.js";
import { runCli } from "./cli.js";

const SECRET_KEY = "trail-hmac-signing-key-2026";
const FAKE_AWS_KEY = ["AKIA", "IOSFODNN7EXAMPLE"].join("");
const FAKE_GH_TOKEN = ["ghp", "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"].join("_");

describe("AuditTrail hash chaining, HMAC sealing, and automatic redaction", () => {
  it("appends 0-based hash-chained entries from genesis with deterministic canonical SHA-256 and HMAC", () => {
    let now = 1_700_000_000_000;
    const trail = new AuditTrail({
      secretKey: SECRET_KEY,
      defaultActor: "orchestrator-agent",
      defaultSessionId: "sess-001",
      clock: () => {
        now += 1000;
        return now;
      },
    });

    expect(TamperEvidentAuditTrail).toBe(AuditTrail);
    expect(trail.length).toBe(0);
    expect(trail.headHash).toBe(AUDIT_TRAIL_GENESIS_HASH);

    const r0 = trail.append({
      eventType: "prompt_audit",
      verdict: "allow",
      summary: "Prompt passed baseline policy",
      metadata: { z: 1, a: 2 },
    });
    const r1 = trail.append({
      eventType: "shell_exec",
      verdict: "block",
      actor: "coder-agent",
      ruleCodes: ["SH002", "SH003", "SH002"],
      summary: "Blocked dangerous subprocess execution",
      metadata: { binary: "rm", risk: "critical" },
    });

    expect(r0.redactedCount).toBe(0);
    expect(r0.entry.seq).toBe(0);
    expect(r0.entry.prevHash).toBe(AUDIT_TRAIL_GENESIS_HASH);
    expect(r0.entry.actor).toBe("orchestrator-agent");
    expect(r0.entry.sessionId).toBe("sess-001");
    expect(r0.entry.entryHash).toMatch(/^[0-9a-f]{64}$/);
    expect(r0.entry.hmac).toMatch(/^[0-9a-f]{64}$/);

    // Canonical JSON key ordering produces identical entryHash regardless of metadata key insertion order
    const reorderedHash = computeAuditTrailEntryHash({
      ...r0.entry,
      metadata: { a: 2, z: 1 },
    });
    expect(reorderedHash).toBe(r0.entry.entryHash);

    expect(r1.entry.seq).toBe(1);
    expect(r1.entry.prevHash).toBe(r0.entry.entryHash);
    expect(r1.entry.actor).toBe("coder-agent");
    expect(r1.entry.ruleCodes).toEqual(["SH002", "SH003"]);
    expect(trail.length).toBe(2);
    expect(trail.headHash).toBe(r1.entry.entryHash);

    const verifyRes = trail.verify();
    expect(verifyRes.ok).toBe(true);
    expect(verifyRes.valid).toBe(true);
    expect(verifyRes.totalEntries).toBe(2);
    expect(verifyRes.verifiedEntries).toBe(2);
    expect(verifyRes.firstBrokenSeq).toBeNull();
    expect(verifyRes.violations).toEqual([]);
  });

  it("automatically redacts secrets and PII in summary and deeply nested metadata before hashing", () => {
    const trail = new AuditTrail({ secretKey: SECRET_KEY });
    const circular: Record<string, unknown> = { label: "root" };
    circular.self = circular;

    const { entry, redactedCount } = trail.append({
      eventType: "output_audit",
      verdict: "block",
      ruleCodes: ["SEC001", "SEC004", "PII001"],
      summary: `Blocked AWS key ${FAKE_AWS_KEY} sent to ops@acme.example`,
      metadata: {
        count: 42,
        blocked: true,
        empty: null,
        nested: {
          headers: [`Bearer ${FAKE_GH_TOKEN}`, "safe-header"],
        },
        cycle: circular,
      },
      timestampMs: 1_700_000_010_000,
    });

    expect(redactedCount).toBeGreaterThanOrEqual(3);
    expect(entry.summary).not.toContain(FAKE_AWS_KEY);
    expect(entry.summary).not.toContain("ops@acme.example");
    expect(entry.summary).toContain("[REDACTED:SEC001]");
    expect(entry.summary).toContain("[REDACTED:PII001]");

    const metaJson = JSON.stringify(entry.metadata);
    expect(metaJson).not.toContain(FAKE_GH_TOKEN);
    expect(metaJson).toContain("[REDACTED:SEC004]");
    expect((entry.metadata as any).count).toBe(42);
    expect((entry.metadata as any).blocked).toBe(true);
    expect((entry.metadata as any).empty).toBeNull();
    expect((entry.metadata as any).cycle.self).toBe("[Circular]");

    const verifyRes = trail.verify();
    expect(verifyRes.ok).toBe(true);

    // Direct helper checks
    expect(redactTrailString("clean string")).toEqual({ value: "clean string", redactedCount: 0 });
    const valRes = redactTrailValue({ secret: FAKE_AWS_KEY, n: 7 });
    expect(valRes.redactedCount).toBe(1);
    expect(valRes.value.secret).toBe("[REDACTED:SEC001]");
    expect(valRes.value.n).toBe(7);
  });

  it("defensively clones metadata when redactSecrets is false and validates computeAuditTrailHmac key", () => {
    const trail = new AuditTrail({ redactSecrets: false });
    const mutableMeta = { nested: { status: "original" } };
    const { entry, redactedCount } = trail.append({
      eventType: "tool_call",
      verdict: "allow",
      metadata: mutableMeta,
      timestampMs: 5000,
    });

    expect(redactedCount).toBe(0);
    mutableMeta.nested.status = "mutated-after-append";
    expect((entry.metadata as any).nested.status).toBe("original");
    expect(trail.verify().ok).toBe(true);

    expect(() => computeAuditTrailHmac(entry.entryHash, "   ")).toThrow(/non-empty secretKey/i);
  });

  it("round-trips JSONL and JSON array formats via toJsonl, parseAuditTrailJsonl, and fromJsonl", () => {
    const trail = new AuditTrail({ secretKey: SECRET_KEY });
    trail.append({
      eventType: "boundary_check",
      verdict: "allow",
      actor: "gateway",
      sessionId: "s-1",
      timestampMs: 1000,
    });
    trail.append({
      eventType: "patch_audit",
      verdict: "block",
      actor: "reviewer",
      sessionId: "s-1",
      ruleCodes: ["PATCH002"],
      summary: "Blocked eval() sink",
      timestampMs: 2000,
    });

    const jsonl = trail.toJsonl();
    expect(jsonl).toBe(serializeAuditTrailJsonl(trail.entries()));
    expect(jsonl.split("\n")).toHaveLength(2);

    const parsedJsonl = parseAuditTrailJsonl(jsonl);
    expect(parsedJsonl).toHaveLength(2);
    expect(verifyAuditTrail(parsedJsonl, { secretKey: SECRET_KEY, requireSignature: true }).ok).toBe(
      true,
    );

    const parsedArray = parseAuditTrailJsonl(JSON.stringify(trail.entries()));
    expect(parsedArray).toHaveLength(2);

    const rehydrated = AuditTrail.fromJsonl(jsonl, { secretKey: SECRET_KEY });
    expect(rehydrated.length).toBe(2);
    expect(rehydrated.verify().ok).toBe(true);

    expect(parseAuditTrailJsonl("   \n  ")).toEqual([]);
    expect(() => parseAuditTrailJsonl('{"ok":1}\n{bad-json')).toThrow(/line 2/i);
    expect(() => parseAuditTrailJsonl("[invalid")).toThrow(/Invalid JSON array/i);
  });
});

describe("verifyAuditTrail forensic detection (TRL001-TRL004)", () => {
  function createSampleChain(withSecret = true): AuditTrailEntry[] {
    const trail = new AuditTrail(withSecret ? { secretKey: SECRET_KEY } : {});
    trail.append({
      eventType: "prompt_audit",
      verdict: "allow",
      actor: "alice",
      sessionId: "sess-a",
      summary: "Clean prompt",
      metadata: { tokens: 120 },
      timestampMs: 1000,
    });
    trail.append({
      eventType: "delegation",
      verdict: "block",
      actor: "bob",
      sessionId: "sess-a",
      ruleCodes: ["DEL001"],
      summary: "Blocked scope escalation",
      metadata: { requested: "admin" },
      timestampMs: 2000,
    });
    trail.append({
      eventType: "approval",
      verdict: "allow",
      actor: "alice",
      sessionId: "sess-b",
      summary: "Human approval verified",
      metadata: { grantId: "g-99" },
      timestampMs: 3000,
    });
    return trail.entries().map((e) => ({ ...e, metadata: { ...e.metadata } }));
  }

  it("verifies an empty trail cleanly", () => {
    const res = verifyAuditTrail([]);
    expect(res.ok).toBe(true);
    expect(res.valid).toBe(true);
    expect(res.totalEntries).toBe(0);
    expect(res.verifiedEntries).toBe(0);
    expect(res.firstBrokenSeq).toBeNull();
    expect(res.violations).toEqual([]);
  });

  it("detects TRL001 on mutated payload, injected extra field, or malformed entry", () => {
    const entries = createSampleChain(false);
    entries[1] = { ...entries[1]!, verdict: "allow" };

    const tampered = verifyAuditTrail(entries);
    expect(tampered.ok).toBe(false);
    expect(tampered.valid).toBe(false);
    expect(tampered.firstBrokenSeq).toBe(1);
    expect(tampered.verifiedEntries).toBe(2);
    expect(
      tampered.violations.some(
        (v) => v.code === "TRL001" && v.severity === "critical" && v.reason === "hash_mismatch",
      ),
    ).toBe(true);

    // Extra undeclared property injected into persisted JSON
    const injected = createSampleChain(false);
    (injected[2] as Record<string, unknown>).backdoor = true;
    const injRes = verifyAuditTrail(injected);
    expect(injRes.ok).toBe(false);
    expect(injRes.firstBrokenSeq).toBe(2);
    expect(injRes.violations.some((v) => v.code === "TRL001" && v.reason === "hash_mismatch")).toBe(
      true,
    );

    // Malformed entry shape
    const malformed = verifyAuditTrail([{ bogus: true }]);
    expect(malformed.ok).toBe(false);
    expect(malformed.firstBrokenSeq).toBe(0);
    expect(malformed.violations[0]?.code).toBe("TRL001");
    expect(malformed.violations[0]?.reason).toBe("malformed_entry");
  });

  it("detects TRL002 on sequence gaps, deleted entries, reordered entries, or bad genesis prevHash", () => {
    const entries = createSampleChain(false);

    // Delete middle entry -> seq gap + broken prevHash link at index 1
    const deleted = verifyAuditTrail([entries[0]!, entries[2]!]);
    expect(deleted.ok).toBe(false);
    expect(deleted.firstBrokenSeq).toBe(1);
    expect(deleted.violations.some((v) => v.code === "TRL002" && v.reason === "sequence_gap")).toBe(
      true,
    );
    expect(deleted.violations.some((v) => v.code === "TRL002" && v.reason === "broken_chain")).toBe(
      true,
    );

    // Invalid genesis hash on seq 0
    const badGenesis: AuditTrailEntry = {
      ...entries[0]!,
      prevHash: "f".repeat(64),
    };
    const rehashedGenesis: AuditTrailEntry = {
      ...badGenesis,
      entryHash: computeAuditTrailEntryHash(badGenesis),
    };
    const genesisRes = verifyAuditTrail([rehashedGenesis]);
    expect(genesisRes.ok).toBe(false);
    expect(genesisRes.firstBrokenSeq).toBe(0);
    expect(
      genesisRes.violations.some((v) => v.code === "TRL002" && v.reason === "invalid_genesis"),
    ).toBe(true);

    // Re-hashing entry 1 without fixing entry 2 breaks entry 2's prevHash
    const forged = createSampleChain(false);
    const modified1 = { ...forged[1]!, summary: "forged summary" };
    forged[1] = { ...modified1, entryHash: computeAuditTrailEntryHash(modified1) };
    const forgedRes = verifyAuditTrail(forged);
    expect(forgedRes.ok).toBe(false);
    expect(forgedRes.firstBrokenSeq).toBe(2);
    expect(
      forgedRes.violations.some(
        (v) => v.code === "TRL002" && v.index === 2 && v.reason === "broken_chain",
      ),
    ).toBe(true);
  });

  it("detects TRL003 on missing required signature, missing secretKey, or invalid HMAC seal", () => {
    const unsigned = createSampleChain(false);
    const missingSig = verifyAuditTrail(unsigned, {
      secretKey: SECRET_KEY,
      requireSignature: true,
    });
    expect(missingSig.ok).toBe(false);
    expect(missingSig.firstBrokenSeq).toBe(0);
    expect(
      missingSig.violations.every(
        (v) => v.code === "TRL003" && v.severity === "critical" && v.reason === "missing_signature",
      ),
    ).toBe(true);

    const signed = createSampleChain(true);
    const noKey = verifyAuditTrail(signed);
    expect(noKey.ok).toBe(false);
    expect(
      noKey.violations.every((v) => v.code === "TRL003" && v.reason === "missing_secret_key"),
    ).toBe(true);

    const wrongKey = verifyAuditTrail(signed, { secretKey: "wrong-key", requireSignature: true });
    expect(wrongKey.ok).toBe(false);
    expect(
      wrongKey.violations.every((v) => v.code === "TRL003" && v.reason === "invalid_signature"),
    ).toBe(true);

    // Tamper only the HMAC hex on entry 2
    const badHmac = createSampleChain(true);
    badHmac[2] = { ...badHmac[2]!, hmac: "0".repeat(64) };
    const badHmacRes = verifyAuditTrail(badHmac, { secretKey: SECRET_KEY, requireSignature: true });
    expect(badHmacRes.ok).toBe(false);
    expect(badHmacRes.firstBrokenSeq).toBe(2);
    expect(badHmacRes.verifiedEntries).toBe(2);
    expect(badHmacRes.violations[0]?.code).toBe("TRL003");
    expect(badHmacRes.violations[0]?.reason).toBe("invalid_signature");
  });

  it("detects TRL004 on non-monotonic timestamp rollback and unredacted leaked secrets", () => {
    // 1. Timestamp rollback (equal timestamps are allowed; strictly earlier triggers TRL004)
    const skewTrail = new AuditTrail();
    skewTrail.append({ eventType: "prompt_audit", verdict: "allow", timestampMs: 5000 });
    skewTrail.append({ eventType: "tool_call", verdict: "allow", timestampMs: 5000 });
    skewTrail.append({ eventType: "output_audit", verdict: "allow", timestampMs: 4999 });

    const rollbackRes = verifyAuditTrail(skewTrail.entries());
    expect(rollbackRes.ok).toBe(false);
    expect(rollbackRes.firstBrokenSeq).toBe(2);
    expect(rollbackRes.verifiedEntries).toBe(2);
    expect(rollbackRes.violations).toHaveLength(1);
    expect(rollbackRes.violations[0]).toMatchObject({
      code: "TRL004",
      severity: "high",
      seq: 2,
      reason: "timestamp_rollback",
    });

    const skewAllowed = verifyAuditTrail(skewTrail.entries(), {
      enforceMonotonicTimestamps: false,
    });
    expect(skewAllowed.ok).toBe(true);

    // 2. Unredacted secret leaked into persisted metadata when redactSecrets was disabled
    const leakyTrail = new AuditTrail({ redactSecrets: false });
    leakyTrail.append({
      eventType: "memory_write",
      verdict: "warn",
      summary: "Stored raw credential without redaction",
      metadata: { nested: { apiKey: FAKE_AWS_KEY } },
      timestampMs: 6000,
    });

    const leakRes = verifyAuditTrail(leakyTrail.entries());
    expect(leakRes.ok).toBe(false);
    expect(leakRes.firstBrokenSeq).toBe(0);
    expect(leakRes.violations[0]).toMatchObject({
      code: "TRL004",
      severity: "high",
      reason: "leaked_secret",
    });
    expect(leakRes.violations[0]?.message).toContain("metadata.nested.apiKey");
    expect(leakRes.violations[0]?.message).not.toContain(FAKE_AWS_KEY);

    const leakSkipped = verifyAuditTrail(leakyTrail.entries(), { scanForLeakedSecrets: false });
    expect(leakSkipped.ok).toBe(true);
  });
});

describe("queryAuditTrail and summarizeAuditTrail compliance analytics", () => {
  it("filters entries by eventType, verdict, actor, sessionId, ruleCode, timestamp window, and limit", () => {
    const trail = new AuditTrail();
    trail.append({
      eventType: "prompt_audit",
      verdict: "allow",
      actor: "alice",
      sessionId: "s1",
      timestampMs: 1000,
    });
    trail.append({
      eventType: "shell_exec",
      verdict: "block",
      actor: "bob",
      sessionId: "s1",
      ruleCodes: ["SH002", "SH003"],
      timestampMs: 2000,
    });
    trail.append({
      eventType: "tool_call",
      verdict: "warn",
      actor: "bob",
      sessionId: "s2",
      ruleCodes: ["TOOL004"],
      timestampMs: 3000,
    });
    trail.append({
      eventType: "shell_exec",
      verdict: "block",
      actor: "carol",
      sessionId: "s2",
      ruleCodes: ["SH002"],
      timestampMs: 4000,
    });

    expect(queryAuditTrail(trail.entries(), { eventType: "shell_exec" })).toHaveLength(2);
    expect(
      queryAuditTrail(trail.entries(), { eventType: ["prompt_audit", "tool_call"] }),
    ).toHaveLength(2);
    expect(trail.query({ verdict: "block", ruleCode: "SH002" })).toHaveLength(2);
    expect(
      trail.query({ actor: "bob", sessionId: "s1", fromMs: 1500, toMs: 2500 }),
    ).toHaveLength(1);
    expect(trail.query({ verdict: "block", limit: 1 }).map((e) => e.seq)).toEqual([1]);
    expect(trail.query({ limit: 0 })).toEqual([]);

    const summary = trail.summarize();
    expect(summary.totalEntries).toBe(4);
    expect(summary.byVerdict).toEqual({ allow: 1, warn: 1, block: 2 });
    expect(summary.byEventType).toEqual({ prompt_audit: 1, shell_exec: 2, tool_call: 1 });
    expect(summary.byRuleCode).toEqual({ SH002: 2, SH003: 1, TOOL004: 1 });
    expect(summary.topRuleCodes).toEqual([
      { ruleCode: "SH002", count: 2 },
      { ruleCode: "SH003", count: 1 },
      { ruleCode: "TOOL004", count: 1 },
    ]);
    expect(summary.blockRate).toBeCloseTo(0.5);
    expect(summary.firstTimestampMs).toBe(1000);
    expect(summary.lastTimestampMs).toBe(4000);
    expect(summary.durationMs).toBe(3000);
    expect(summary.uniqueActors).toEqual(["alice", "bob", "carol"]);
    expect(summary.uniqueSessions).toEqual(["s1", "s2"]);
    expect(summary.headHash).toBe(trail.headHash);

    const emptySummary = summarizeAuditTrail([]);
    expect(emptySummary.totalEntries).toBe(0);
    expect(emptySummary.blockRate).toBe(0);
    expect(emptySummary.firstTimestampMs).toBeNull();
    expect(emptySummary.lastTimestampMs).toBeNull();
    expect(emptySummary.durationMs).toBe(0);
    expect(emptySummary.headHash).toBe(AUDIT_TRAIL_GENESIS_HASH);
  });
});

describe("CLI `verify-trail` subcommand", () => {
  it("lists verify-trail and its flags in --help output", async () => {
    const out: string[] = [];
    const code = await runCli(["--help"], {
      stdout: (s) => out.push(s),
      stderr: () => {},
    });
    expect(code).toBe(0);
    const help = out.join("");
    expect(help).toContain("agentguard verify-trail [file|-]");
    expect(help).toContain("--require-signature");
    expect(help).toContain("--allow-clock-skew");
    expect(help).toContain("--no-secret-scan");
  });

  it("verifies intact JSONL via stdin and JSON array via file (exit 0)", async () => {
    const trail = new AuditTrail({ secretKey: SECRET_KEY });
    trail.append({
      eventType: "prompt_audit",
      verdict: "allow",
      actor: "agent-1",
      timestampMs: 1000,
    });
    trail.append({
      eventType: "patch_audit",
      verdict: "block",
      actor: "agent-1",
      ruleCodes: ["PATCH001"],
      summary: "Blocked workflow edit",
      timestampMs: 2000,
    });
    const jsonl = trail.toJsonl();

    const outJson: string[] = [];
    const codeJson = await runCli(
      ["verify-trail", "-", "--secret-key", SECRET_KEY, "--require-signature", "--json"],
      {
        stdout: (s) => outJson.push(s),
        stderr: () => {},
        readInput: () => jsonl,
      },
    );
    expect(codeJson).toBe(0);
    const parsed = JSON.parse(outJson.join(""));
    expect(parsed.ok).toBe(true);
    expect(parsed.valid).toBe(true);
    expect(parsed.verification.verifiedEntries).toBe(2);
    expect(parsed.verification.firstBrokenSeq).toBeNull();
    expect(parsed.summary.byVerdict).toEqual({ allow: 1, warn: 0, block: 1 });

    // Real file containing JSON array
    const tmpDir = mkdtempSync(path.join(os.tmpdir(), "agentguard-trail-"));
    const jsonFile = path.join(tmpDir, "trail.json");
    try {
      writeFileSync(jsonFile, JSON.stringify(trail.entries()), "utf8");
      const outHuman: string[] = [];
      const codeFile = await runCli(
        ["verify-trail", jsonFile, "--secret-key", SECRET_KEY, "--require-signature"],
        {
          stdout: (s) => outHuman.push(s),
          stderr: () => {},
        },
      );
      expect(codeFile).toBe(0);
      const text = outHuman.join("");
      expect(text).toContain("=== AgentGuard Audit Trail Verification ===");
      expect(text).toContain("Status: VERIFIED");
      expect(text).toContain("First Broken Seq: none");
    } finally {
      rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("exits 1 on tampering/TRL004 violations and honors --allow-clock-skew and --no-secret-scan", async () => {
    // 1. Tampered payload -> exit 1
    const trail = new AuditTrail({ secretKey: SECRET_KEY });
    trail.append({ eventType: "tool_call", verdict: "allow", timestampMs: 1000 });
    const tampered = [{ ...trail.entries()[0]!, verdict: "block" }];

    const outTampered: string[] = [];
    const codeTampered = await runCli(
      ["verify-trail", "-", "--secret-key", SECRET_KEY, "--require-signature"],
      {
        stdout: (s) => outTampered.push(s),
        stderr: () => {},
        readInput: () => JSON.stringify(tampered),
      },
    );
    expect(codeTampered).toBe(1);
    expect(outTampered.join("")).toContain("Status: FAILED");
    expect(outTampered.join("")).toContain("TRL001");

    // 2. Clock skew + leaked secret -> exit 1 by default, exit 0 when both flags disable TRL004 checks
    const skewLeaky = new AuditTrail({ redactSecrets: false });
    skewLeaky.append({
      eventType: "prompt_audit",
      verdict: "allow",
      metadata: { key: FAKE_AWS_KEY },
      timestampMs: 5000,
    });
    skewLeaky.append({
      eventType: "output_audit",
      verdict: "allow",
      timestampMs: 4000,
    });
    const rawJsonl = skewLeaky.toJsonl();

    const failDefault = await runCli(["verify-trail", "-", "--json"], {
      stdout: () => {},
      stderr: () => {},
      readInput: () => rawJsonl,
    });
    expect(failDefault).toBe(1);

    const passFlagsOut: string[] = [];
    const passFlags = await runCli(
      ["verify-trail", "-", "--allow-clock-skew", "--no-secret-scan", "--json"],
      {
        stdout: (s) => passFlagsOut.push(s),
        stderr: () => {},
        readInput: () => rawJsonl,
      },
    );
    expect(passFlags).toBe(0);
    expect(JSON.parse(passFlagsOut.join("")).ok).toBe(true);
  });

  it("exits 2 on empty input, malformed JSONL, or missing file", async () => {
    const errEmpty: string[] = [];
    expect(
      await runCli(["verify-trail", "-"], {
        stdout: () => {},
        stderr: (s) => errEmpty.push(s),
        readInput: () => "   ",
      }),
    ).toBe(2);
    expect(errEmpty.join("")).toContain("empty");

    const errInvalid: string[] = [];
    expect(
      await runCli(["verify-trail", "-"], {
        stdout: () => {},
        stderr: (s) => errInvalid.push(s),
        readInput: () => "{not-valid-jsonl",
      }),
    ).toBe(2);
    expect(errInvalid.join("")).toContain("Invalid audit trail");

    const errMissing: string[] = [];
    expect(
      await runCli(["verify-trail", path.join(os.tmpdir(), "nonexistent-trail-99999.jsonl")], {
        stdout: () => {},
        stderr: (s) => errMissing.push(s),
      }),
    ).toBe(2);
    expect(errMissing.join("")).toContain("Error reading audit trail input");
  });
});
