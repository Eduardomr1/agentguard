#!/usr/bin/env node
import { readFileSync, writeFileSync } from "node:fs";
import * as path from "node:path";
import { fileURLToPath } from "node:url";
import { parseArgs } from "node:util";
import { buildCustomRules, extractPolicyFromConfig, loadConfig } from "./config.js";
import { verifyAgentDelegation } from "./delegationGuard.js";
import type { DelegationRequest, SignedDelegationToken } from "./delegationGuard.js";
import { audit, defaultRules } from "./engine.js";
import { formatFuzzReportTerminal, fuzzPromptResilience } from "./fuzzer.js";
import { AgentGuardMcpServer } from "./mcp.js";
import { auditWithNormalization } from "./normalize.js";
import { auditStructuredPrompt } from "./parsers.js";
import { evaluatePolicyGate, mergePolicies } from "./policy.js";
import { pseudonymizeText } from "./pseudonymize.js";
import { redactText } from "./redact.js";
import { generateHtmlReport, generateMarkdownReport } from "./reporter.js";
import { toSarif } from "./sarif.js";
import { formatScanSummaryTerminal, scanFiles } from "./scanner.js";
import { SessionGuard } from "./session.js";
import { auditRagBatch } from "./ragGuard.js";
import { ALL_TOOL_CAPABILITIES, auditSupplyChain } from "./supplyChainGuard.js";
import type { ToolManifestLockfile } from "./manifestPinning.js";
import type { SupplyChainAuditInput, ToolCapability } from "./supplyChainGuard.js";
import { verifyToolCall } from "./toolCallPolicyGuard.js";
import type {
  CapabilityMatrix,
  SessionCapabilityTier,
  ToolCallPolicyRequest,
  ToolOperationCategory,
} from "./toolCallPolicyGuard.js";
import { auditMemoryBatch, auditMemoryEntry } from "./memoryGuard.js";
import type { MemoryEntryInput, MemoryGuardOptions } from "./memoryGuard.js";
import {
  diffTexts,
  formatAuditDiffMarkdown,
  formatAuditDiffTerminal,
} from "./promptDiff.js";
import { evaluateShellBatch, evaluateShellCommand } from "./shellGuard.js";
import type { ShellSandboxOptions, ShellSandboxProfile } from "./shellGuard.js";
import { auditPatch } from "./patchGuard.js";
import type { CodePatchGuardOptions } from "./patchGuard.js";
import {
  formatLedgerSummaryMarkdown,
  parseLedgerJsonl,
  summarizeAuditLedger,
  verifyAuditLedger,
} from "./auditLedger.js";
import {
  parseAuditTrailJsonl,
  summarizeAuditTrail,
  verifyAuditTrail,
} from "./auditTrail.js";
import { verifyPromptBoundary } from "./promptBoundaryGuard.js";
import type { PromptBoundaryInput, PromptMessageTurn } from "./promptBoundaryGuard.js";
import {
  ALL_FILE_ACCESS_PROFILES,
  auditFileAccess,
  auditFileAccessBatch,
} from "./fileAccessGuard.js";
import type {
  FileAccessGuardOptions,
  FileAccessProfile,
  FileAccessRequest,
} from "./fileAccessGuard.js";
import type { Category, PolicyConfig, Severity, Target } from "./types.js";
import { AgentGuardWatcher } from "./watch.js";

const USAGE = `agentguard [file|-|scan|watch|fuzz|session|rag|supply-chain|delegation|inspect-tool|inspect-shell|inspect-patch|inspect-file-access|memory|ledger|verify-trail|check-boundary|diff] [options]

Commands:
  agentguard [file|-]            audit a single file or stdin
  agentguard scan [globs]        batch scan directories/files with codeframe excerpts
  agentguard watch [globs]       live interactive incremental watcher with terminal redraw
  agentguard fuzz [file]         adversarial red-teaming fuzzer & resilience score
  agentguard session [file]      audit multi-turn conversation session transcript (JSON)
  agentguard rag [file]          audit retrieved RAG chunks (JSON) for indirect injection & leaks
  agentguard supply-chain [file] audit MCP servers & tool manifests (JSON) for poisoning & rug-pull
  agentguard delegation [file]   verify multi-agent delegation scopes, hops, handoff & token (JSON)
  agentguard inspect-tool [file] inspect a tool call JSON payload for injection, tier, path & fan-out policy
  agentguard inspect-shell [file] parse & sandbox-inspect a shell command or JSON payload (SH001-SH005)
  agentguard inspect-patch [file] audit a unified diff / AI code patch for security & hygiene (PATCH001-PATCH006)
  agentguard inspect-file-access [file|-] audit agent filesystem operations JSON for traversal, secrets & tampering (FS001-FS006)
  agentguard memory [file]       audit persistent agent memory entries (JSON) for poisoning, leaks & integrity
  agentguard ledger [file|-]     verify SHA-256/HMAC audit ledger chain (JSON/JSONL, LED001-LED004)
  agentguard verify-trail [file|-] verify tamper-evident audit trail JSON/JSONL chain (TRL001-TRL004)
  agentguard check-boundary [file|-] verify multi-turn prompt boundaries & role separation (BND001-BND004)
  agentguard diff <base> <new>   compare baseline vs target prompt/output for newly introduced regressions

Options:
  --target prompt|output         what is being audited (default: prompt)
  --schema <file.json>           validate text as JSON against this schema
  --config <file.json>           config with disable/failOn/policy/custom rules
  --fail-on <severity>           low|medium|high|critical (default: low; high for supply-chain/delegation/inspect-tool/inspect-shell/inspect-patch/memory/check-boundary)
  --min-severity <severity>      retain only findings at or above severity
  --category <cat,...>           restrict audit to categories (injection,secret,pii,schema,supply-chain)
  --allow-pattern <regex>        allowlist regex pattern (repeatable)
  --allow-value <literal>        allowlist exact literal value (repeatable)
  --inline-suppressions          honor inline agentguard-ignore comments in trusted files
  --max-findings <n>             fail quality gate when total findings exceed n
  --min-score <0-100>            fail quality gate when security score is below threshold
  --disable <ruleId,...>         skip rules
  --normalize                    enable homoglyph & leetspeak deobfuscation
  --structured <format>          parse structured prompt (markdown|chat-json)
  --html <out.html>              generate standalone interactive HTML audit report
  --markdown <out.md>            generate executive Markdown audit summary
  --json | --sarif               machine-readable output
  --redact                       stream input with secrets/PII masked as [REDACTED:<id>]
  --pseudonymize <mode>          anonymize input preserving structure (redact|hash|synthetic)
  --lockfile <pin.json>          verify tool manifest against pinned SHA-256 lockfile
  --write-lockfile <out.json>    save generated SHA-256 tool manifest lockfile
  --ban-capability <cap,...>     forbid capabilities during supply-chain audit
  --trusted-server <name>        exempt trusted MCP server from non-critical advisories (repeatable)
  --allow-unpinned-runners       allow unpinned npx/uvx/bunx/pnpx runners in supply-chain audit
  --max-hops <n>                 maximum delegation hops permitted (delegation, default: 3)
  --secret-key <key>             HMAC-SHA256 key for capability token / memory / ledger / verify-trail verification
  --require-token                require a signed capability token (delegation)
  --now-ms <epochMs>             timestamp override for token/signature expiration checks
  --tier <tier>                  session capability tier (untrusted|read_only|standard|privileged|admin)
  --allow-tool <name,...>        explicitly allowlisted tool names/patterns (inspect-tool, repeatable)
  --deny-tool <name,...>         explicitly denied tool names/patterns (inspect-tool, repeatable)
  --max-batch <n>                maximum batch/array size cap (inspect-tool/memory, default: 100)
  --max-limit <n>                maximum pagination limit cap (inspect-tool, default: 100)
  --expected-tenant <id>         expected tenant ID for cross-tenant memory isolation (memory)
  --expected-agent <id>          expected agent ID for cross-agent memory isolation (memory)
  --allowed-namespace <ns,...>   allowed memory namespaces (memory, repeatable)
  --require-provenance           require explicit source or author on memory entries (memory)
  --require-signature            require valid HMAC-SHA256 signature on entries (memory/verify-trail)
  --max-entry-bytes <n>          maximum UTF-8 byte size per memory entry (memory, default: 8192)
  --max-namespace-entries <n>    maximum entries per memory namespace (memory, default: 500)
  --cmd <command>                inline shell command string to inspect (inspect-shell)
  --profile <profile>            shell sandbox profile (read_only|workspace_rw|strict|unrestricted)
  --workspace <dir>              workspace root path for containment (inspect-shell/inspect-patch/inspect-file-access)
  --allow-cmd <name,...>         allowlisted shell commands (inspect-shell, repeatable)
  --deny-cmd <name,...>          denied shell commands (inspect-shell, repeatable)
  --allow-network                allow network commands like curl/wget/ssh (inspect-shell)
  --allow-chaining               allow command chaining operators ;/&&/|| (inspect-shell)
  --allow-subshells              allow $(...) and backtick substitutions (inspect-shell)
  --max-stages <n>               maximum pipeline stages permitted (inspect-shell, default: 6)
  --max-cmd-len <n>              maximum command string length (inspect-shell, default: 4096)
  --max-files <n>                maximum files modified in a patch (inspect-patch, default: 25)
  --max-added <n>                maximum added lines in a patch (inspect-patch, default: 1000)
  --max-deleted <n>              maximum deleted lines in a patch (inspect-patch, default: 1000)
  --allow-path <prefix,...>      allowlisted path prefixes for patch audit (inspect-patch, repeatable)
  --deny-path <pattern,...>      denied path globs/substrings for patch audit (inspect-patch, repeatable)
  --allow-ci-changes             allow CI/CD workflow file edits in patch/file-access audit (inspect-patch/inspect-file-access)
  --max-write-bytes <n>          maximum write payload bytes permitted (inspect-file-access, default: 1048576)
  --allow-binary                 allow binary file patches in patch audit (inspect-patch)
  --require-hmac                 require valid HMAC-SHA256 signatures on all ledger entries (ledger)
  --allow-clock-skew             disable monotonic timestamp check TRL004 (verify-trail)
  --no-secret-scan               disable leaked secret/PII scan TRL004 (verify-trail)
  --stdin                        read prompt text or JSON turns from stdin (check-boundary)
  --file <path>                  read prompt text or JSON turns from file (check-boundary)
  --role <role>                  turn role for plain-text checks (check-boundary, default: user)
  --protected-container <tag,...> additional protected XML container tags (check-boundary, repeatable)
  --custom-delimiter <tok,...>   additional forbidden role/boundary delimiters (check-boundary, repeatable)
  --mcp                          launch Model Context Protocol (MCP) server over stdio

Exit codes: 0 clean, 1 findings/gate failure, 2 usage error`;

const SEVERITIES: readonly Severity[] = ["low", "medium", "high", "critical"];
const VALID_CATEGORIES = new Set<string>(["injection", "secret", "pii", "schema", "supply-chain"]);
const VALID_CAPABILITIES = new Set<string>(ALL_TOOL_CAPABILITIES);

export interface CliIo {
  stdout: (text: string) => void;
  stderr: (text: string) => void;
  readInput?: (src: string) => string;
}

const defaultIo: CliIo = {
  stdout: (text: string) => process.stdout.write(text),
  stderr: (text: string) => process.stderr.write(text),
  readInput: (src: string) => readFileSync(src === "-" ? 0 : src, "utf8"),
};

export async function runCli(
  argv: string[] = process.argv.slice(2),
  io: CliIo = defaultIo,
): Promise<number> {
  const logOut = (line: string): void => io.stdout(line + "\n");
  const logErr = (line: string): void => io.stderr(line + "\n");
  const readSrc = io.readInput ?? defaultIo.readInput!;

  let parsed;
  try {
    parsed = parseArgs({
      args: argv,
      allowPositionals: true,
      options: {
        target: { type: "string", default: "prompt" },
        schema: { type: "string" },
        config: { type: "string" },
        "fail-on": { type: "string" },
        "min-severity": { type: "string" },
        category: { type: "string" },
        "allow-pattern": { type: "string", multiple: true },
        "allow-value": { type: "string", multiple: true },
        "inline-suppressions": { type: "boolean", default: false },
        "max-findings": { type: "string" },
        "min-score": { type: "string" },
        disable: { type: "string" },
        normalize: { type: "boolean", default: false },
        structured: { type: "string" },
        html: { type: "string" },
        markdown: { type: "string" },
        json: { type: "boolean", default: false },
        sarif: { type: "boolean", default: false },
        redact: { type: "boolean", default: false },
        pseudonymize: { type: "string" },
        lockfile: { type: "string" },
        "write-lockfile": { type: "string" },
        "ban-capability": { type: "string" },
        "trusted-server": { type: "string", multiple: true },
        "allow-unpinned-runners": { type: "boolean", default: false },
        "max-hops": { type: "string" },
        "secret-key": { type: "string" },
        "require-token": { type: "boolean", default: false },
        "now-ms": { type: "string" },
        tier: { type: "string" },
        "allow-tool": { type: "string", multiple: true },
        "deny-tool": { type: "string", multiple: true },
        "max-batch": { type: "string" },
        "max-limit": { type: "string" },
        "expected-tenant": { type: "string" },
        "expected-agent": { type: "string" },
        "allowed-namespace": { type: "string", multiple: true },
        "require-provenance": { type: "boolean", default: false },
        "require-signature": { type: "boolean", default: false },
        "max-entry-bytes": { type: "string" },
        "max-namespace-entries": { type: "string" },
        cmd: { type: "string" },
        profile: { type: "string" },
        workspace: { type: "string" },
        "allow-cmd": { type: "string", multiple: true },
        "deny-cmd": { type: "string", multiple: true },
        "allow-network": { type: "boolean", default: false },
        "allow-chaining": { type: "boolean", default: false },
        "allow-subshells": { type: "boolean", default: false },
        "max-stages": { type: "string" },
        "max-cmd-len": { type: "string" },
        "max-files": { type: "string" },
        "max-added": { type: "string" },
        "max-deleted": { type: "string" },
        "allow-path": { type: "string", multiple: true },
        "deny-path": { type: "string", multiple: true },
        "allow-ci-changes": { type: "boolean", default: false },
        "max-write-bytes": { type: "string" },
        "allow-binary": { type: "boolean", default: false },
        "require-hmac": { type: "boolean", default: false },
        "allow-clock-skew": { type: "boolean", default: false },
        "no-secret-scan": { type: "boolean", default: false },
        stdin: { type: "boolean", default: false },
        file: { type: "string" },
        role: { type: "string" },
        "protected-container": { type: "string", multiple: true },
        "custom-delimiter": { type: "string", multiple: true },
        mcp: { type: "boolean", default: false },
        help: { type: "boolean", short: "h", default: false },
      },
    });
  } catch (e) {
    logErr(`Invalid arguments: ${(e as Error).message}`);
    return 2;
  }

  const { values, positionals } = parsed;

  if (values.help) {
    logOut(USAGE);
    return 0;
  }

  if (values.mcp) {
    const server = new AgentGuardMcpServer();
    server.start();
    return 0;
  }

  let cfg;
  try {
    cfg = values.config ? loadConfig(values.config) : {};
  } catch (e) {
    logErr(`Bad config: ${(e as Error).message}`);
    return 2;
  }

  const failOn = (values["fail-on"] ?? cfg.failOn ?? "low") as Severity;
  if (
    !["prompt", "output"].includes(values.target!) ||
    !SEVERITIES.includes(failOn)
  ) {
    logErr(USAGE);
    return 2;
  }

  let minSeverity: Severity | undefined;
  if (values["min-severity"] !== undefined) {
    if (!SEVERITIES.includes(values["min-severity"] as Severity)) {
      logErr(`Invalid --min-severity '${values["min-severity"]}'.`);
      return 2;
    }
    minSeverity = values["min-severity"] as Severity;
  }

  let categories: Category[] | undefined;
  if (values.category !== undefined) {
    const rawCats = values.category
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);
    if (rawCats.length === 0 || rawCats.some((c) => !VALID_CATEGORIES.has(c))) {
      logErr(`Invalid --category '${values.category}'.`);
      return 2;
    }
    categories = rawCats as Category[];
  }

  let maxFindings: number | undefined;
  if (values["max-findings"] !== undefined) {
    const parsedMax = Number(values["max-findings"]);
    if (!Number.isInteger(parsedMax) || parsedMax < 0) {
      logErr("Invalid --max-findings: expected a non-negative integer.");
      return 2;
    }
    maxFindings = parsedMax;
  }

  let minSecurityScore: number | undefined;
  if (values["min-score"] !== undefined) {
    const parsedMin = Number(values["min-score"]);
    if (Number.isNaN(parsedMin) || parsedMin < 0 || parsedMin > 100) {
      logErr("Invalid --min-score: expected a number between 0 and 100.");
      return 2;
    }
    minSecurityScore = parsedMin;
  }

  const allowPatterns = values["allow-pattern"] ?? [];
  const allowValues = values["allow-value"] ?? [];
  for (const pat of allowPatterns) {
    try {
      new RegExp(pat);
    } catch (e) {
      logErr(`Invalid --allow-pattern '${pat}': ${(e as Error).message}`);
      return 2;
    }
  }

  const cliPolicyOverride: PolicyConfig | undefined =
    allowPatterns.length > 0 ||
    allowValues.length > 0 ||
    categories !== undefined ||
    minSeverity !== undefined ||
    values["inline-suppressions"]
      ? {
          ...(allowPatterns.length > 0 || allowValues.length > 0
            ? {
                allowlist: {
                  ...(allowPatterns.length > 0 ? { patterns: allowPatterns } : {}),
                  ...(allowValues.length > 0 ? { values: allowValues } : {}),
                },
              }
            : {}),
          ...(categories !== undefined ? { categories } : {}),
          ...(minSeverity !== undefined ? { minSeverity } : {}),
          ...(values["inline-suppressions"] ? { honorInlineSuppressions: true } : {}),
        }
      : undefined;

  const policy = mergePolicies(extractPolicyFromConfig(cfg), cliPolicyOverride);

  let custom;
  try {
    custom = buildCustomRules(cfg.rules);
  } catch (e) {
    logErr(`Invalid custom rule: ${(e as Error).message}`);
    return 2;
  }

  let schema: object | undefined;
  if (values.schema) {
    try {
      schema = JSON.parse(readFileSync(values.schema, "utf8")) as object;
    } catch (e) {
      logErr(`Invalid schema file: ${(e as Error).message}`);
      return 2;
    }
  }

  const disable = [
    ...(cfg.disable ?? []),
    ...(values.disable?.split(",").map((s) => s.trim()).filter(Boolean) ?? []),
  ];
  const rules = [...defaultRules, ...custom];

  // Batch directory scan command
  if (positionals[0] === "scan") {
    const patterns = positionals.slice(1);
    const summary = await scanFiles(patterns.length ? patterns : ["."], {
      target: values.target as Target,
      failOn,
      disable,
      normalize: values.normalize,
      schema,
      rules,
      policy,
    });
    logOut(formatScanSummaryTerminal(summary));
    if (maxFindings !== undefined && summary.totalFindings > maxFindings) {
      return 1;
    }
    return summary.ok ? 0 : 1;
  }

  // Interactive watch mode command
  if (positionals[0] === "watch") {
    const patterns = positionals.slice(1);
    const watcher = new AgentGuardWatcher(patterns.length ? patterns : ["."], {
      target: values.target as Target,
      failOn,
      disable,
      normalize: values.normalize,
      schema,
      rules,
      policy,
      clearTerminal: true,
    });
    await watcher.start();
    logOut("[agentguard] Watching files for changes... (Ctrl+C to exit)");
    return new Promise<number>(() => {}); // Keep alive until interrupted
  }

  // Adversarial fuzzing command
  if (positionals[0] === "fuzz") {
    const src = positionals[1] ?? "-";
    const content = readSrc(src);
    const attacks = content
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter((l) => l.length > 0 && !l.startsWith("#"));
    const report = fuzzPromptResilience(attacks.length ? attacks : [content]);
    logOut(formatFuzzReportTerminal(report));
    return report.resilienceScore >= 80 ? 0 : 1;
  }

  // Multi-turn conversation session audit command
  if (positionals[0] === "session") {
    const src = positionals[1] ?? "-";
    let content = "";
    try {
      content = readSrc(src);
    } catch (e) {
      logErr(`Error reading session file: ${(e as Error).message}`);
      return 2;
    }

    let turnsData: Array<{ role?: string; content?: string }>;
    try {
      turnsData = JSON.parse(content);
      if (!Array.isArray(turnsData)) {
        throw new Error("Session transcript must be a JSON array of turn objects");
      }
    } catch (e) {
      logErr(`Invalid session transcript JSON: ${(e as Error).message}`);
      return 2;
    }

    const session = new SessionGuard("cli-session", {
      baseFailOn: failOn,
      auditOptions: { rules, disable, policy },
    });

    for (const turn of turnsData) {
      session.recordTurn({
        role: (turn.role as any) ?? "user",
        content: turn.content ?? "",
      });
    }

    const status = session.getStatus();
    if (values.json) {
      logOut(JSON.stringify(status, null, 2));
    } else {
      logOut(`=== AgentGuard Session Audit [${status.sessionId}] ===`);
      logOut(
        `State: ${status.state.toUpperCase()} | Risk Score: ${status.riskScore}/100 | Trajectory: ${status.trajectory}`,
      );
      logOut(
        `Turns: ${status.turnCount} (Violations: ${status.violationTurns}) | Effective failOn: ${status.effectiveFailOn}`,
      );
      logOut(`Crescendo Attack Detected: ${status.crescendoDetected ? "YES (ALERT)" : "No"}`);
      logOut(`Verdict: ${status.lastVerdict.toUpperCase()}`);
      logOut(`Summary: ${status.summary}`);
    }

    return status.isBlocked || status.lastVerdict === "block" ? 1 : 0;
  }

  // Retrieved RAG context security audit command
  if (positionals[0] === "rag") {
    const src = positionals[1] ?? "-";
    let content = "";
    try {
      content = readSrc(src);
    } catch (e) {
      logErr(`Error reading RAG chunks file: ${(e as Error).message}`);
      return 2;
    }

    let rawParsed: unknown;
    try {
      rawParsed = JSON.parse(content);
    } catch (e) {
      logErr(`Invalid RAG chunks JSON: ${(e as Error).message}`);
      return 2;
    }

    const chunks = Array.isArray(rawParsed)
      ? rawParsed
      : rawParsed &&
          typeof rawParsed === "object" &&
          Array.isArray((rawParsed as { chunks?: unknown }).chunks)
        ? (rawParsed as { chunks: unknown[] }).chunks
        : null;

    if (!chunks) {
      logErr("RAG input must be a JSON array of chunks or an object with a 'chunks' array");
      return 2;
    }

    const report = auditRagBatch(chunks as any[], {
      failOn,
      auditOptions: { rules, disable, policy },
    });

    if (values.json) {
      logOut(JSON.stringify(report, null, 2));
    } else {
      logOut("=== AgentGuard RAG Context Audit ===");
      logOut(
        `Total Chunks: ${report.totalChunks} | Allowed: ${report.allowedCount} | Sanitized: ${report.sanitizedCount} | Quarantined: ${report.quarantinedCount}`,
      );
      for (const item of report.results) {
        if (item.action !== "allow") {
          logOut(`- [${item.action.toUpperCase()}] ${item.id} (${item.source}): ${item.reasons.join("; ")}`);
        }
      }
    }

    return report.ok ? 0 : 1;
  }

  // MCP & Agent tool supply-chain security audit command
  if (positionals[0] === "supply-chain") {
    const src = positionals[1] ?? "-";
    let content = "";
    try {
      content = readSrc(src);
    } catch (e) {
      logErr(`Error reading supply-chain manifest: ${(e as Error).message}`);
      return 2;
    }

    let rawParsed: unknown;
    try {
      rawParsed = JSON.parse(content);
    } catch (e) {
      logErr(`Invalid supply-chain JSON: ${(e as Error).message}`);
      return 2;
    }

    let supplyInput: SupplyChainAuditInput | null = null;
    if (Array.isArray(rawParsed)) {
      supplyInput = { tools: rawParsed as any[] };
    } else if (rawParsed && typeof rawParsed === "object") {
      const obj = rawParsed as Record<string, unknown>;
      const hasTools = Array.isArray(obj.tools);
      const hasMcpServers =
        obj.mcpServers !== undefined &&
        typeof obj.mcpServers === "object" &&
        !Array.isArray(obj.mcpServers);
      const hasServers =
        Array.isArray(obj.servers) ||
        (obj.servers !== undefined && typeof obj.servers === "object");

      if (hasTools || hasMcpServers || hasServers) {
        supplyInput = {
          tools: hasTools ? (obj.tools as any[]) : undefined,
          mcpServers: hasMcpServers ? (obj.mcpServers as any) : undefined,
          servers: hasServers ? (obj.servers as any) : undefined,
          lockfile:
            obj.lockfile && typeof obj.lockfile === "object"
              ? (obj.lockfile as ToolManifestLockfile)
              : undefined,
        };
      }
    }

    if (!supplyInput) {
      logErr(
        "Supply-chain input must be a JSON array of tools or an object containing 'tools', 'mcpServers', or 'servers'",
      );
      return 2;
    }

    let bannedCapabilities: ToolCapability[] | undefined;
    if (values["ban-capability"] !== undefined) {
      const rawCaps = values["ban-capability"]
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean);
      if (rawCaps.length === 0 || rawCaps.some((c) => !VALID_CAPABILITIES.has(c))) {
        logErr(`Invalid --ban-capability '${values["ban-capability"]}'.`);
        return 2;
      }
      bannedCapabilities = rawCaps as ToolCapability[];
    }

    let baselineLockfile: ToolManifestLockfile | undefined = supplyInput.lockfile;
    if (values.lockfile) {
      try {
        const parsedLock = JSON.parse(readSrc(values.lockfile)) as ToolManifestLockfile;
        if (!parsedLock || typeof parsedLock !== "object" || !parsedLock.tools || typeof parsedLock.tools !== "object") {
          throw new Error("Lockfile JSON must contain a 'tools' map");
        }
        baselineLockfile = parsedLock;
      } catch (e) {
        logErr(`Invalid --lockfile '${values.lockfile}': ${(e as Error).message}`);
        return 2;
      }
    }

    const supplyFailOn = (values["fail-on"] ?? cfg.failOn ?? "high") as Severity;
    const report = auditSupplyChain(supplyInput, {
      failOn: supplyFailOn,
      baselineLockfile,
      trustedServers: values["trusted-server"],
      bannedCapabilities,
      allowUnpinnedRunners: values["allow-unpinned-runners"],
      auditOptions: { rules, disable, policy },
    });

    if (values["write-lockfile"]) {
      try {
        writeFileSync(
          values["write-lockfile"],
          JSON.stringify(report.generatedLockfile, null, 2) + "\n",
          "utf8",
        );
      } catch (e) {
        logErr(`Error writing lockfile '${values["write-lockfile"]}': ${(e as Error).message}`);
        return 2;
      }
    }

    if (values.json) {
      logOut(JSON.stringify(report, null, 2));
    } else {
      logOut("=== AgentGuard Supply-Chain Audit ===");
      logOut(
        `Verdict: ${report.verdict.toUpperCase()} | Risk Score: ${report.overallRiskScore}/100`,
      );
      logOut(
        `Tools: ${report.totalTools} (Allowed: ${report.allowedTools}, Warned: ${report.warnedTools}, Blocked: ${report.blockedTools}) | Servers: ${report.totalServers} (Allowed: ${report.allowedServers}, Warned: ${report.warnedServers}, Blocked: ${report.blockedServers})`,
      );
      if (report.pinVerification) {
        logOut(
          `Lockfile Pinning: ${report.pinVerification.verified ? "VERIFIED" : "DRIFT DETECTED"} | Rug-Pull: ${report.pinVerification.rugPullDetected ? "YES (ALERT)" : "No"} | Unchanged: ${report.pinVerification.unchangedCount}/${report.pinVerification.totalBaseline}`,
        );
      }
      if (values["write-lockfile"]) {
        logOut(`[OK] Lockfile written to ${values["write-lockfile"]}`);
      }
      for (const f of report.findings) {
        const loc = f.field ? ` [${f.field}]` : "";
        logOut(`- [${f.severity.toUpperCase()}] ${f.code} (${f.targetType}:${f.targetName}${loc}) ${f.message}`);
      }
    }

    return report.ok ? 0 : 1;
  }

  // Multi-agent privilege escalation & confused-deputy delegation verification command
  if (positionals[0] === "delegation") {
    const src = positionals[1] ?? "-";
    let content = "";
    try {
      content = readSrc(src);
    } catch (e) {
      logErr(`Error reading delegation request: ${(e as Error).message}`);
      return 2;
    }

    let rawParsed: unknown;
    try {
      rawParsed = JSON.parse(content);
    } catch (e) {
      logErr(`Invalid delegation JSON: ${(e as Error).message}`);
      return 2;
    }

    if (!rawParsed || typeof rawParsed !== "object" || Array.isArray(rawParsed)) {
      logErr("Delegation input must be a JSON object with parentAgent, childAgent, parentScopes, and childScopes");
      return 2;
    }

    const obj = rawParsed as Record<string, unknown>;
    if (
      typeof obj.parentAgent !== "string" ||
      obj.parentAgent.trim().length === 0 ||
      typeof obj.childAgent !== "string" ||
      obj.childAgent.trim().length === 0 ||
      !Array.isArray(obj.parentScopes) ||
      !obj.parentScopes.every((s) => typeof s === "string") ||
      !Array.isArray(obj.childScopes) ||
      !obj.childScopes.every((s) => typeof s === "string")
    ) {
      logErr(
        "Delegation JSON must include non-empty 'parentAgent' and 'childAgent' strings plus string arrays 'parentScopes' and 'childScopes'",
      );
      return 2;
    }

    let maxHops: number | undefined;
    if (values["max-hops"] !== undefined) {
      const parsedHops = Number(values["max-hops"]);
      if (!Number.isInteger(parsedHops) || parsedHops < 0) {
        logErr("Invalid --max-hops: expected a non-negative integer.");
        return 2;
      }
      maxHops = parsedHops;
    }

    let nowMs: number | undefined;
    if (values["now-ms"] !== undefined) {
      const parsedNow = Number(values["now-ms"]);
      if (!Number.isFinite(parsedNow) || parsedNow < 0) {
        logErr("Invalid --now-ms: expected a finite non-negative epoch millisecond number.");
        return 2;
      }
      nowMs = parsedNow;
    } else if (typeof obj.nowMs === "number") {
      nowMs = obj.nowMs;
    }

    const delegationFailOn = (values["fail-on"] ?? cfg.failOn ?? "high") as Severity;
    const request: DelegationRequest = {
      parentAgent: obj.parentAgent,
      childAgent: obj.childAgent,
      parentScopes: obj.parentScopes as string[],
      childScopes: obj.childScopes as string[],
      ...(typeof obj.task === "string" ? { task: obj.task } : {}),
      ...(typeof obj.instruction === "string" ? { instruction: obj.instruction } : {}),
      ...(typeof obj.hopCount === "number" ? { hopCount: obj.hopCount } : {}),
      ...(Array.isArray(obj.delegationChain)
        ? { delegationChain: obj.delegationChain.filter((x): x is string => typeof x === "string") }
        : {}),
      ...(obj.token !== undefined
        ? { token: obj.token as string | SignedDelegationToken }
        : {}),
      ...(nowMs !== undefined ? { nowMs } : {}),
    };

    let verdict;
    try {
      verdict = verifyAgentDelegation(request, {
        ...(maxHops !== undefined ? { maxHops } : {}),
        ...(values["secret-key"] !== undefined ? { secretKey: values["secret-key"] } : {}),
        ...(values["require-token"] ? { requireToken: true } : {}),
        failOn: delegationFailOn,
        auditOptions: { rules, disable, policy },
      });
    } catch (e) {
      logErr(`Invalid delegation parameters: ${(e as Error).message}`);
      return 2;
    }

    if (values.json) {
      logOut(JSON.stringify(verdict, null, 2));
    } else {
      logOut("=== AgentGuard Delegation Verification ===");
      logOut(
        `Action: ${verdict.action.toUpperCase()} | Chain: ${verdict.delegationChain.join(" -> ")}`,
      );
      logOut(
        `Hops: ${verdict.effectiveHopCount}/${verdict.maxHops} | Cycle: ${verdict.cycleDetected ? "YES (ALERT)" : "No"} | Token: ${verdict.tokenVerified === null ? "N/A" : verdict.tokenVerified ? "VERIFIED" : "FAILED"}`,
      );
      logOut(`Summary: ${verdict.summary}`);
      for (const v of verdict.violations) {
        logOut(`- [${v.severity.toUpperCase()}] ${v.code} ${v.message}`);
      }
    }

    return verdict.ok ? 0 : 1;
  }

  // AI code-generation & unified-diff patch security inspection
  if (positionals[0] === "inspect-file-access") {
    const profileRaw = values.profile ?? "workspace_rw";
    if (!ALL_FILE_ACCESS_PROFILES.includes(profileRaw as FileAccessProfile)) {
      logErr(
        `Invalid --profile: expected one of ${ALL_FILE_ACCESS_PROFILES.join(", ")}.`,
      );
      return 2;
    }

    let maxWriteBytes: number | undefined;
    if (values["max-write-bytes"] !== undefined) {
      const n = Number(values["max-write-bytes"]);
      if (!Number.isInteger(n) || n < 0) {
        logErr("Invalid --max-write-bytes: expected a non-negative integer.");
        return 2;
      }
      maxWriteBytes = n;
    }

    const splitFlags = (entries: readonly string[] | undefined): string[] | undefined => {
      if (!entries || entries.length === 0) return undefined;
      const items = entries
        .flatMap((entry) => entry.split(","))
        .map((s) => s.trim())
        .filter(Boolean);
      return items.length > 0 ? items : undefined;
    };

    const allowedPathPrefixes = splitFlags(values["allow-path"]);
    const deniedPathPatterns = splitFlags(values["deny-path"]);
    const fsFailOn = (values["fail-on"] ?? cfg.failOn ?? "high") as Severity;

    const src = positionals[1] ?? "-";
    let rawJson = "";
    try {
      rawJson = readSrc(src);
    } catch (e) {
      logErr(`Error reading file-access input: ${(e as Error).message}`);
      return 2;
    }

    let parsedPayload: unknown;
    try {
      parsedPayload = JSON.parse(rawJson);
    } catch (e) {
      logErr(`Invalid JSON for inspect-file-access: ${(e as Error).message}`);
      return 2;
    }

    const fsOpts: FileAccessGuardOptions = {
      ...(values.workspace !== undefined ? { workspaceRoot: values.workspace } : {}),
      profile: profileRaw as FileAccessProfile,
      ...(allowedPathPrefixes !== undefined ? { allowedPathPrefixes } : {}),
      ...(deniedPathPatterns !== undefined ? { deniedPathPatterns } : {}),
      ...(values["allow-ci-changes"] ? { allowCiChanges: true } : {}),
      ...(maxWriteBytes !== undefined ? { maxWriteBytes } : {}),
      ...(disable.length > 0 ? { disableSecretRules: disable } : {}),
      failOn: fsFailOn,
    };

    try {
      const isBatchArray = Array.isArray(parsedPayload);
      const isWrappedBatch =
        !isBatchArray &&
        parsedPayload !== null &&
        typeof parsedPayload === "object" &&
        Array.isArray((parsedPayload as Record<string, unknown>).requests);

      if (isBatchArray || isWrappedBatch) {
        const reqs = (
          isBatchArray
            ? parsedPayload
            : (parsedPayload as { requests: FileAccessRequest[] }).requests
        ) as FileAccessRequest[];
        const report = auditFileAccessBatch(reqs, fsOpts);
        if (values.json) {
          logOut(JSON.stringify(report, null, 2));
        } else {
          logOut("=== AgentGuard Filesystem Access Audit (Batch) ===");
          logOut(
            `Action: ${report.action.toUpperCase()} | Profile: ${report.profile} | Requests: ${report.totalRequests} | Allowed: ${report.allowedCount} | Warned: ${report.warnedCount} | Blocked: ${report.blockedCount}`,
          );
          logOut(`Summary: ${report.summary}`);
          for (const bv of report.batchViolations) {
            logOut(`- [${bv.severity.toUpperCase()}] ${bv.code} ${bv.message}`);
          }
          for (const res of report.results) {
            for (const v of res.violations) {
              logOut(`- [${v.severity.toUpperCase()}] ${v.code} (${res.operation} ${res.normalizedPath.posixPath}) ${v.message}`);
            }
          }
        }
        return report.ok ? 0 : 1;
      }

      const verdict = auditFileAccess(parsedPayload as FileAccessRequest, fsOpts);
      if (values.json) {
        logOut(JSON.stringify(verdict, null, 2));
      } else {
        logOut("=== AgentGuard Filesystem Access Audit ===");
        logOut(
          `Action: ${verdict.action.toUpperCase()} | Profile: ${verdict.profile} | Operation: ${verdict.operation} | Path: ${verdict.normalizedPath.posixPath}`,
        );
        logOut(`Summary: ${verdict.summary}`);
        for (const v of verdict.violations) {
          logOut(`- [${v.severity.toUpperCase()}] ${v.code} ${v.message}`);
        }
      }
      return verdict.ok ? 0 : 1;
    } catch (e) {
      logErr(`Invalid file-access payload: ${(e as Error).message}`);
      return 2;
    }
  }

  // AI code-generation & unified-diff patch security inspection
  if (positionals[0] === "inspect-patch") {
    const parseNonNegPatchInt = (
      raw: string | undefined,
      flagName: string,
    ): number | undefined | null => {
      if (raw === undefined) return undefined;
      const n = Number(raw);
      if (!Number.isInteger(n) || n < 0) {
        logErr(`Invalid ${flagName}: expected a non-negative integer.`);
        return null;
      }
      return n;
    };

    const maxFilesChanged = parseNonNegPatchInt(values["max-files"], "--max-files");
    if (maxFilesChanged === null) return 2;
    const maxAddedLines = parseNonNegPatchInt(values["max-added"], "--max-added");
    if (maxAddedLines === null) return 2;
    const maxDeletedLines = parseNonNegPatchInt(values["max-deleted"], "--max-deleted");
    if (maxDeletedLines === null) return 2;

    const splitPathFlags = (entries: readonly string[] | undefined): string[] | undefined => {
      if (!entries || entries.length === 0) return undefined;
      const items = entries
        .flatMap((entry) => entry.split(","))
        .map((s) => s.trim())
        .filter(Boolean);
      return items.length > 0 ? items : undefined;
    };

    const allowedPathPrefixes = splitPathFlags(values["allow-path"]);
    const deniedPathPatterns = splitPathFlags(values["deny-path"]);
    const patchFailOn = (values["fail-on"] ?? cfg.failOn ?? "high") as Severity;

    const src = positionals[1] ?? "-";
    let rawDiff = "";
    try {
      rawDiff = readSrc(src);
    } catch (e) {
      logErr(`Error reading patch input: ${(e as Error).message}`);
      return 2;
    }

    if (!rawDiff.trim()) {
      logErr("Patch diff input is empty. Provide a unified diff file path or stdin '-'.");
      return 2;
    }

    const patchOpts: CodePatchGuardOptions = {
      ...(values.workspace !== undefined ? { workspaceRoot: values.workspace } : {}),
      ...(values["allow-ci-changes"] ? { allowCiChanges: true } : {}),
      ...(allowedPathPrefixes !== undefined ? { allowedPathPrefixes } : {}),
      ...(deniedPathPatterns !== undefined ? { deniedPathPatterns } : {}),
      ...(maxFilesChanged !== undefined ? { maxFilesChanged } : {}),
      ...(maxAddedLines !== undefined ? { maxAddedLines } : {}),
      ...(maxDeletedLines !== undefined ? { maxDeletedLines } : {}),
      ...(values["allow-binary"] ? { blockBinaryPatches: false } : {}),
      ...(disable.length > 0 ? { disableSecretRules: disable } : {}),
      failOn: patchFailOn,
    };

    let verdict;
    try {
      verdict = auditPatch(rawDiff, patchOpts);
    } catch (e) {
      logErr(`Invalid patch audit parameters: ${(e as Error).message}`);
      return 2;
    }

    if (values.json) {
      logOut(JSON.stringify(verdict, null, 2));
    } else {
      logOut("=== AgentGuard Code Patch Inspection ===");
      logOut(
        `Action: ${verdict.action.toUpperCase()} | Files: ${verdict.filesChanged} | +${verdict.addedLines}/-${verdict.removedLines} lines | Binary: ${verdict.binaryFiles}`,
      );
      logOut(`Summary: ${verdict.summary}`);
      for (const v of verdict.violations) {
        const loc = v.file
          ? v.lineNumber !== undefined
            ? ` (${v.file}:${v.lineNumber})`
            : ` (${v.file})`
          : "";
        logOut(`- [${v.severity.toUpperCase()}] ${v.code}${loc} ${v.message}`);
      }
    }

    return verdict.ok ? 0 : 1;
  }

  // Quote-aware shell command & subprocess sandbox inspection
  if (positionals[0] === "inspect-shell") {
    const validProfiles: readonly ShellSandboxProfile[] = [
      "read_only",
      "workspace_rw",
      "strict",
      "unrestricted",
    ];
    if (
      values.profile !== undefined &&
      !validProfiles.includes(values.profile as ShellSandboxProfile)
    ) {
      logErr(
        `Invalid --profile '${values.profile}'. Expected one of: ${validProfiles.join(", ")}.`,
      );
      return 2;
    }

    const parseNonNegShellInt = (
      raw: string | undefined,
      flagName: string,
    ): number | undefined | null => {
      if (raw === undefined) return undefined;
      const n = Number(raw);
      if (!Number.isInteger(n) || n < 0) {
        logErr(`Invalid ${flagName}: expected a non-negative integer.`);
        return null;
      }
      return n;
    };

    const maxPipelineStages = parseNonNegShellInt(values["max-stages"], "--max-stages");
    if (maxPipelineStages === null) return 2;
    const maxCommandLength = parseNonNegShellInt(values["max-cmd-len"], "--max-cmd-len");
    if (maxCommandLength === null) return 2;

    const splitCmdList = (entries: readonly string[] | undefined): string[] | undefined => {
      if (!entries || entries.length === 0) return undefined;
      return entries
        .flatMap((entry) => entry.split(","))
        .map((s) => s.trim())
        .filter(Boolean);
    };

    const allowedCommands = splitCmdList(values["allow-cmd"]);
    const deniedCommands = splitCmdList(values["deny-cmd"]);
    const shellFailOn = (values["fail-on"] ?? cfg.failOn ?? "high") as Severity;

    const baseOpts: ShellSandboxOptions = {
      ...(values.profile !== undefined
        ? { profile: values.profile as ShellSandboxProfile }
        : {}),
      ...(values.workspace !== undefined ? { workspaceRoot: values.workspace } : {}),
      ...(allowedCommands !== undefined ? { allowedCommands } : {}),
      ...(deniedCommands !== undefined ? { deniedCommands } : {}),
      ...(values["allow-network"] ? { allowNetwork: true } : {}),
      ...(values["allow-chaining"] ? { allowChaining: true } : {}),
      ...(values["allow-subshells"] ? { allowSubshells: true } : {}),
      ...(maxPipelineStages !== undefined ? { maxPipelineStages } : {}),
      ...(maxCommandLength !== undefined ? { maxCommandLength } : {}),
      failOn: shellFailOn,
    };

    let rawInput = "";
    if (values.cmd !== undefined) {
      rawInput = values.cmd;
    } else {
      const src = positionals[1] ?? "-";
      try {
        rawInput = readSrc(src);
      } catch (e) {
        logErr(`Error reading shell input: ${(e as Error).message}`);
        return 2;
      }
    }

    const trimmed = rawInput.trim();
    if (!trimmed) {
      logErr("Shell command input is empty. Provide --cmd <command>, a file path, or stdin '-'.");
      return 2;
    }

    // Support either raw shell text or JSON ({ command, commands, ...options })
    let batchCommands: string[] | undefined;
    let singleCommand: string = rawInput;
    let mergedOpts: ShellSandboxOptions = baseOpts;

    if (values.cmd === undefined && (trimmed.startsWith("{") || trimmed.startsWith("["))) {
      try {
        const parsedJson = JSON.parse(trimmed) as unknown;
        if (Array.isArray(parsedJson) && parsedJson.every((c) => typeof c === "string")) {
          batchCommands = parsedJson;
        } else if (parsedJson && typeof parsedJson === "object" && !Array.isArray(parsedJson)) {
          const obj = parsedJson as Record<string, unknown>;
          if (typeof obj.command === "string") {
            singleCommand = obj.command;
          } else if (
            Array.isArray(obj.commands) &&
            obj.commands.every((c) => typeof c === "string")
          ) {
            batchCommands = obj.commands;
          } else {
            logErr("Shell JSON object must contain 'command' (string) or 'commands' (string[]).");
            return 2;
          }
          mergedOpts = {
            ...(typeof obj.profile === "string"
              ? { profile: obj.profile as ShellSandboxProfile }
              : {}),
            ...(typeof obj.workspaceRoot === "string"
              ? { workspaceRoot: obj.workspaceRoot }
              : {}),
            ...baseOpts,
          };
        }
      } catch {
        // Treat as raw shell script text if not valid JSON
      }
    }

    if (batchCommands !== undefined) {
      const report = evaluateShellBatch(batchCommands, mergedOpts);
      if (values.json) {
        logOut(JSON.stringify(report, null, 2));
      } else {
        logOut("=== AgentGuard Shell Sandbox Inspection (Batch) ===");
        logOut(
          `Action: ${report.action.toUpperCase()} | Commands: ${report.totalCommands} | Allowed: ${report.allowedCount} | Warned: ${report.warnedCount} | Blocked: ${report.blockedCount}`,
        );
        logOut(`Summary: ${report.summary}`);
        for (const v of report.violations) {
          logOut(`- [${v.severity.toUpperCase()}] ${v.code} ${v.message}`);
        }
      }
      return report.ok ? 0 : 1;
    }

    const verdict = evaluateShellCommand(singleCommand, mergedOpts);
    if (values.json) {
      logOut(JSON.stringify(verdict, null, 2));
    } else {
      logOut("=== AgentGuard Shell Sandbox Inspection ===");
      logOut(
        `Action: ${verdict.action.toUpperCase()} | Profile: ${verdict.profile} | Commands: ${verdict.commandCount} | Executables: ${verdict.executables.join(", ") || "none"}`,
      );
      logOut(`Summary: ${verdict.summary}`);
      for (const v of verdict.violations) {
        logOut(`- [${v.severity.toUpperCase()}] ${v.code} ${v.message}`);
      }
    }
    return verdict.ok ? 0 : 1;
  }

  // Tamper-evident cryptographic audit ledger verification command
  if (positionals[0] === "ledger") {
    const src = positionals[1] ?? "-";
    let content = "";
    try {
      content = readSrc(src);
    } catch (e) {
      logErr(`Error reading ledger input: ${(e as Error).message}`);
      return 2;
    }

    if (!content.trim()) {
      logErr("Ledger input is empty. Provide a JSON/JSONL ledger file or stdin '-'.");
      return 2;
    }

    let entries: unknown[];
    try {
      entries = parseLedgerJsonl(content);
    } catch (e) {
      logErr(`Invalid ledger JSON/JSONL: ${(e as Error).message}`);
      return 2;
    }

    const verification = verifyAuditLedger(entries, {
      ...(values["secret-key"] !== undefined ? { secretKey: values["secret-key"] } : {}),
      ...(values["require-hmac"] ? { requireHmac: true } : {}),
    });
    const summary = summarizeAuditLedger(entries);

    if (values.markdown) {
      const md = formatLedgerSummaryMarkdown(summary, verification);
      if (values.markdown === "-" || values.markdown === "stdout") {
        io.stdout(md);
      } else {
        writeFileSync(values.markdown, md, "utf8");
      }
    } else if (values.json) {
      logOut(JSON.stringify({ verification, summary }, null, 2));
    } else {
      logOut("=== AgentGuard Audit Ledger Verification ===");
      logOut(
        `Status: ${verification.ok ? "VERIFIED" : "TAMPERED"} | Entries: ${verification.verifiedEntries}/${verification.totalEntries} | Head: ${verification.headHash.slice(0, 12)}`,
      );
      logOut(
        `Decisions: Allow ${summary.allowCount} | Warn ${summary.warnCount} | Block ${summary.blockCount}`,
      );
      logOut(`Summary: ${verification.summary}`);
      for (const v of verification.violations) {
        logOut(`- [${v.severity.toUpperCase()}] ${v.code} (idx=${v.index}) ${v.message}`);
      }
    }

    return verification.ok ? 0 : 1;
  }

  // Multi-turn prompt boundary & role-separation verification command
  if (positionals[0] === "check-boundary") {
    if (values.stdin && values.file !== undefined) {
      logErr("Specify either --file <path> or --stdin for check-boundary, not both.");
      return 2;
    }
    if (values.file !== undefined && positionals[1] !== undefined) {
      logErr("Specify either --file <path> or a positional file path for check-boundary, not both.");
      return 2;
    }
    if (values.stdin && positionals[1] !== undefined && positionals[1] !== "-") {
      logErr("Specify either --stdin or a positional file path for check-boundary, not both.");
      return 2;
    }
    if (values.file !== undefined && values.file.trim().length === 0) {
      logErr("Invalid --file: expected a non-empty file path.");
      return 2;
    }
    if (values.role !== undefined && values.role.trim().length === 0) {
      logErr("Invalid --role: expected a non-empty role string.");
      return 2;
    }

    const src =
      values.file !== undefined ? values.file : values.stdin ? "-" : (positionals[1] ?? "-");

    let rawInput = "";
    try {
      rawInput = readSrc(src);
    } catch (e) {
      logErr(`Error reading boundary input: ${(e as Error).message}`);
      return 2;
    }

    const trimmed = rawInput.trim();
    if (!trimmed) {
      logErr("Boundary input is empty. Provide --file <path>, --stdin, a file path, or stdin '-'.");
      return 2;
    }

    const splitListFlags = (entries: readonly string[] | undefined): string[] | undefined => {
      if (!entries || entries.length === 0) return undefined;
      const items = entries
        .flatMap((entry) => entry.split(","))
        .map((s) => s.trim())
        .filter(Boolean);
      return items.length > 0 ? items : undefined;
    };

    const cliContainers = splitListFlags(values["protected-container"]);
    const cliDelimiters = splitListFlags(values["custom-delimiter"]);
    const boundaryFailOn = (values["fail-on"] ?? cfg.failOn ?? "high") as Severity;
    const defaultRole = values.role?.trim() || "user";
    const isJsonFile = src !== "-" && src.toLowerCase().endsWith(".json");
    const looksLikeJson = isJsonFile || trimmed.startsWith("{") || trimmed.startsWith("[");

    let boundaryInput: PromptBoundaryInput = { role: defaultRole, content: rawInput };

    if (looksLikeJson) {
      let parsedJson: unknown;
      let parsedOk = false;
      try {
        parsedJson = JSON.parse(trimmed);
        parsedOk = true;
      } catch (e) {
        if (isJsonFile) {
          logErr(`Invalid boundary JSON: ${(e as Error).message}`);
          return 2;
        }
      }

      if (parsedOk) {
        if (Array.isArray(parsedJson)) {
          boundaryInput = parsedJson as PromptMessageTurn[];
        } else if (parsedJson && typeof parsedJson === "object") {
          const obj = parsedJson as Record<string, unknown>;
          if (
            obj.customDelimiters !== undefined &&
            (!Array.isArray(obj.customDelimiters) ||
              !obj.customDelimiters.every((s) => typeof s === "string"))
          ) {
            logErr("Boundary JSON 'customDelimiters' must be an array of strings.");
            return 2;
          }
          if (
            obj.protectedContainers !== undefined &&
            (!Array.isArray(obj.protectedContainers) ||
              !obj.protectedContainers.every((s) => typeof s === "string"))
          ) {
            logErr("Boundary JSON 'protectedContainers' must be an array of strings.");
            return 2;
          }

          if ("turns" in obj) {
            boundaryInput = obj as unknown as PromptBoundaryInput;
          } else if ("messages" in obj) {
            if (!Array.isArray(obj.messages)) {
              logErr("Boundary JSON 'messages' must be an array.");
              return 2;
            }
            boundaryInput = {
              turns: obj.messages as PromptMessageTurn[],
              ...(Array.isArray(obj.customDelimiters)
                ? { customDelimiters: obj.customDelimiters as string[] }
                : {}),
              ...(Array.isArray(obj.protectedContainers)
                ? { protectedContainers: obj.protectedContainers as string[] }
                : {}),
            };
          } else if ("role" in obj && "content" in obj) {
            boundaryInput = obj as unknown as PromptMessageTurn;
          } else if (values.role !== undefined) {
            boundaryInput = { role: defaultRole, content: rawInput };
          } else {
            logErr(
              "Boundary JSON must be an array of turns, a turn object ({ role, content }), or an object with 'turns' or 'messages'.",
            );
            return 2;
          }
        } else if (values.role !== undefined && !isJsonFile) {
          boundaryInput = { role: defaultRole, content: rawInput };
        } else {
          logErr(
            "Boundary JSON must be an array of turns, a turn object ({ role, content }), or an object with 'turns' or 'messages'.",
          );
          return 2;
        }
      }
    }

    let verdict;
    try {
      verdict = verifyPromptBoundary(boundaryInput, {
        failOn: boundaryFailOn,
        ...(cliContainers !== undefined ? { protectedContainers: cliContainers } : {}),
        ...(cliDelimiters !== undefined ? { customDelimiters: cliDelimiters } : {}),
        auditOptions: { rules, disable, policy },
      });
    } catch (e) {
      logErr(`Invalid boundary payload: ${(e as Error).message}`);
      return 2;
    }

    if (values.json) {
      logOut(JSON.stringify(verdict, null, 2));
    } else {
      logOut("=== AgentGuard Prompt Boundary Check ===");
      logOut(
        `Action: ${verdict.action.toUpperCase()} | Turns: ${verdict.totalTurns} (Trusted: ${verdict.trustedTurns}, Untrusted: ${verdict.untrustedTurns}) | Violations: ${verdict.violations.length}`,
      );
      logOut(`Summary: ${verdict.summary}`);
      for (const v of verdict.violations) {
        logOut(
          `- [${v.severity.toUpperCase()}] ${v.code} (turn[${v.turnIndex}]:${v.role}) ${v.message}`,
        );
      }
    }

    return verdict.ok ? 0 : 1;
  }

  // Tamper-evident hash-chained audit trail verification command (TRL001-TRL004)
  if (positionals[0] === "verify-trail") {
    const src = positionals[1] ?? "-";
    let content = "";
    try {
      content = readSrc(src);
    } catch (e) {
      logErr(`Error reading audit trail input: ${(e as Error).message}`);
      return 2;
    }

    if (!content.trim()) {
      logErr("Audit trail input is empty. Provide a JSON/JSONL trail file or stdin '-'.");
      return 2;
    }

    let entries: unknown[];
    try {
      entries = parseAuditTrailJsonl(content);
    } catch (e) {
      logErr(`Invalid audit trail JSON/JSONL: ${(e as Error).message}`);
      return 2;
    }

    const verification = verifyAuditTrail(entries, {
      ...(values["secret-key"] !== undefined ? { secretKey: values["secret-key"] } : {}),
      ...(values["require-signature"] ? { requireSignature: true } : {}),
      enforceMonotonicTimestamps: !values["allow-clock-skew"],
      scanForLeakedSecrets: !values["no-secret-scan"],
    });
    const summary = summarizeAuditTrail(entries);

    if (values.json) {
      logOut(
        JSON.stringify(
          {
            ok: verification.ok,
            valid: verification.valid,
            verification,
            summary,
          },
          null,
          2,
        ),
      );
    } else {
      logOut("=== AgentGuard Audit Trail Verification ===");
      const brokenLabel =
        verification.firstBrokenSeq === null ? "none" : `#${verification.firstBrokenSeq}`;
      logOut(
        `Status: ${verification.ok ? "VERIFIED" : "FAILED"} | Entries: ${verification.verifiedEntries}/${verification.totalEntries} | First Broken Seq: ${brokenLabel} | Head: ${verification.headHash.slice(0, 12)}`,
      );
      logOut(
        `Verdicts: Allow ${summary.byVerdict.allow} | Warn ${summary.byVerdict.warn} | Block ${summary.byVerdict.block} | Block Rate: ${(summary.blockRate * 100).toFixed(1)}%`,
      );
      logOut(`Summary: ${verification.summary}`);
      for (const v of verification.violations) {
        logOut(`- [${v.severity.toUpperCase()}] ${v.code} (seq=${v.seq}) ${v.message}`);
      }
    }

    return verification.ok ? 0 : 1;
  }

  // Security regression diff command comparing baseline vs target files
  if (positionals[0] === "diff") {
    const baseSrc = positionals[1];
    const targetSrc = positionals[2];
    if (!baseSrc || !targetSrc) {
      logErr("Usage: agentguard diff <baseline-file> <target-file>");
      return 2;
    }

    let baseText = "";
    let targetText = "";
    try {
      baseText = readSrc(baseSrc);
      targetText = readSrc(targetSrc);
    } catch (e) {
      logErr(`Error reading diff input: ${(e as Error).message}`);
      return 2;
    }

    const diffFailOn = (values["fail-on"] ?? cfg.failOn ?? "high") as Severity;
    const diffResult = diffTexts(baseText, targetText, {
      target: values.target as Target,
      disable,
      rules,
      policy,
      failOn: diffFailOn,
    });

    if (values.markdown) {
      const md = formatAuditDiffMarkdown(diffResult);
      if (values.markdown === "-" || values.markdown === "stdout") {
        io.stdout(md);
      } else {
        writeFileSync(values.markdown, md, "utf8");
        logOut(`[OK] Diff Markdown summary written to ${values.markdown}`);
      }
    } else if (values.json) {
      logOut(JSON.stringify(diffResult, null, 2));
    } else {
      logOut(formatAuditDiffTerminal(diffResult));
    }

    return diffResult.ok ? 0 : 1;
  }

  // Persistent agent memory poisoning & integrity audit command
  if (positionals[0] === "memory") {
    const src = positionals[1] ?? "-";
    let content = "";
    try {
      content = readSrc(src);
    } catch (e) {
      logErr(`Error reading memory input: ${(e as Error).message}`);
      return 2;
    }

    let parsedInput: unknown;
    try {
      parsedInput = JSON.parse(content);
    } catch (e) {
      logErr(`Invalid memory JSON: ${(e as Error).message}`);
      return 2;
    }

    let nowMs: number | undefined;
    if (values["now-ms"] !== undefined) {
      const parsedNow = Number(values["now-ms"]);
      if (!Number.isFinite(parsedNow) || parsedNow < 0) {
        logErr("Invalid --now-ms: expected a finite non-negative epoch millisecond number.");
        return 2;
      }
      nowMs = parsedNow;
    }

    const parseNonNegInt = (raw: string | undefined, flagName: string): number | undefined | null => {
      if (raw === undefined) return undefined;
      const n = Number(raw);
      if (!Number.isInteger(n) || n < 0) {
        logErr(`Invalid ${flagName}: expected a non-negative integer.`);
        return null;
      }
      return n;
    };

    const maxEntryBytes = parseNonNegInt(values["max-entry-bytes"], "--max-entry-bytes");
    if (maxEntryBytes === null) return 2;
    const maxNamespaceEntries = parseNonNegInt(
      values["max-namespace-entries"],
      "--max-namespace-entries",
    );
    if (maxNamespaceEntries === null) return 2;
    const maxBatchEntries = parseNonNegInt(values["max-batch"], "--max-batch");
    if (maxBatchEntries === null) return 2;

    const allowedNamespaces = values["allowed-namespace"]?.length
      ? values["allowed-namespace"]
          .flatMap((v) => v.split(","))
          .map((s) => s.trim())
          .filter(Boolean)
      : undefined;

    const memoryFailOn = (values["fail-on"] ?? cfg.failOn ?? "high") as Severity;
    const memoryOpts: MemoryGuardOptions = {
      failOn: memoryFailOn,
      ...(values["expected-tenant"] !== undefined
        ? { expectedTenantId: values["expected-tenant"] }
        : {}),
      ...(values["expected-agent"] !== undefined
        ? { expectedAgentId: values["expected-agent"] }
        : {}),
      ...(allowedNamespaces !== undefined ? { allowedNamespaces } : {}),
      ...(values["require-provenance"] ? { requireProvenance: true } : {}),
      ...(values["require-signature"] ? { requireIntegritySignature: true } : {}),
      ...(values["secret-key"] !== undefined ? { secretKey: values["secret-key"] } : {}),
      ...(maxEntryBytes !== undefined ? { maxEntryBytes } : {}),
      ...(maxNamespaceEntries !== undefined
        ? { maxEntriesPerNamespace: maxNamespaceEntries }
        : {}),
      ...(maxBatchEntries !== undefined ? { maxBatchEntries } : {}),
      ...(nowMs !== undefined ? { nowMs } : {}),
      auditOptions: { rules, disable, policy },
    };

    try {
      const isBatchArray = Array.isArray(parsedInput);
      const isWrappedBatch =
        !isBatchArray &&
        parsedInput !== null &&
        typeof parsedInput === "object" &&
        Array.isArray((parsedInput as Record<string, unknown>).entries);

      if (isBatchArray || isWrappedBatch) {
        const entries = (
          isBatchArray
            ? parsedInput
            : (parsedInput as { entries: MemoryEntryInput[] }).entries
        ) as MemoryEntryInput[];
        const report = auditMemoryBatch(entries, memoryOpts);

        if (values.json) {
          logOut(JSON.stringify(report, null, 2));
        } else {
          logOut("=== AgentGuard Memory Poisoning & Integrity Audit ===");
          logOut(
            `Action: ${report.action.toUpperCase()} | Entries: ${report.totalEntries} | Allowed: ${report.allowedCount} | Warned: ${report.warnedCount} | Blocked: ${report.blockedCount}`,
          );
          logOut(`Summary: ${report.summary}`);
          for (const res of report.results) {
            for (const v of res.violations) {
              logOut(`- [${v.severity.toUpperCase()}] (${res.id}) ${v.code} ${v.message}`);
            }
          }
        }
        return report.ok ? 0 : 1;
      }

      if (!parsedInput || typeof parsedInput !== "object") {
        logErr("Memory JSON must be a memory entry object, an array of entries, or { entries: [...] }");
        return 2;
      }

      const verdict = auditMemoryEntry(parsedInput as MemoryEntryInput, memoryOpts);
      if (values.json) {
        logOut(JSON.stringify(verdict, null, 2));
      } else {
        logOut("=== AgentGuard Memory Poisoning & Integrity Audit ===");
        logOut(
          `Action: ${verdict.action.toUpperCase()} | Entry: ${verdict.id} (${verdict.tier}) | Source: ${verdict.source} | Namespace: ${verdict.namespace}`,
        );
        logOut(`Summary: ${verdict.summary}`);
        for (const v of verdict.violations) {
          logOut(`- [${v.severity.toUpperCase()}] ${v.code} ${v.message}`);
        }
      }
      return verdict.ok ? 0 : 1;
    } catch (e) {
      logErr(`Invalid memory entry payload: ${(e as Error).message}`);
      return 2;
    }
  }

  // Policy-driven tool-call inspection command
  if (positionals[0] === "inspect-tool") {
    const src = positionals[1] ?? "-";
    let content = "";
    try {
      content = readSrc(src);
    } catch (e) {
      logErr(`Error reading tool-call input: ${(e as Error).message}`);
      return 2;
    }

    let rawParsed: unknown;
    try {
      rawParsed = JSON.parse(content);
    } catch (e) {
      logErr(`Invalid tool-call JSON: ${(e as Error).message}`);
      return 2;
    }

    if (!rawParsed || typeof rawParsed !== "object" || Array.isArray(rawParsed)) {
      logErr("Tool-call input must be a JSON object with 'toolName' and optional 'arguments'");
      return 2;
    }

    const obj = rawParsed as Record<string, unknown>;
    const rawToolName =
      typeof obj.toolName === "string"
        ? obj.toolName
        : typeof obj.name === "string"
          ? obj.name
          : "";
    if (rawToolName.trim().length === 0) {
      logErr("Tool-call JSON must include a non-empty 'toolName' string");
      return 2;
    }

    let maxBatchSize: number | undefined;
    if (values["max-batch"] !== undefined) {
      const parsedBatch = Number(values["max-batch"]);
      if (!Number.isInteger(parsedBatch) || parsedBatch < 0) {
        logErr("Invalid --max-batch: expected a non-negative integer.");
        return 2;
      }
      maxBatchSize = parsedBatch;
    } else if (typeof obj.maxBatchSize === "number") {
      maxBatchSize = obj.maxBatchSize;
    }

    let maxPaginationLimit: number | undefined;
    if (values["max-limit"] !== undefined) {
      const parsedLimit = Number(values["max-limit"]);
      if (!Number.isInteger(parsedLimit) || parsedLimit < 0) {
        logErr("Invalid --max-limit: expected a non-negative integer.");
        return 2;
      }
      maxPaginationLimit = parsedLimit;
    } else if (typeof obj.maxPaginationLimit === "number") {
      maxPaginationLimit = obj.maxPaginationLimit;
    }

    const splitToolFlags = (entries: readonly string[] | undefined): string[] | undefined => {
      if (!entries || entries.length === 0) return undefined;
      return entries
        .flatMap((entry) => entry.split(","))
        .map((s) => s.trim())
        .filter(Boolean);
    };

    const allowedTools =
      splitToolFlags(values["allow-tool"]) ??
      (Array.isArray(obj.allowedTools)
        ? obj.allowedTools.filter((s): s is string => typeof s === "string")
        : undefined);

    const deniedTools =
      splitToolFlags(values["deny-tool"]) ??
      (Array.isArray(obj.deniedTools)
        ? obj.deniedTools.filter((s): s is string => typeof s === "string")
        : undefined);

    const sessionTier =
      values.tier ?? (typeof obj.sessionTier === "string" ? obj.sessionTier : undefined);
    const toolFailOn = (values["fail-on"] ?? cfg.failOn ?? "high") as Severity;

    const request: ToolCallPolicyRequest = {
      toolName: rawToolName,
      arguments: obj.arguments !== undefined ? obj.arguments : {},
      ...(sessionTier !== undefined
        ? { sessionTier: sessionTier as SessionCapabilityTier }
        : {}),
      ...(typeof obj.toolCategory === "string"
        ? { toolCategory: obj.toolCategory as ToolOperationCategory }
        : {}),
    };

    let verdict;
    try {
      verdict = verifyToolCall(request, {
        ...(sessionTier !== undefined
          ? { sessionTier: sessionTier as SessionCapabilityTier }
          : {}),
        ...(allowedTools !== undefined ? { allowedTools } : {}),
        ...(deniedTools !== undefined ? { deniedTools } : {}),
        ...(typeof obj.enforceToolAllowlist === "boolean"
          ? { enforceToolAllowlist: obj.enforceToolAllowlist }
          : {}),
        ...(obj.capabilityMatrix &&
        typeof obj.capabilityMatrix === "object" &&
        !Array.isArray(obj.capabilityMatrix)
          ? { capabilityMatrix: obj.capabilityMatrix as CapabilityMatrix }
          : {}),
        ...(obj.toolCategories &&
        typeof obj.toolCategories === "object" &&
        !Array.isArray(obj.toolCategories)
          ? { toolCategories: obj.toolCategories as Record<string, ToolOperationCategory> }
          : {}),
        ...(typeof obj.defaultToolCategory === "string"
          ? { defaultToolCategory: obj.defaultToolCategory as ToolOperationCategory }
          : {}),
        ...(maxBatchSize !== undefined ? { maxBatchSize } : {}),
        ...(maxPaginationLimit !== undefined ? { maxPaginationLimit } : {}),
        ...(typeof obj.maxArgDepth === "number" ? { maxArgDepth: obj.maxArgDepth } : {}),
        ...(typeof obj.blockSensitivePaths === "boolean"
          ? { blockSensitivePaths: obj.blockSensitivePaths }
          : {}),
        ...(typeof obj.blockWildcardFanOut === "boolean"
          ? { blockWildcardFanOut: obj.blockWildcardFanOut }
          : {}),
        failOn: toolFailOn,
      });
    } catch (e) {
      logErr(`Invalid tool-call policy parameters: ${(e as Error).message}`);
      return 2;
    }

    if (values.json) {
      logOut(JSON.stringify(verdict, null, 2));
    } else {
      logOut("=== AgentGuard Tool Call Policy Inspection ===");
      logOut(
        `Action: ${verdict.action.toUpperCase()} | Tool: ${verdict.toolName} (${verdict.toolCategory}) | Tier: ${verdict.sessionTier}`,
      );
      logOut(
        `Inspected Args: ${verdict.inspectedArgsCount} | Max Depth: ${verdict.maxArgDepthReached}`,
      );
      logOut(`Summary: ${verdict.summary}`);
      for (const v of verdict.violations) {
        const loc = v.path ? ` [${v.path}]` : "";
        logOut(`- [${v.severity.toUpperCase()}] ${v.code}${loc} ${v.message}`);
      }
    }

    return verdict.ok ? 0 : 1;
  }

  // Quote-aware shell command & subprocess sandbox inspection
  if (positionals[0] === "inspect-shell") {
    const validProfiles: readonly ShellSandboxProfile[] = [
      "read_only",
      "workspace_rw",
      "strict",
      "unrestricted",
    ];
    if (
      values.profile !== undefined &&
      !validProfiles.includes(values.profile as ShellSandboxProfile)
    ) {
      logErr(
        `Invalid --profile '${values.profile}'. Expected one of: ${validProfiles.join(", ")}.`,
      );
      return 2;
    }

    const parseNonNegShellInt = (
      raw: string | undefined,
      flagName: string,
    ): number | undefined | null => {
      if (raw === undefined) return undefined;
      const n = Number(raw);
      if (!Number.isInteger(n) || n < 0) {
        logErr(`Invalid ${flagName}: expected a non-negative integer.`);
        return null;
      }
      return n;
    };

    const maxPipelineStages = parseNonNegShellInt(values["max-stages"], "--max-stages");
    if (maxPipelineStages === null) return 2;
    const maxCommandLength = parseNonNegShellInt(values["max-cmd-len"], "--max-cmd-len");
    if (maxCommandLength === null) return 2;

    const splitCmdList = (entries: readonly string[] | undefined): string[] | undefined => {
      if (!entries || entries.length === 0) return undefined;
      return entries
        .flatMap((entry) => entry.split(","))
        .map((s) => s.trim())
        .filter(Boolean);
    };

    const allowedCommands = splitCmdList(values["allow-cmd"]);
    const deniedCommands = splitCmdList(values["deny-cmd"]);
    const shellFailOn = (values["fail-on"] ?? cfg.failOn ?? "high") as Severity;

    const baseOpts: ShellSandboxOptions = {
      ...(values.profile !== undefined
        ? { profile: values.profile as ShellSandboxProfile }
        : {}),
      ...(values.workspace !== undefined ? { workspaceRoot: values.workspace } : {}),
      ...(allowedCommands !== undefined ? { allowedCommands } : {}),
      ...(deniedCommands !== undefined ? { deniedCommands } : {}),
      ...(values["allow-network"] ? { allowNetwork: true } : {}),
      ...(values["allow-chaining"] ? { allowChaining: true } : {}),
      ...(values["allow-subshells"] ? { allowSubshells: true } : {}),
      ...(maxPipelineStages !== undefined ? { maxPipelineStages } : {}),
      ...(maxCommandLength !== undefined ? { maxCommandLength } : {}),
      failOn: shellFailOn,
    };

    let rawInput = "";
    if (values.cmd !== undefined) {
      rawInput = values.cmd;
    } else {
      const src = positionals[1] ?? "-";
      try {
        rawInput = readSrc(src);
      } catch (e) {
        logErr(`Error reading shell input: ${(e as Error).message}`);
        return 2;
      }
    }

    const trimmed = rawInput.trim();
    if (!trimmed) {
      logErr("Shell command input is empty. Provide --cmd <command>, a file path, or stdin '-'.");
      return 2;
    }

    // Support either raw shell text or JSON ({ command, commands, ...options })
    let batchCommands: string[] | undefined;
    let singleCommand: string = rawInput;
    let mergedOpts: ShellSandboxOptions = baseOpts;

    if (values.cmd === undefined && (trimmed.startsWith("{") || trimmed.startsWith("["))) {
      try {
        const parsedJson = JSON.parse(trimmed) as unknown;
        if (Array.isArray(parsedJson) && parsedJson.every((c) => typeof c === "string")) {
          batchCommands = parsedJson;
        } else if (parsedJson && typeof parsedJson === "object" && !Array.isArray(parsedJson)) {
          const obj = parsedJson as Record<string, unknown>;
          if (typeof obj.command === "string") {
            singleCommand = obj.command;
          } else if (
            Array.isArray(obj.commands) &&
            obj.commands.every((c) => typeof c === "string")
          ) {
            batchCommands = obj.commands;
          } else {
            logErr("Shell JSON object must contain 'command' (string) or 'commands' (string[]).");
            return 2;
          }
          mergedOpts = {
            ...(typeof obj.profile === "string"
              ? { profile: obj.profile as ShellSandboxProfile }
              : {}),
            ...(typeof obj.workspaceRoot === "string"
              ? { workspaceRoot: obj.workspaceRoot }
              : {}),
            ...baseOpts,
          };
        }
      } catch {
        // Treat as raw shell script text if not valid JSON
      }
    }

    if (batchCommands !== undefined) {
      const report = evaluateShellBatch(batchCommands, mergedOpts);
      if (values.json) {
        logOut(JSON.stringify(report, null, 2));
      } else {
        logOut("=== AgentGuard Shell Sandbox Inspection (Batch) ===");
        logOut(
          `Action: ${report.action.toUpperCase()} | Commands: ${report.totalCommands} | Allowed: ${report.allowedCount} | Warned: ${report.warnedCount} | Blocked: ${report.blockedCount}`,
        );
        logOut(`Summary: ${report.summary}`);
        for (const v of report.violations) {
          logOut(`- [${v.severity.toUpperCase()}] ${v.code} ${v.message}`);
        }
      }
      return report.ok ? 0 : 1;
    }

    const verdict = evaluateShellCommand(singleCommand, mergedOpts);
    if (values.json) {
      logOut(JSON.stringify(verdict, null, 2));
    } else {
      logOut("=== AgentGuard Shell Sandbox Inspection ===");
      logOut(
        `Action: ${verdict.action.toUpperCase()} | Profile: ${verdict.profile} | Commands: ${verdict.commandCount} | Executables: ${verdict.executables.join(", ") || "none"}`,
      );
      logOut(`Summary: ${verdict.summary}`);
      for (const v of verdict.violations) {
        logOut(`- [${v.severity.toUpperCase()}] ${v.code} ${v.message}`);
      }
    }
    return verdict.ok ? 0 : 1;
  }

  // Tamper-evident cryptographic audit ledger verification command
  if (positionals[0] === "ledger") {
    const src = positionals[1] ?? "-";
    let content = "";
    try {
      content = readSrc(src);
    } catch (e) {
      logErr(`Error reading ledger input: ${(e as Error).message}`);
      return 2;
    }

    if (!content.trim()) {
      logErr("Ledger input is empty. Provide a JSON/JSONL ledger file or stdin '-'.");
      return 2;
    }

    let entries: unknown[];
    try {
      entries = parseLedgerJsonl(content);
    } catch (e) {
      logErr(`Invalid ledger JSON/JSONL: ${(e as Error).message}`);
      return 2;
    }

    const verification = verifyAuditLedger(entries, {
      ...(values["secret-key"] !== undefined ? { secretKey: values["secret-key"] } : {}),
      ...(values["require-hmac"] ? { requireHmac: true } : {}),
    });
    const summary = summarizeAuditLedger(entries);

    if (values.markdown) {
      const md = formatLedgerSummaryMarkdown(summary, verification);
      if (values.markdown === "-" || values.markdown === "stdout") {
        io.stdout(md);
      } else {
        writeFileSync(values.markdown, md, "utf8");
      }
    } else if (values.json) {
      logOut(JSON.stringify({ verification, summary }, null, 2));
    } else {
      logOut("=== AgentGuard Audit Ledger Verification ===");
      logOut(
        `Status: ${verification.ok ? "VERIFIED" : "TAMPERED"} | Entries: ${verification.verifiedEntries}/${verification.totalEntries} | Head: ${verification.headHash.slice(0, 12)}`,
      );
      logOut(
        `Decisions: Allow ${summary.allowCount} | Warn ${summary.warnCount} | Block ${summary.blockCount}`,
      );
      logOut(`Summary: ${verification.summary}`);
      for (const v of verification.violations) {
        logOut(`- [${v.severity.toUpperCase()}] ${v.code} (idx=${v.index}) ${v.message}`);
      }
    }

    return verification.ok ? 0 : 1;
  }

  // Security regression diff command comparing baseline vs target files
  if (positionals[0] === "diff") {
    const baseSrc = positionals[1];
    const targetSrc = positionals[2];
    if (!baseSrc || !targetSrc) {
      logErr("Usage: agentguard diff <baseline-file> <target-file>");
      return 2;
    }

    let baseText = "";
    let targetText = "";
    try {
      baseText = readSrc(baseSrc);
      targetText = readSrc(targetSrc);
    } catch (e) {
      logErr(`Error reading diff input: ${(e as Error).message}`);
      return 2;
    }

    const diffFailOn = (values["fail-on"] ?? cfg.failOn ?? "high") as Severity;
    const diffResult = diffTexts(baseText, targetText, {
      target: values.target as Target,
      disable,
      rules,
      policy,
      failOn: diffFailOn,
    });

    if (values.markdown) {
      const md = formatAuditDiffMarkdown(diffResult);
      if (values.markdown === "-" || values.markdown === "stdout") {
        io.stdout(md);
      } else {
        writeFileSync(values.markdown, md, "utf8");
        logOut(`[OK] Diff Markdown summary written to ${values.markdown}`);
      }
    } else if (values.json) {
      logOut(JSON.stringify(diffResult, null, 2));
    } else {
      logOut(formatAuditDiffTerminal(diffResult));
    }

    return diffResult.ok ? 0 : 1;
  }

  // Persistent agent memory poisoning & integrity audit command
  if (positionals[0] === "memory") {
    const src = positionals[1] ?? "-";
    let content = "";
    try {
      content = readSrc(src);
    } catch (e) {
      logErr(`Error reading memory input: ${(e as Error).message}`);
      return 2;
    }

    let parsedInput: unknown;
    try {
      parsedInput = JSON.parse(content);
    } catch (e) {
      logErr(`Invalid memory JSON: ${(e as Error).message}`);
      return 2;
    }

    let nowMs: number | undefined;
    if (values["now-ms"] !== undefined) {
      const parsedNow = Number(values["now-ms"]);
      if (!Number.isFinite(parsedNow) || parsedNow < 0) {
        logErr("Invalid --now-ms: expected a finite non-negative epoch millisecond number.");
        return 2;
      }
      nowMs = parsedNow;
    }

    const parseNonNegInt = (raw: string | undefined, flagName: string): number | undefined | null => {
      if (raw === undefined) return undefined;
      const n = Number(raw);
      if (!Number.isInteger(n) || n < 0) {
        logErr(`Invalid ${flagName}: expected a non-negative integer.`);
        return null;
      }
      return n;
    };

    const maxEntryBytes = parseNonNegInt(values["max-entry-bytes"], "--max-entry-bytes");
    if (maxEntryBytes === null) return 2;
    const maxNamespaceEntries = parseNonNegInt(
      values["max-namespace-entries"],
      "--max-namespace-entries",
    );
    if (maxNamespaceEntries === null) return 2;
    const maxBatchEntries = parseNonNegInt(values["max-batch"], "--max-batch");
    if (maxBatchEntries === null) return 2;

    const allowedNamespaces = values["allowed-namespace"]?.length
      ? values["allowed-namespace"]
          .flatMap((v) => v.split(","))
          .map((s) => s.trim())
          .filter(Boolean)
      : undefined;

    const memoryFailOn = (values["fail-on"] ?? cfg.failOn ?? "high") as Severity;
    const memoryOpts: MemoryGuardOptions = {
      failOn: memoryFailOn,
      ...(values["expected-tenant"] !== undefined
        ? { expectedTenantId: values["expected-tenant"] }
        : {}),
      ...(values["expected-agent"] !== undefined
        ? { expectedAgentId: values["expected-agent"] }
        : {}),
      ...(allowedNamespaces !== undefined ? { allowedNamespaces } : {}),
      ...(values["require-provenance"] ? { requireProvenance: true } : {}),
      ...(values["require-signature"] ? { requireIntegritySignature: true } : {}),
      ...(values["secret-key"] !== undefined ? { secretKey: values["secret-key"] } : {}),
      ...(maxEntryBytes !== undefined ? { maxEntryBytes } : {}),
      ...(maxNamespaceEntries !== undefined
        ? { maxEntriesPerNamespace: maxNamespaceEntries }
        : {}),
      ...(maxBatchEntries !== undefined ? { maxBatchEntries } : {}),
      ...(nowMs !== undefined ? { nowMs } : {}),
      auditOptions: { rules, disable, policy },
    };

    try {
      const isBatchArray = Array.isArray(parsedInput);
      const isWrappedBatch =
        !isBatchArray &&
        parsedInput !== null &&
        typeof parsedInput === "object" &&
        Array.isArray((parsedInput as Record<string, unknown>).entries);

      if (isBatchArray || isWrappedBatch) {
        const entries = (
          isBatchArray
            ? parsedInput
            : (parsedInput as { entries: MemoryEntryInput[] }).entries
        ) as MemoryEntryInput[];
        const report = auditMemoryBatch(entries, memoryOpts);

        if (values.json) {
          logOut(JSON.stringify(report, null, 2));
        } else {
          logOut("=== AgentGuard Memory Poisoning & Integrity Audit ===");
          logOut(
            `Action: ${report.action.toUpperCase()} | Entries: ${report.totalEntries} | Allowed: ${report.allowedCount} | Warned: ${report.warnedCount} | Blocked: ${report.blockedCount}`,
          );
          logOut(`Summary: ${report.summary}`);
          for (const res of report.results) {
            for (const v of res.violations) {
              logOut(`- [${v.severity.toUpperCase()}] (${res.id}) ${v.code} ${v.message}`);
            }
          }
        }
        return report.ok ? 0 : 1;
      }

      if (!parsedInput || typeof parsedInput !== "object") {
        logErr("Memory JSON must be a memory entry object, an array of entries, or { entries: [...] }");
        return 2;
      }

      const verdict = auditMemoryEntry(parsedInput as MemoryEntryInput, memoryOpts);
      if (values.json) {
        logOut(JSON.stringify(verdict, null, 2));
      } else {
        logOut("=== AgentGuard Memory Poisoning & Integrity Audit ===");
        logOut(
          `Action: ${verdict.action.toUpperCase()} | Entry: ${verdict.id} (${verdict.tier}) | Source: ${verdict.source} | Namespace: ${verdict.namespace}`,
        );
        logOut(`Summary: ${verdict.summary}`);
        for (const v of verdict.violations) {
          logOut(`- [${v.severity.toUpperCase()}] ${v.code} ${v.message}`);
        }
      }
      return verdict.ok ? 0 : 1;
    } catch (e) {
      logErr(`Invalid memory entry payload: ${(e as Error).message}`);
      return 2;
    }
  }

  const src = positionals[0] ?? "-";
  let text = "";
  try {
    text = readSrc(src);
  } catch (e) {
    logErr(`Error reading input: ${(e as Error).message}`);
    return 2;
  }

  let result;
  if (values.structured) {
    if (!["markdown", "chat-json"].includes(values.structured)) {
      logErr("Invalid --structured format. Must be 'markdown' or 'chat-json'.");
      return 2;
    }
    result = auditStructuredPrompt(text, values.structured as "markdown" | "chat-json", {
      schema,
      disable,
      rules,
      policy,
    });
  } else {
    const auditFn = values.normalize ? auditWithNormalization : audit;
    result = auditFn(text, {
      target: values.target as Target,
      schema,
      disable,
      rules,
      policy,
    });
  }

  if (values.pseudonymize) {
    const mode = values.pseudonymize as "redact" | "hash" | "synthetic";
    if (!["redact", "hash", "synthetic"].includes(mode)) {
      logErr("Invalid --pseudonymize mode. Must be 'redact', 'hash', or 'synthetic'.");
      return 2;
    }
    const pseudo = pseudonymizeText(text, result.findings, { mode });
    io.stdout(pseudo.text);
  } else if (values.html) {
    const html = generateHtmlReport(result, { inputSource: src === "-" ? "stdin" : src });
    if (values.html === "-" || values.html === "stdout") {
      io.stdout(html);
    } else {
      writeFileSync(values.html, html, "utf8");
      logOut(`[OK] HTML report written to ${values.html}`);
    }
  } else if (values.markdown) {
    const md = generateMarkdownReport(result, { inputSource: src === "-" ? "stdin" : src });
    if (values.markdown === "-" || values.markdown === "stdout") {
      io.stdout(md);
    } else {
      writeFileSync(values.markdown, md, "utf8");
      logOut(`[OK] Markdown report written to ${values.markdown}`);
    }
  } else if (values.redact) {
    io.stdout(redactText(text, result.findings));
  } else if (values.sarif) {
    logOut(JSON.stringify(toSarif(result, src === "-" ? "stdin" : src), null, 2));
  } else if (values.json) {
    logOut(JSON.stringify(result, null, 2));
  } else if (result.ok) {
    logOut("[OK] no findings");
  } else {
    for (const f of result.findings) {
      logOut(`[${f.severity.toUpperCase()}] ${f.ruleId} ${f.message} @${f.start}-${f.end} ${f.match}`);
    }
  }

  const verdict = evaluatePolicyGate(result, {
    failOn,
    maxFindings,
    minSecurityScore,
  });
  return verdict.passed ? 0 : 1;
}

const isExecutedDirectly = (() => {
  const entry = process.argv[1];
  if (!entry) return false;
  try {
    return path.resolve(fileURLToPath(import.meta.url)) === path.resolve(entry);
  } catch {
    return false;
  }
})();

if (isExecutedDirectly) {
  runCli().then((code) => process.exit(code));
}
