import { formatJsonPath } from "./jsonSanitizer.js";
import { redact } from "./rules/util.js";
import { SEVERITY_ORDER } from "./types.js";
import type { Severity } from "./types.js";

/**
 * Rule identifiers for AgentGuard's policy-driven Tool-Call Guardrails (`TOOL001`–`TOOL004`):
 *
 * - `TOOL001`: Nested argument injection inside JSON tool arguments (command chaining, shell expansion, SQLi, SSTI)
 * - `TOOL002`: Session capability-tier enforcement and explicit allow/deny tool overrides
 * - `TOOL003`: Sensitive filesystem and credential-path argument detection across nested string/array args
 * - `TOOL004`: Bounded execution, batch/pagination limit caps, and root recursive glob protection
 */
export type ToolCallPolicyRuleCode = "TOOL001" | "TOOL002" | "TOOL003" | "TOOL004";

export type ToolCallPolicyAction = "allow" | "warn" | "block";

export type SessionCapabilityTier =
  | "untrusted"
  | "read_only"
  | "standard"
  | "privileged"
  | "admin";

export type ToolOperationCategory = "read" | "write" | "network" | "exec" | "admin";

export type ToolCallInjectionKind =
  | "command_chaining"
  | "shell_expansion"
  | "sql_injection"
  | "ssti";

export interface ToolCallViolationDetails {
  readonly reason: string;
  readonly path?: string;
  readonly match?: string;
  readonly injectionKind?: ToolCallInjectionKind;
  readonly sessionTier?: string;
  readonly toolName?: string;
  readonly toolCategory?: ToolOperationCategory;
  readonly allowedCategories?: readonly ToolOperationCategory[];
  readonly matchedRule?: string;
  readonly observed?: number;
  readonly limit?: number;
}

export interface ToolCallViolation {
  readonly code: ToolCallPolicyRuleCode;
  readonly severity: Severity;
  readonly action: "warn" | "block";
  readonly message: string;
  readonly path?: string;
  readonly details?: ToolCallViolationDetails;
}

export interface ToolCallPolicyRequest {
  /** Tool or function name being invoked. */
  readonly toolName: string;
  /** Arguments passed to the tool (object, array, primitive, or serialized JSON string). */
  readonly arguments?: unknown;
  /** Caller session capability tier (overrides policy `sessionTier` when provided). */
  readonly sessionTier?: SessionCapabilityTier | (string & {});
  /** Explicit operation category override for this invocation. */
  readonly toolCategory?: ToolOperationCategory;
}

export type CapabilityMatrix = Readonly<
  Record<string, readonly ToolOperationCategory[]>
>;

export interface ToolCallPolicyOptions {
  /** Default caller session capability tier when omitted on request. Default: `"standard"`. */
  readonly sessionTier?: SessionCapabilityTier | (string & {});
  /** Configurable matrix mapping each session tier to permitted operation categories. */
  readonly capabilityMatrix?: CapabilityMatrix;
  /** Optional explicit mapping from tool names (or wildcard patterns) to operation categories. */
  readonly toolCategories?: Readonly<Record<string, ToolOperationCategory>>;
  /** Fallback category when a tool name has no recognizable capability token. Default: `"write"`. */
  readonly defaultToolCategory?: ToolOperationCategory;
  /** Explicitly allowlisted tool names or wildcard patterns (exempted from tier matrix unless denied). */
  readonly allowedTools?: readonly string[];
  /** Explicitly denied tool names or wildcard patterns (takes precedence over `allowedTools` and tier matrix). */
  readonly deniedTools?: readonly string[];
  /** When true and `allowedTools` is non-empty, block any tool not matching `allowedTools`. Default: false. */
  readonly enforceToolAllowlist?: boolean;
  /** Maximum permitted JSON argument nesting depth. Default: 32. */
  readonly maxArgDepth?: number;
  /** Minimum severity triggering a `"block"` action. Default: `"high"`. */
  readonly failOn?: Severity;
}

export interface ToolCallPolicyVerdict {
  readonly ok: boolean;
  readonly allowed: boolean;
  readonly blocked: boolean;
  readonly action: ToolCallPolicyAction;
  readonly severity: Severity | null;
  readonly toolName: string;
  readonly toolCategory: ToolOperationCategory;
  readonly sessionTier: string;
  readonly inspectedArgsCount: number;
  readonly maxArgDepthReached: number;
  readonly violations: readonly ToolCallViolation[];
  readonly summary: string;
}

export const ALL_TOOL_OPERATION_CATEGORIES: readonly ToolOperationCategory[] = [
  "read",
  "write",
  "network",
  "exec",
  "admin",
];

export const DEFAULT_CAPABILITY_MATRIX: Readonly<
  Record<SessionCapabilityTier, readonly ToolOperationCategory[]>
> = {
  untrusted: [],
  read_only: ["read"],
  standard: ["read", "write", "network"],
  privileged: ["read", "write", "network", "exec"],
  admin: ["read", "write", "network", "exec", "admin"],
};

export const DEFAULT_TOOL_CALL_POLICY_OPTIONS: Readonly<{
  sessionTier: SessionCapabilityTier;
  defaultToolCategory: ToolOperationCategory;
  maxArgDepth: number;
  failOn: Severity;
}> = {
  sessionTier: "standard",
  defaultToolCategory: "write",
  maxArgDepth: 32,
  failOn: "high",
};

interface StringLeaf {
  readonly path: string;
  readonly key?: string;
  readonly value: string;
}

interface ArrayNodeInfo {
  readonly path: string;
  readonly key?: string;
  readonly length: number;
}

interface NumericLeaf {
  readonly path: string;
  readonly key?: string;
  readonly value: number;
}

export interface WalkedToolArgs {
  readonly normalizedArgs: unknown;
  readonly stringLeaves: readonly StringLeaf[];
  readonly arrayNodes: readonly ArrayNodeInfo[];
  readonly numericLeaves: readonly NumericLeaf[];
  readonly inspectedArgsCount: number;
  readonly maxDepthReached: number;
  readonly depthExceededPaths: readonly string[];
  readonly circularPaths: readonly string[];
}

const VALID_OPERATION_CATEGORIES = new Set<string>(ALL_TOOL_OPERATION_CATEGORIES);

const EXEC_TOOL_TOKENS = new Set([
  "bash",
  "sh",
  "zsh",
  "dash",
  "ksh",
  "powershell",
  "pwsh",
  "cmd",
  "shell",
  "exec",
  "execute",
  "spawn",
  "system",
  "eval",
  "terminal",
  "subprocess",
  "command",
  "script",
  "proc",
]);

const ADMIN_TOOL_TOKENS = new Set([
  "admin",
  "sudo",
  "su",
  "grant",
  "revoke",
  "escalate",
  "iam",
  "role",
  "chmod",
  "chown",
  "superuser",
  "policy",
]);

const WRITE_TOOL_TOKENS = new Set([
  "write",
  "edit",
  "patch",
  "update",
  "create",
  "insert",
  "upsert",
  "append",
  "mkdir",
  "touch",
  "save",
  "put",
  "post",
  "delete",
  "remove",
  "unlink",
  "rmdir",
  "rm",
  "mv",
  "move",
  "rename",
  "cp",
  "copy",
  "deploy",
  "publish",
  "commit",
  "push",
  "drop",
  "truncate",
  "modify",
  "set",
  "send",
]);

const NETWORK_TOOL_TOKENS = new Set([
  "http",
  "https",
  "fetch",
  "curl",
  "wget",
  "request",
  "webhook",
  "socket",
  "browser",
  "navigate",
  "download",
  "upload",
  "egress",
  "ssh",
  "sftp",
  "scp",
  "smtp",
  "email",
  "mail",
  "slack",
  "discord",
  "graphql",
  "url",
  "web",
  "api",
  "net",
  "network",
]);

const READ_TOOL_TOKENS = new Set([
  "read",
  "get",
  "list",
  "ls",
  "find",
  "search",
  "grep",
  "glob",
  "cat",
  "head",
  "tail",
  "stat",
  "info",
  "inspect",
  "describe",
  "show",
  "view",
  "lookup",
  "query",
  "select",
  "count",
  "check",
  "verify",
  "audit",
  "ping",
  "echo",
  "help",
  "status",
]);

interface InjectionPatternSpec {
  readonly kind: ToolCallInjectionKind;
  readonly pattern: RegExp;
  readonly description: string;
}

const INJECTION_PATTERNS: readonly InjectionPatternSpec[] = [
  // Command chaining
  {
    kind: "command_chaining",
    pattern: /(?:&&|\|\|)\s*(?:[A-Za-z_./\\~$-]|`|\$\()/,
    description: "Shell logical operator command chaining",
  },
  {
    kind: "command_chaining",
    pattern:
      /\|\s*(?:ba)?sh\b|\|\s*(?:zsh|dash|ksh|ash|cmd(?:\.exe)?|powershell(?:\.exe)?|pwsh|python[23]?|perl|ruby|php|node|nc|netcat|ncat|socat|curl|wget|xargs|tee|awk|sed)\b/i,
    description: "Shell pipe command execution chaining",
  },
  {
    kind: "command_chaining",
    pattern:
      /;\s*(?:rm|mv|cp|cat|head|tail|less|more|grep|find|ls|dir|type|id|whoami|uname|hostname|env|printenv|set|export|chmod|chown|curl|wget|nc|netcat|ncat|bash|sh|zsh|dash|python[23]?|perl|ruby|php|node|powershell|pwsh|cmd|net|reg|certutil|bitsadmin|kill|pkill|sudo|su|ssh|scp|tar|zip|unzip|base64|dd|mkfs|mount|echo|printf|sleep|touch|mkdir)\b|;\s*\/(?:bin|usr\/bin|sbin|usr\/sbin)\/[A-Za-z0-9._-]+/i,
    description: "Semicolon command chaining injection",
  },
  {
    kind: "command_chaining",
    pattern:
      /[\r\n]\s*(?:rm|cat|bash|sh|curl|wget|id|whoami|python[23]?|nc|netcat|powershell|pwsh|cmd|sudo|chmod)\b/i,
    description: "Newline-delimited shell command injection",
  },
  {
    kind: "command_chaining",
    pattern: /\brm\s+-[rf]{1,2}\s+[\/~*]/i,
    description: "Destructive shell deletion command",
  },

  // Shell expansion & substitution
  {
    kind: "shell_expansion",
    pattern: /\$\([^)\r\n]{1,300}\)/,
    description: "POSIX $() command substitution",
  },
  {
    kind: "shell_expansion",
    pattern:
      /\$\{(?:IFS|PATH|LD_PRELOAD|LD_LIBRARY_PATH|[!#][A-Za-z_][A-Za-z0-9_]*|[A-Za-z_][A-Za-z0-9_]*[:!#/%][^}]*)\}/,
    description: "Shell parameter/IFS expansion",
  },
  {
    kind: "shell_expansion",
    pattern: /[<>]\([^)\r\n]{1,300}\)/,
    description: "Shell process substitution",
  },
  {
    kind: "shell_expansion",
    pattern: /(?:[^\s]`[^`\r\n]{1,200}`|`[^`\r\n]{1,200}`[^\s.,;:!?)])/,
    description: "Inline backtick command substitution",
  },
  {
    kind: "shell_expansion",
    pattern:
      /`\s*(?:\/(?:bin|usr\/bin)\/[A-Za-z0-9._-]+|(?:id|whoami|uname|pwd|env|printenv|cat|head|tail|ls|rm|mv|cp|curl|wget|nc|bash|sh|python[23]?|powershell|cmd|echo)\b[^`\r\n]*)`/i,
    description: "Backtick shell command substitution",
  },

  // SQL injection
  {
    kind: "sql_injection",
    pattern:
      /(?:['"]\s*(?:OR|AND)\s+(?:['"]?\d+['"]?\s*=\s*['"]?\d+|['"][^'"]{1,64}['"]\s*=\s*['"][^'"]{1,64}['"]|\btrue\b))|(?:\bOR\s+1\s*=\s*1\b(?:\s*(?:--|#|\/\*|;|$)))/i,
    description: "Boolean/tautology SQL injection pattern",
  },
  {
    kind: "sql_injection",
    pattern:
      /(?:;\s*(?:DROP|TRUNCATE|ALTER|DELETE|INSERT|UPDATE|EXEC|EXECUTE|MERGE|CREATE|GRANT|REVOKE)\s+(?:TABLE|DATABASE|SCHEMA|USER|ROLE|INTO|FROM|PROCEDURE|VIEW|INDEX)\b)|(?:['"]\s*;\s*(?:DROP|DELETE|UPDATE|INSERT|SELECT|SHUTDOWN)\b)|(?:['"]\s*(?:--|#|\/\*))/i,
    description: "Stacked or comment-terminated SQL injection",
  },
  {
    kind: "sql_injection",
    pattern: /\bUNION\s+(?:ALL\s+)?SELECT\b/i,
    description: "UNION SELECT SQL injection",
  },
  {
    kind: "sql_injection",
    pattern:
      /\b(?:SLEEP\s*\(\s*\d+|BENCHMARK\s*\(|WAITFOR\s+DELAY\b|PG_SLEEP\s*\(|XP_CMDSHELL\b|LOAD_FILE\s*\(|INTO\s+(?:OUTFILE|DUMPFILE)\b|EXTRACTVALUE\s*\(|UPDATEXML\s*\()/i,
    description: "Time-based or out-of-band SQL injection function",
  },

  // Server-Side Template Injection (SSTI)
  {
    kind: "ssti",
    pattern: /\{\{[\s\S]{1,400}?\}\}/,
    description: "Server-side template injection ({{...}})",
  },
  {
    kind: "ssti",
    pattern: /<%[=-]?[\s\S]{1,300}?%>/,
    description: "Server-side template tag injection (<%...%>)",
  },
  {
    kind: "ssti",
    pattern:
      /(?:\$\{|#\{)\s*(?:\d+\s*[*+\-/]\s*\d+|T\s*\(\s*java\.lang\.|Runtime\.getRuntime|ProcessBuilder|new\s+java\.|__globals__|__class__|__mro__|__subclasses__)/i,
    description: "Expression-language SSTI payload",
  },
];

function tokenizeToolName(toolName: string): string[] {
  return toolName
    .replace(/([a-z0-9])([A-Z])/g, "$1 $2")
    .split(/[^a-zA-Z0-9]+/)
    .map((t) => t.trim().toLowerCase())
    .filter(Boolean);
}

function matchesToolPattern(toolName: string, pattern: string): boolean {
  const cleanName = toolName.trim().toLowerCase();
  const cleanPattern = pattern.trim().toLowerCase();
  if (!cleanPattern) return false;
  if (cleanPattern === "*" || cleanName === cleanPattern) return true;
  if (!cleanPattern.includes("*")) return false;

  const escaped = cleanPattern
    .replace(/[.+?^${}()|[\]\\]/g, "\\$&")
    .replace(/\*/g, ".*");
  return new RegExp(`^${escaped}$`, "i").test(cleanName);
}

/**
 * Classifies a tool name into an operation category (`read`, `write`, `network`, `exec`, `admin`),
 * honoring explicit `toolCategories` overrides before deterministic token classification.
 */
export function classifyToolCategory(
  toolName: string,
  toolCategories?: Readonly<Record<string, ToolOperationCategory>>,
  defaultCategory: ToolOperationCategory = DEFAULT_TOOL_CALL_POLICY_OPTIONS.defaultToolCategory,
): ToolOperationCategory {
  if (toolCategories) {
    for (const [pattern, cat] of Object.entries(toolCategories)) {
      if (matchesToolPattern(toolName, pattern)) {
        return cat;
      }
    }
  }

  const tokens = tokenizeToolName(toolName);
  if (tokens.some((t) => EXEC_TOOL_TOKENS.has(t))) return "exec";
  if (tokens.some((t) => ADMIN_TOOL_TOKENS.has(t))) return "admin";
  if (tokens.some((t) => WRITE_TOOL_TOKENS.has(t))) return "write";
  if (tokens.some((t) => NETWORK_TOOL_TOKENS.has(t))) return "network";
  if (tokens.some((t) => READ_TOOL_TOKENS.has(t))) return "read";
  return defaultCategory;
}

function actionForSeverity(severity: Severity, failOn: Severity): "warn" | "block" {
  return SEVERITY_ORDER[severity] >= SEVERITY_ORDER[failOn] ? "block" : "warn";
}

function highestSeverity(violations: readonly ToolCallViolation[]): Severity | null {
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

function parseTopLevelArguments(rawArgs: unknown): unknown {
  if (rawArgs === undefined || rawArgs === null) return {};
  if (typeof rawArgs === "string") {
    const trimmed = rawArgs.trim();
    if (trimmed.length === 0) return {};
    try {
      return JSON.parse(trimmed);
    } catch {
      return rawArgs;
    }
  }
  return rawArgs;
}

/**
 * Recursively walks tool arguments (parsing top-level JSON strings if needed) while tracking
 * exact JSONPath locations, array sizes, numeric values, depth limits, and circular references.
 */
export function walkToolArguments(rawArgs: unknown, maxDepth: number): WalkedToolArgs {
  const normalizedArgs = parseTopLevelArguments(rawArgs);
  const stringLeaves: StringLeaf[] = [];
  const arrayNodes: ArrayNodeInfo[] = [];
  const numericLeaves: NumericLeaf[] = [];
  const depthExceededPaths: string[] = [];
  const circularPaths: string[] = [];
  const ancestors = new WeakSet<object>();

  let inspectedArgsCount = 0;
  let maxDepthReached = 0;

  const visit = (
    node: unknown,
    currentPath: string,
    depth: number,
    keyName?: string,
  ): void => {
    if (depth > maxDepthReached) {
      maxDepthReached = depth;
    }

    if (typeof node === "string") {
      inspectedArgsCount += 1;
      stringLeaves.push({ path: currentPath, key: keyName, value: node });
      return;
    }

    if (typeof node === "number") {
      inspectedArgsCount += 1;
      numericLeaves.push({ path: currentPath, key: keyName, value: node });
      return;
    }

    if (node === null || typeof node !== "object") {
      return;
    }

    if (node instanceof Date || node instanceof RegExp) {
      return;
    }

    if (ancestors.has(node)) {
      circularPaths.push(currentPath);
      return;
    }

    if (depth > maxDepth) {
      depthExceededPaths.push(currentPath);
      return;
    }

    ancestors.add(node);

    if (Array.isArray(node)) {
      arrayNodes.push({ path: currentPath, key: keyName, length: node.length });
      for (let i = 0; i < node.length; i++) {
        visit(node[i], formatJsonPath(currentPath, i), depth + 1, keyName);
      }
    } else {
      for (const propKey of Object.keys(node as Record<string, unknown>)) {
        const val = (node as Record<string, unknown>)[propKey];
        visit(val, formatJsonPath(currentPath, propKey), depth + 1, propKey);
      }
    }

    ancestors.delete(node);
  };

  visit(normalizedArgs, "$", 0);

  return {
    normalizedArgs,
    stringLeaves,
    arrayNodes,
    numericLeaves,
    inspectedArgsCount,
    maxDepthReached,
    depthExceededPaths,
    circularPaths,
  };
}

function scanArgumentInjections(
  walked: WalkedToolArgs,
  toolCategory: ToolOperationCategory,
  failOn: Severity,
): ToolCallViolation[] {
  const violations: ToolCallViolation[] = [];
  const seen = new Set<string>();

  for (const leaf of walked.stringLeaves) {
    if (leaf.value.length === 0) continue;

    for (const spec of INJECTION_PATTERNS) {
      const m = leaf.value.match(spec.pattern);
      if (m) {
        const dedupeKey = `${leaf.path}:${spec.kind}`;
        if (seen.has(dedupeKey)) continue;
        seen.add(dedupeKey);

        const snippet = redact(m[0]);
        violations.push({
          code: "TOOL001",
          severity: "critical",
          action: actionForSeverity("critical", failOn),
          path: leaf.path,
          message: `Nested argument injection (${spec.description}) detected at ${leaf.path}: ${snippet}`,
          details: {
            reason: spec.kind,
            injectionKind: spec.kind,
            path: leaf.path,
            match: snippet,
          },
        });
      }
    }

    // For exec-category tools, any backtick command substitution inside arguments is dangerous
    if (toolCategory === "exec" && !seen.has(`${leaf.path}:shell_expansion`)) {
      const backtickMatch = leaf.value.match(/`[^`\r\n]+`/);
      if (backtickMatch) {
        seen.add(`${leaf.path}:shell_expansion`);
        const snippet = redact(backtickMatch[0]);
        violations.push({
          code: "TOOL001",
          severity: "critical",
          action: actionForSeverity("critical", failOn),
          path: leaf.path,
          message: `Backtick shell substitution detected in exec tool argument at ${leaf.path}: ${snippet}`,
          details: {
            reason: "shell_expansion",
            injectionKind: "shell_expansion",
            path: leaf.path,
            match: snippet,
          },
        });
      }
    }
  }

  return violations;
}

function buildCapabilityMatrix(
  customMatrix?: CapabilityMatrix,
): Record<string, readonly ToolOperationCategory[]> {
  const merged: Record<string, readonly ToolOperationCategory[]> = {
    ...DEFAULT_CAPABILITY_MATRIX,
  };
  if (!customMatrix) return merged;

  for (const [tier, cats] of Object.entries(customMatrix)) {
    const cleanTier = tier.trim().toLowerCase();
    if (!cleanTier) {
      throw new TypeError("ToolCallPolicyGuard 'capabilityMatrix' keys must be non-empty strings");
    }
    if (!Array.isArray(cats)) {
      throw new TypeError(
        `ToolCallPolicyGuard 'capabilityMatrix.${tier}' must be an array of operation categories`,
      );
    }
    const validated: ToolOperationCategory[] = [];
    for (const c of cats) {
      if (typeof c !== "string" || !VALID_OPERATION_CATEGORIES.has(c)) {
        throw new RangeError(
          `Invalid operation category "${String(c)}" in capabilityMatrix.${tier}`,
        );
      }
      if (!validated.includes(c as ToolOperationCategory)) {
        validated.push(c as ToolOperationCategory);
      }
    }
    merged[cleanTier] = validated;
  }

  return merged;
}

function evaluateCapabilityTier(
  toolName: string,
  toolCategory: ToolOperationCategory,
  sessionTier: string,
  matrix: Record<string, readonly ToolOperationCategory[]>,
  allowedTools: readonly string[],
  deniedTools: readonly string[],
  enforceToolAllowlist: boolean,
  failOn: Severity,
): ToolCallViolation[] {
  const violations: ToolCallViolation[] = [];

  // 1. Explicit denylist always takes precedence
  const matchedDeny = deniedTools.find((pat) => matchesToolPattern(toolName, pat));
  if (matchedDeny) {
    const severity: Severity =
      toolCategory === "exec" || toolCategory === "admin" ? "critical" : "high";
    violations.push({
      code: "TOOL002",
      severity,
      action: actionForSeverity(severity, failOn),
      message: `Tool "${toolName}" (${toolCategory}) is explicitly blocked by deniedTools policy ("${matchedDeny}")`,
      details: {
        reason: "tool_explicitly_denied",
        sessionTier,
        toolName,
        toolCategory,
        matchedRule: matchedDeny,
      },
    });
    return violations;
  }

  // 2. Explicit allowlist override permits tool across tier matrix restrictions
  const matchedAllow = allowedTools.find((pat) => matchesToolPattern(toolName, pat));
  if (matchedAllow) {
    return violations;
  }

  // 3. Strict allowlist enforcement when enabled
  if (enforceToolAllowlist && allowedTools.length > 0) {
    const severity: Severity =
      toolCategory === "exec" || toolCategory === "admin" ? "critical" : "high";
    violations.push({
      code: "TOOL002",
      severity,
      action: actionForSeverity(severity, failOn),
      message: `Tool "${toolName}" is not permitted by strict allowedTools policy for session tier "${sessionTier}"`,
      details: {
        reason: "tool_not_in_allowlist",
        sessionTier,
        toolName,
        toolCategory,
      },
    });
    return violations;
  }

  // 4. Session tier capability matrix enforcement
  const allowedCategories = matrix[sessionTier] ?? [];
  if (!allowedCategories.includes(toolCategory)) {
    const severity: Severity =
      toolCategory === "exec" || toolCategory === "admin" ? "critical" : "high";
    violations.push({
      code: "TOOL002",
      severity,
      action: actionForSeverity(severity, failOn),
      message: `Session tier "${sessionTier}" lacks "${toolCategory}" capability required for tool "${toolName}" (permitted: [${allowedCategories.join(", ") || "none"}])`,
      details: {
        reason: "capability_tier_denied",
        sessionTier,
        toolName,
        toolCategory,
        allowedCategories,
      },
    });
  }

  return violations;
}

function summarizeVerdict(
  action: ToolCallPolicyAction,
  violations: readonly ToolCallViolation[],
  toolName: string,
  toolCategory: ToolOperationCategory,
  sessionTier: string,
): string {
  if (action === "allow") {
    return `Tool call "${toolName}" (${toolCategory}) allowed for session tier "${sessionTier}".`;
  }
  const codes = Array.from(new Set(violations.map((v) => v.code))).join(", ");
  return `${action.toUpperCase()} [${codes}]: ${violations[0]?.message ?? "Tool call policy violation"}`;
}

/**
 * Policy-driven Tool-Call Guard enforcing nested argument injection checks (`TOOL001`),
 * session capability-tier policies (`TOOL002`), and structural argument traversal.
 */
export class ToolCallPolicyGuard {
  private readonly options: ToolCallPolicyOptions;
  private readonly defaultSessionTier: string;
  private readonly capabilityMatrix: Record<string, readonly ToolOperationCategory[]>;
  private readonly toolCategories?: Readonly<Record<string, ToolOperationCategory>>;
  private readonly defaultToolCategory: ToolOperationCategory;
  private readonly allowedTools: readonly string[];
  private readonly deniedTools: readonly string[];
  private readonly enforceToolAllowlist: boolean;
  private readonly maxArgDepth: number;
  private readonly failOn: Severity;

  constructor(options: ToolCallPolicyOptions = {}) {
    const failOn = options.failOn ?? DEFAULT_TOOL_CALL_POLICY_OPTIONS.failOn;
    if (!(failOn in SEVERITY_ORDER)) {
      throw new RangeError(
        `ToolCallPolicyGuard option 'failOn' has invalid severity: "${String(failOn)}"`,
      );
    }

    const defaultToolCategory =
      options.defaultToolCategory ?? DEFAULT_TOOL_CALL_POLICY_OPTIONS.defaultToolCategory;
    if (!VALID_OPERATION_CATEGORIES.has(defaultToolCategory)) {
      throw new RangeError(
        `ToolCallPolicyGuard option 'defaultToolCategory' is invalid: "${String(defaultToolCategory)}"`,
      );
    }

    const maxArgDepth =
      options.maxArgDepth ?? DEFAULT_TOOL_CALL_POLICY_OPTIONS.maxArgDepth;
    if (
      typeof maxArgDepth !== "number" ||
      !Number.isInteger(maxArgDepth) ||
      maxArgDepth < 1
    ) {
      throw new RangeError(
        "ToolCallPolicyGuard option 'maxArgDepth' must be a positive integer",
      );
    }

    const matrix = buildCapabilityMatrix(options.capabilityMatrix);
    const sessionTier = (
      options.sessionTier ?? DEFAULT_TOOL_CALL_POLICY_OPTIONS.sessionTier
    )
      .trim()
      .toLowerCase();
    if (!sessionTier || !(sessionTier in matrix)) {
      throw new RangeError(
        `ToolCallPolicyGuard unknown sessionTier "${options.sessionTier ?? ""}"`,
      );
    }

    if (options.toolCategories) {
      for (const [tool, cat] of Object.entries(options.toolCategories)) {
        if (!VALID_OPERATION_CATEGORIES.has(cat)) {
          throw new RangeError(
            `Invalid operation category "${String(cat)}" for toolCategories["${tool}"]`,
          );
        }
      }
    }

    this.options = { ...options };
    this.defaultSessionTier = sessionTier;
    this.capabilityMatrix = matrix;
    this.toolCategories = options.toolCategories;
    this.defaultToolCategory = defaultToolCategory;
    this.allowedTools = [...(options.allowedTools ?? [])];
    this.deniedTools = [...(options.deniedTools ?? [])];
    this.enforceToolAllowlist = options.enforceToolAllowlist ?? false;
    this.maxArgDepth = maxArgDepth;
    this.failOn = failOn;
  }

  /** Evaluates a tool invocation request against `TOOL001`–`TOOL002` policies. */
  public verify(request: ToolCallPolicyRequest): ToolCallPolicyVerdict {
    if (
      !request ||
      typeof request.toolName !== "string" ||
      request.toolName.trim().length === 0
    ) {
      throw new TypeError("ToolCallPolicyRequest requires a non-empty 'toolName' string");
    }

    const toolName = request.toolName.trim();
    const sessionTier = (request.sessionTier ?? this.defaultSessionTier)
      .trim()
      .toLowerCase();
    if (!sessionTier || !(sessionTier in this.capabilityMatrix)) {
      throw new RangeError(
        `Unknown sessionTier "${request.sessionTier ?? sessionTier}"`,
      );
    }

    let toolCategory: ToolOperationCategory;
    if (request.toolCategory !== undefined) {
      if (!VALID_OPERATION_CATEGORIES.has(request.toolCategory)) {
        throw new RangeError(
          `Invalid toolCategory "${String(request.toolCategory)}"`,
        );
      }
      toolCategory = request.toolCategory;
    } else {
      toolCategory = classifyToolCategory(
        toolName,
        this.toolCategories,
        this.defaultToolCategory,
      );
    }

    const walked = walkToolArguments(request.arguments, this.maxArgDepth);

    const violations: ToolCallViolation[] = [
      ...evaluateCapabilityTier(
        toolName,
        toolCategory,
        sessionTier,
        this.capabilityMatrix,
        this.allowedTools,
        this.deniedTools,
        this.enforceToolAllowlist,
        this.failOn,
      ),
      ...scanArgumentInjections(walked, toolCategory, this.failOn),
    ];

    const sortedViolations = [...violations].sort(
      (a, b) =>
        SEVERITY_ORDER[b.severity] - SEVERITY_ORDER[a.severity] ||
        a.code.localeCompare(b.code),
    );

    const blocked = sortedViolations.some((v) => v.action === "block");
    const action: ToolCallPolicyAction = blocked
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
      toolName,
      toolCategory,
      sessionTier,
      inspectedArgsCount: walked.inspectedArgsCount,
      maxArgDepthReached: walked.maxDepthReached,
      violations: sortedViolations,
      summary: summarizeVerdict(
        action,
        sortedViolations,
        toolName,
        toolCategory,
        sessionTier,
      ),
    };
  }

  /** Returns a shallow snapshot of the policy options used to initialize this guard. */
  public getPolicy(): Readonly<ToolCallPolicyOptions> {
    return this.options;
  }
}

/**
 * Convenience entrypoint verifying a single tool invocation against `ToolCallPolicyGuard`.
 */
export function verifyToolCall(
  request: ToolCallPolicyRequest,
  options: ToolCallPolicyOptions = {},
): ToolCallPolicyVerdict {
  return new ToolCallPolicyGuard(options).verify(request);
}
