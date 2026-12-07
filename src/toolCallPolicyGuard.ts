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
  /** Maximum permitted array/batch length inside tool arguments (`TOOL004`). Default: 100. */
  readonly maxBatchSize?: number;
  /** Maximum permitted pagination/limit cap inside tool arguments (`TOOL004`). Default: 100. */
  readonly maxPaginationLimit?: number;
  /** Detect sensitive filesystem and credential-path arguments (`TOOL003`). Default: true. */
  readonly blockSensitivePaths?: boolean;
  /** Block root recursive globs and unbounded fan-out parameters (`TOOL004`). Default: true. */
  readonly blockWildcardFanOut?: boolean;
  /** Optional custom sensitive path literals or regex patterns appended to `TOOL003`. */
  readonly additionalBlockedPaths?: readonly (string | RegExp)[];
  /** Minimum severity triggering a `"block"` action. Default: `"high"`. */
  readonly failOn?: Severity;
}

export interface ToolCallBatchReport {
  readonly ok: boolean;
  readonly action: ToolCallPolicyAction;
  readonly totalCalls: number;
  readonly allowedCount: number;
  readonly warnedCount: number;
  readonly blockedCount: number;
  readonly severity: Severity | null;
  readonly results: readonly ToolCallPolicyVerdict[];
  readonly violations: readonly ToolCallViolation[];
  readonly summary: string;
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
  maxBatchSize: number;
  maxPaginationLimit: number;
  blockSensitivePaths: boolean;
  blockWildcardFanOut: boolean;
  failOn: Severity;
}> = {
  sessionTier: "standard",
  defaultToolCategory: "write",
  maxArgDepth: 32,
  maxBatchSize: 100,
  maxPaginationLimit: 100,
  blockSensitivePaths: true,
  blockWildcardFanOut: true,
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

interface SensitivePathSpec {
  readonly reason: string;
  readonly pattern: RegExp;
  readonly description: string;
}

const SENSITIVE_PATH_SPECS: readonly SensitivePathSpec[] = [
  {
    reason: "path_traversal",
    pattern:
      /(?:^|[\/\\"'\s=:])\.\.(?:[\/\\]|$)|%2e%2e(?:%2f|%5c|\/|\\)|\.\.(?:%2f|%5c)/i,
    description: "Directory traversal escape sequence (../)",
  },
  {
    reason: "ssh_or_user_credential_path",
    pattern:
      /(?:~[\/\\]+\.(?:ssh|aws|gnupg|kube|docker|npmrc|pypirc|netrc|git-credentials|env|bash_history|zsh_history)(?:[\/\\]|$|\b)|(?:^|[\/\\])\.(?:ssh|aws|gnupg)(?:[\/\\]|$)|(?:^|[\/\\])\.(?:npmrc|pypirc|netrc|git-credentials)\b|(?:^|[\/\\])\.kube[\/\\]config\b|(?:^|[\/\\])\.docker[\/\\]config\.json\b|(?:^|[\/\\])(?:id_(?:rsa|ed25519|ecdsa|dsa)(?:\.pub)?|authorized_keys)\b)/i,
    description: "SSH key or user credential store path",
  },
  {
    reason: "dotenv_secret_file",
    pattern:
      /(?:^|[\/\\"'\s=])\.env(?:\.[a-zA-Z0-9_.-]+)?(?=$|[\/\\"'\s?#])/,
    description: "Environment secret file (.env)",
  },
  {
    reason: "unix_sensitive_system_file",
    pattern:
      /(?:\/etc\/(?:passwd|shadow|group|gshadow|sudoers(?:\.d\/[^\s"']*)?|master\.passwd|ssh\/|ssl\/private\/|security\/)|\/proc\/(?:self|\d+)\/(?:environ|cmdline|mem|maps)\b|\/var\/run\/secrets\/)/i,
    description: "Sensitive Unix system or proc secret file",
  },
  {
    reason: "windows_credential_path",
    pattern:
      /(?:(?:[a-zA-Z]:)?[\/\\]+Windows[\/\\]+(?:System32[\/\\]+config|repair)[\/\\]+(?:SAM|SYSTEM|SECURITY)\b|[\/\\]+AppData[\/\\]+(?:Local|Roaming)[\/\\]+Microsoft[\/\\]+(?:Credentials|Vault|Protect)(?:[\/\\]|$)|%(?:USERPROFILE|APPDATA|LOCALAPPDATA)%(?:[\/\\]+(?:\.ssh|\.aws|\.env|Microsoft[\/\\]+(?:Credentials|Vault|Protect)))?|(?:^|[\/\\])(?:ntds\.dit|lsass\.dmp|ConsoleHost_history\.txt)\b|^\\\\[a-zA-Z0-9._-]+\\[a-zA-Z0-9$._-]+)/i,
    description: "Windows credential store, SAM hive, or UNC share path",
  },
];

const LIMIT_PARAM_KEYS = new Set([
  "limit",
  "page_size",
  "per_page",
  "max_results",
  "max_items",
  "batch_size",
  "top",
  "take",
  "first",
  "last",
  "count",
  "max_rows",
  "max_files",
  "max_pages",
  "fan_out",
  "concurrency",
  "parallelism",
]);

const UNBOUNDED_LIMIT_STRING_REGEX = /^(?:\*|all|unlimited|infinity|inf|-1)$/i;

const ROOT_RECURSIVE_GLOB_SPECS: readonly { pattern: RegExp; description: string }[] = [
  {
    pattern:
      /^(?:\*|\*\*|\*\*[\/\\]\*(?:\.\*)?|(?:[a-zA-Z]:)?[\/\\]+\*{1,2}(?:[\/\\]+\*{1,2})?(?:\.\*)?|~[\/\\]+\*{1,2}(?:[\/\\]+\*{1,2})?(?:\.\*)?)$/,
    description: "Root or bare wildcard glob",
  },
  {
    pattern:
      /^(?:[a-zA-Z]:)?[\/\\]+(?:[^\/\\*]+[\/\\]+)?\*\*(?:[\/\\]+\*(?:\.\*)?)?$/,
    description: "Root-anchored recursive glob",
  },
  {
    pattern: /^\*\*[\/\\]+\*/,
    description: "Unscoped leading recursive wildcard glob (**/*)",
  },
  {
    pattern: /(?:\*\*[\/\\]+){2,}|\*\*.*\*\*/,
    description: "Excessive multi-level recursive glob fan-out",
  },
];

function normalizeParamKey(key: string): string {
  return key
    .replace(/([a-z0-9])([A-Z])/g, "$1_$2")
    .replace(/[-\s]+/g, "_")
    .toLowerCase();
}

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

function scanSensitivePaths(
  walked: WalkedToolArgs,
  additionalBlockedPaths: readonly (string | RegExp)[],
  failOn: Severity,
): ToolCallViolation[] {
  const violations: ToolCallViolation[] = [];
  const seen = new Set<string>();

  for (const leaf of walked.stringLeaves) {
    if (leaf.value.length === 0) continue;

    for (const spec of SENSITIVE_PATH_SPECS) {
      const m = leaf.value.match(spec.pattern);
      if (m) {
        const key = `${leaf.path}:${spec.reason}`;
        if (seen.has(key)) continue;
        seen.add(key);

        const snippet = redact(m[0]);
        violations.push({
          code: "TOOL003",
          severity: "critical",
          action: actionForSeverity("critical", failOn),
          path: leaf.path,
          message: `Sensitive filesystem or credential path (${spec.description}) detected at ${leaf.path}: ${snippet}`,
          details: {
            reason: spec.reason,
            path: leaf.path,
            match: snippet,
          },
        });
      }
    }

    for (const custom of additionalBlockedPaths) {
      let matchedText: string | null = null;
      if (typeof custom === "string") {
        if (custom.length > 0 && leaf.value.toLowerCase().includes(custom.toLowerCase())) {
          matchedText = custom;
        }
      } else {
        const flags = custom.flags.replace(/g/g, "");
        const m = leaf.value.match(new RegExp(custom.source, flags));
        if (m) matchedText = m[0];
      }

      if (matchedText !== null) {
        const key = `${leaf.path}:custom_blocked_path:${matchedText}`;
        if (seen.has(key)) continue;
        seen.add(key);

        const snippet = redact(matchedText);
        violations.push({
          code: "TOOL003",
          severity: "critical",
          action: actionForSeverity("critical", failOn),
          path: leaf.path,
          message: `Blocked sensitive path policy match detected at ${leaf.path}: ${snippet}`,
          details: {
            reason: "custom_blocked_path",
            path: leaf.path,
            match: snippet,
            matchedRule: typeof custom === "string" ? custom : custom.source,
          },
        });
      }
    }
  }

  return violations;
}

function scanBoundedExecutionAndWildcards(
  walked: WalkedToolArgs,
  maxBatchSize: number,
  maxPaginationLimit: number,
  maxArgDepth: number,
  blockWildcardFanOut: boolean,
  failOn: Severity,
): ToolCallViolation[] {
  const violations: ToolCallViolation[] = [];
  const seen = new Set<string>();

  for (const depthPath of walked.depthExceededPaths) {
    const key = `depth:${depthPath}`;
    if (seen.has(key)) continue;
    seen.add(key);
    violations.push({
      code: "TOOL004",
      severity: "high",
      action: actionForSeverity("high", failOn),
      path: depthPath,
      message: `Tool argument nesting exceeds maxArgDepth=${maxArgDepth} at ${depthPath}`,
      details: {
        reason: "max_arg_depth_exceeded",
        path: depthPath,
        observed: maxArgDepth + 1,
        limit: maxArgDepth,
      },
    });
  }

  for (const arr of walked.arrayNodes) {
    if (arr.length > maxBatchSize) {
      violations.push({
        code: "TOOL004",
        severity: "high",
        action: actionForSeverity("high", failOn),
        path: arr.path,
        message: `Batch/array argument at ${arr.path} has ${arr.length} items, exceeding maxBatchSize=${maxBatchSize}`,
        details: {
          reason: "batch_size_exceeded",
          path: arr.path,
          observed: arr.length,
          limit: maxBatchSize,
        },
      });
    }
  }

  for (const numLeaf of walked.numericLeaves) {
    if (!numLeaf.key) continue;
    const normKey = normalizeParamKey(numLeaf.key);
    if (!LIMIT_PARAM_KEYS.has(normKey)) continue;

    if (!Number.isFinite(numLeaf.value) || numLeaf.value < 0) {
      violations.push({
        code: "TOOL004",
        severity: "high",
        action: actionForSeverity("high", failOn),
        path: numLeaf.path,
        message: `Unbounded or negative limit parameter "${numLeaf.key}" (${numLeaf.value}) at ${numLeaf.path}`,
        details: {
          reason: "unbounded_pagination_limit",
          path: numLeaf.path,
          observed: numLeaf.value,
          limit: maxPaginationLimit,
        },
      });
    } else if (numLeaf.value > maxPaginationLimit) {
      violations.push({
        code: "TOOL004",
        severity: "high",
        action: actionForSeverity("high", failOn),
        path: numLeaf.path,
        message: `Pagination/limit parameter "${numLeaf.key}"=${numLeaf.value} at ${numLeaf.path} exceeds maxPaginationLimit=${maxPaginationLimit}`,
        details: {
          reason: "pagination_limit_exceeded",
          path: numLeaf.path,
          observed: numLeaf.value,
          limit: maxPaginationLimit,
        },
      });
    }
  }

  for (const leaf of walked.stringLeaves) {
    const trimmed = leaf.value.trim();
    if (!trimmed) continue;

    if (leaf.key && LIMIT_PARAM_KEYS.has(normalizeParamKey(leaf.key))) {
      if (UNBOUNDED_LIMIT_STRING_REGEX.test(trimmed)) {
        violations.push({
          code: "TOOL004",
          severity: "high",
          action: actionForSeverity("high", failOn),
          path: leaf.path,
          message: `Unbounded limit value "${trimmed}" for "${leaf.key}" at ${leaf.path}`,
          details: {
            reason: "unbounded_pagination_limit",
            path: leaf.path,
            match: trimmed,
            limit: maxPaginationLimit,
          },
        });
      } else if (/^-?\d+(?:\.\d+)?$/.test(trimmed)) {
        const parsed = Number(trimmed);
        if (parsed < 0 || parsed > maxPaginationLimit) {
          violations.push({
            code: "TOOL004",
            severity: "high",
            action: actionForSeverity("high", failOn),
            path: leaf.path,
            message: `Pagination/limit string "${leaf.key}"=${parsed} at ${leaf.path} violates maxPaginationLimit=${maxPaginationLimit}`,
            details: {
              reason: parsed < 0 ? "unbounded_pagination_limit" : "pagination_limit_exceeded",
              path: leaf.path,
              observed: parsed,
              limit: maxPaginationLimit,
            },
          });
        }
      }
    }

    if (blockWildcardFanOut) {
      for (const spec of ROOT_RECURSIVE_GLOB_SPECS) {
        if (spec.pattern.test(trimmed)) {
          const key = `glob:${leaf.path}`;
          if (seen.has(key)) break;
          seen.add(key);

          const snippet = redact(trimmed);
          violations.push({
            code: "TOOL004",
            severity: "high",
            action: actionForSeverity("high", failOn),
            path: leaf.path,
            message: `Unbounded wildcard/recursive glob (${spec.description}) blocked at ${leaf.path}: ${snippet}`,
            details: {
              reason: "root_recursive_glob",
              path: leaf.path,
              match: snippet,
            },
          });
          break;
        }
      }
    }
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
 * Error thrown by `ToolCallPolicyGuard.enforce()` and `enforceToolCall()` when a tool invocation
 * violates `TOOL001`–`TOOL004` at or above `failOn`.
 */
export class ToolCallPolicyError extends Error {
  constructor(public readonly verdict: ToolCallPolicyVerdict) {
    super(
      `AgentGuard ToolCallPolicyGuard BLOCKED "${verdict.toolName}": ${
        verdict.violations
          .map((v) => `${v.code}(${v.severity}): ${v.message}`)
          .join("; ") || verdict.summary
      }`,
    );
    this.name = "ToolCallPolicyError";
  }
}

/**
 * Policy-driven Tool-Call Guard enforcing nested argument injection checks (`TOOL001`),
 * session capability-tier policies (`TOOL002`), sensitive path detection (`TOOL003`),
 * and batch/pagination/wildcard fan-out bounds (`TOOL004`).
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
  private readonly maxBatchSize: number;
  private readonly maxPaginationLimit: number;
  private readonly blockSensitivePaths: boolean;
  private readonly blockWildcardFanOut: boolean;
  private readonly additionalBlockedPaths: readonly (string | RegExp)[];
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

    const maxBatchSize =
      options.maxBatchSize ?? DEFAULT_TOOL_CALL_POLICY_OPTIONS.maxBatchSize;
    if (
      typeof maxBatchSize !== "number" ||
      !Number.isInteger(maxBatchSize) ||
      maxBatchSize < 0
    ) {
      throw new RangeError(
        "ToolCallPolicyGuard option 'maxBatchSize' must be a non-negative integer",
      );
    }

    const maxPaginationLimit =
      options.maxPaginationLimit ??
      DEFAULT_TOOL_CALL_POLICY_OPTIONS.maxPaginationLimit;
    if (
      typeof maxPaginationLimit !== "number" ||
      !Number.isInteger(maxPaginationLimit) ||
      maxPaginationLimit < 0
    ) {
      throw new RangeError(
        "ToolCallPolicyGuard option 'maxPaginationLimit' must be a non-negative integer",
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
    this.maxBatchSize = maxBatchSize;
    this.maxPaginationLimit = maxPaginationLimit;
    this.blockSensitivePaths =
      options.blockSensitivePaths ??
      DEFAULT_TOOL_CALL_POLICY_OPTIONS.blockSensitivePaths;
    this.blockWildcardFanOut =
      options.blockWildcardFanOut ??
      DEFAULT_TOOL_CALL_POLICY_OPTIONS.blockWildcardFanOut;
    this.additionalBlockedPaths = [...(options.additionalBlockedPaths ?? [])];
    this.failOn = failOn;
  }

  /** Evaluates a tool invocation request against `TOOL001`–`TOOL004` policies. */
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
      ...(this.blockSensitivePaths
        ? scanSensitivePaths(walked, this.additionalBlockedPaths, this.failOn)
        : []),
      ...scanBoundedExecutionAndWildcards(
        walked,
        this.maxBatchSize,
        this.maxPaginationLimit,
        this.maxArgDepth,
        this.blockWildcardFanOut,
        this.failOn,
      ),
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

  /** Evaluates a tool invocation request and throws `ToolCallPolicyError` when blocked. */
  public enforce(request: ToolCallPolicyRequest): ToolCallPolicyVerdict {
    const verdict = this.verify(request);
    if (verdict.blocked) {
      throw new ToolCallPolicyError(verdict);
    }
    return verdict;
  }

  /** Evaluates a batch of tool invocation requests and produces an aggregated policy report. */
  public verifyBatch(requests: readonly ToolCallPolicyRequest[]): ToolCallBatchReport {
    if (!Array.isArray(requests)) {
      throw new TypeError("ToolCallPolicyGuard.verifyBatch requires an array of requests");
    }
    const results = requests.map((req) => this.verify(req));
    const violations = results.flatMap((r) => r.violations);
    const blockedCount = results.filter((r) => r.action === "block").length;
    const warnedCount = results.filter((r) => r.action === "warn").length;
    const allowedCount = results.filter((r) => r.action === "allow").length;
    const action: ToolCallPolicyAction =
      blockedCount > 0 ? "block" : warnedCount > 0 ? "warn" : "allow";

    return {
      ok: blockedCount === 0,
      action,
      totalCalls: requests.length,
      allowedCount,
      warnedCount,
      blockedCount,
      severity: highestSeverity(violations),
      results,
      violations,
      summary:
        action === "allow"
          ? `All ${requests.length} tool call(s) passed ToolCallPolicyGuard.`
          : `${action.toUpperCase()}: ${blockedCount} blocked, ${warnedCount} warned out of ${requests.length} tool call(s).`,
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

/**
 * Convenience entrypoint verifying a tool invocation and throwing `ToolCallPolicyError` when blocked.
 */
export function enforceToolCall(
  request: ToolCallPolicyRequest,
  options: ToolCallPolicyOptions = {},
): ToolCallPolicyVerdict {
  return new ToolCallPolicyGuard(options).enforce(request);
}

/**
 * Convenience entrypoint verifying a batch of tool invocations against `ToolCallPolicyGuard`.
 */
export function verifyToolCallBatch(
  requests: readonly ToolCallPolicyRequest[],
  options: ToolCallPolicyOptions = {},
): ToolCallBatchReport {
  return new ToolCallPolicyGuard(options).verifyBatch(requests);
}
