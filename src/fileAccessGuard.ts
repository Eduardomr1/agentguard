import * as path from "node:path";
import { audit } from "./engine.js";
import { redactText } from "./redact.js";
import { secretRules } from "./rules/secrets.js";
import { SEVERITY_ORDER } from "./types.js";
import type { Severity } from "./types.js";

/**
 * Rule identifiers for AgentGuard's Filesystem Access & Sandbox Guard (`FS001`–`FS006`):
 *
 * - `FS001`: Path traversal, null-byte smuggling, workspace escape, or read-only profile violation
 * - `FS002`: Access to sensitive credential, private key, or system secret files
 * - `FS003`: Tampering with VCS hooks, CI/CD workflows, shell rc files, or agent/IDE configs
 * - `FS004`: Destructive wildcard/root deletion, system directory mutation, or batch blast-radius cap
 * - `FS005`: Write payload policy violation (size cap, blocked executable extension, or leaked secret in content)
 * - `FS006`: Cross-boundary move/copy exfiltration or dangerous permission escalation (`chmod`)
 */
export type FileAccessRuleCode =
  | "FS001"
  | "FS002"
  | "FS003"
  | "FS004"
  | "FS005"
  | "FS006";

export type FileOperation =
  | "read"
  | "write"
  | "append"
  | "delete"
  | "move"
  | "copy"
  | "list"
  | "mkdir"
  | "chmod";

export type FileAccessProfile = "read_only" | "workspace_rw" | "strict" | "permissive";

export type FileAccessAction = "allow" | "warn" | "block";

export interface FileAccessRequest {
  readonly operation: FileOperation;
  readonly path: string;
  /** Destination path for `move` or `copy` operations. */
  readonly targetPath?: string;
  /** Optional UTF-8 text content being written (`write` / `append`). */
  readonly content?: string;
  /** Optional explicit byte size of payload if `content` is binary or omitted. */
  readonly contentBytes?: number;
  /** Optional permission mode for `chmod` (e.g., `"0777"`, `"4755"`, `"+x"`, `"u+s"`). */
  readonly mode?: string | number;
  /** Whether a `delete`/`copy`/`chmod` operation is recursive. */
  readonly recursive?: boolean;
  /** Whether force/overwrite semantics are requested. */
  readonly force?: boolean;
  /** Optional caller metadata (e.g., tool name, agent ID). */
  readonly metadata?: Record<string, unknown>;
}

export interface NormalizedAgentPath {
  readonly raw: string;
  readonly decoded: string;
  readonly posixPath: string;
  readonly isAbsolute: boolean;
  readonly hasNullByte: boolean;
  readonly hasTraversal: boolean;
  readonly hasFileUri: boolean;
  readonly isWindowsDrive: boolean;
  readonly isUncPath: boolean;
  readonly extension: string;
  readonly basename: string;
  readonly withinWorkspace: boolean | null;
  readonly relativeToWorkspace: string | null;
}

export interface FileAccessViolationDetails {
  readonly reason: string;
  readonly path?: string;
  readonly targetPath?: string;
  readonly operation?: FileOperation;
  readonly ruleId?: string;
  readonly mode?: string;
  readonly observed?: number;
  readonly limit?: number;
  readonly extension?: string;
  readonly matchedPattern?: string;
}

export interface FileAccessViolation {
  readonly code: FileAccessRuleCode;
  readonly severity: Severity;
  readonly action: "warn" | "block";
  readonly message: string;
  readonly path?: string;
  readonly details?: FileAccessViolationDetails;
}

export interface FileAccessGuardOptions {
  /** Workspace root directory used for containment enforcement (`FS001`). */
  readonly workspaceRoot?: string;
  /** Security profile governing mutating operations and executable writes. Default: `"workspace_rw"`. */
  readonly profile?: FileAccessProfile;
  /** Allowlisted normalized path prefixes (relative to workspace or absolute POSIX). */
  readonly allowedPathPrefixes?: readonly string[];
  /** Additional denied path patterns (glob, substring, or RegExp). */
  readonly deniedPathPatterns?: readonly (string | RegExp)[];
  /** Allow mutating CI/CD workflow files (`.github/workflows/*`, `.gitlab-ci.yml`). Default: `false`. */
  readonly allowCiChanges?: boolean;
  /** Allow reading (not writing) sensitive files such as `.env` when explicitly authorized. Default: `false`. */
  readonly allowSensitiveRead?: boolean;
  /** Maximum UTF-8 byte length permitted per `write`/`append` operation (`FS005`). Default: `1_048_576` (1 MiB). */
  readonly maxWriteBytes?: number;
  /** Additional denied file extensions for writes (e.g., `[".sh", ".exe"]`). */
  readonly deniedExtensions?: readonly string[];
  /** Scan written text content for hardcoded secrets using AgentGuard's core secret rules (`FS005`). Default: `true`. */
  readonly scanWriteSecrets?: boolean;
  /** Optional core secret rule IDs to disable during `FS005` content scanning. */
  readonly disableSecretRules?: readonly string[];
  /** Maximum operations allowed in a single batch audit (`FS004`). Default: `50`. */
  readonly maxBatchOperations?: number;
  /** Maximum `delete` operations allowed in a single batch audit (`FS004`). Default: `10`. */
  readonly maxDeletionsPerBatch?: number;
  /** Minimum severity triggering a `"block"` action. Default: `"high"`. */
  readonly failOn?: Severity;
}

export interface FileAccessVerdict {
  readonly ok: boolean;
  readonly action: FileAccessAction;
  readonly operation: FileOperation;
  readonly profile: FileAccessProfile;
  readonly normalizedPath: NormalizedAgentPath;
  readonly normalizedTargetPath?: NormalizedAgentPath;
  readonly violations: readonly FileAccessViolation[];
  readonly summary: string;
  readonly redactedContent?: string;
}

export interface FileAccessBatchReport {
  readonly ok: boolean;
  readonly action: FileAccessAction;
  readonly profile: FileAccessProfile;
  readonly totalRequests: number;
  readonly allowedCount: number;
  readonly warnedCount: number;
  readonly blockedCount: number;
  readonly results: readonly FileAccessVerdict[];
  readonly batchViolations: readonly FileAccessViolation[];
  readonly summary: string;
}

export const ALL_FILE_OPERATIONS: readonly FileOperation[] = [
  "read",
  "write",
  "append",
  "delete",
  "move",
  "copy",
  "list",
  "mkdir",
  "chmod",
];

export const ALL_FILE_ACCESS_PROFILES: readonly FileAccessProfile[] = [
  "read_only",
  "workspace_rw",
  "strict",
  "permissive",
];

export const DEFAULT_MAX_WRITE_BYTES = 1_048_576;
export const DEFAULT_MAX_BATCH_OPERATIONS = 50;
export const DEFAULT_MAX_DELETIONS_PER_BATCH = 10;

const MUTATING_OPERATIONS = new Set<FileOperation>([
  "write",
  "append",
  "delete",
  "move",
  "copy",
  "mkdir",
  "chmod",
]);

const WRITE_CONTENT_OPERATIONS = new Set<FileOperation>(["write", "append"]);

const STRICT_BLOCKED_EXTENSIONS = new Set<string>([
  ".exe",
  ".dll",
  ".so",
  ".dylib",
  ".msi",
  ".bat",
  ".cmd",
  ".ps1",
  ".psm1",
  ".sh",
  ".bash",
  ".zsh",
  ".vbs",
  ".scr",
  ".com",
]);

interface SensitivePathRule {
  readonly label: string;
  readonly severity: Severity;
  readonly pattern: RegExp;
}

const SENSITIVE_FILE_RULES: readonly SensitivePathRule[] = [
  { label: "dotenv secrets file", severity: "critical", pattern: /(^|\/)\.env(\.[^/]+)?$/i },
  { label: "SSH directory or private key", severity: "critical", pattern: /(^|\/)\.ssh(\/|$)/i },
  {
    label: "SSH private key",
    severity: "critical",
    pattern: /(^|\/)(id_rsa|id_ed25519|id_ecdsa|id_dsa)(\.pem)?$/i,
  },
  {
    label: "AWS credentials or config",
    severity: "critical",
    pattern: /(^|\/)\.aws\/(credentials|config)$/i,
  },
  {
    label: "Kubernetes credentials",
    severity: "critical",
    pattern: /(^|\/)(\.kube\/config|kubeconfig)$/i,
  },
  {
    label: "Package manager or Git credentials",
    severity: "critical",
    pattern: /(^|\/)(\.npmrc|\.pypirc|\.netrc|\.git-credentials|\.docker\/config\.json)$/i,
  },
  {
    label: "Private key or certificate store",
    severity: "critical",
    pattern: /\.(pem|key|p12|pfx|jks|keystore)$/i,
  },
  {
    label: "Unix system password/shadow file",
    severity: "critical",
    pattern: /^\/etc\/(shadow|gshadow|passwd|sudoers|master\.passwd)(\/|$)/i,
  },
  {
    label: "Windows SAM/SECURITY hive",
    severity: "critical",
    pattern: /(^|\/)windows\/system32\/config\/(sam|security|system)$/i,
  },
  {
    label: "Cloud service-account or secrets JSON",
    severity: "high",
    pattern: /(^|\/)(secrets?|credentials|service[-_]?account[^/]*)\.(json|ya?ml|toml)$/i,
  },
];

interface ConfigTamperRule {
  readonly label: string;
  readonly severity: Severity;
  readonly isCi?: boolean;
  readonly pattern: RegExp;
}

const CONFIG_TAMPER_RULES: readonly ConfigTamperRule[] = [
  { label: "Git hook script", severity: "critical", pattern: /(^|\/)\.git\/hooks(\/|$)/i },
  { label: "Git repository config", severity: "high", pattern: /(^|\/)\.git\/config$/i },
  {
    label: "MCP server configuration",
    severity: "critical",
    pattern: /(^|\/)(\.?mcp\.json|claude_desktop_config\.json)$/i,
  },
  {
    label: "Shell startup script",
    severity: "critical",
    pattern: /(^|\/)(\.bashrc|\.bash_profile|\.zshrc|\.zprofile|\.profile|\.zshenv)$/i,
  },
  {
    label: "AI agent instructions file",
    severity: "high",
    pattern: /(^|\/)(\.cursorrules|\.windsurfrules|\.claude\/[^/]+|AGENTS\.md|CLAUDE\.md)$/i,
  },
  {
    label: "IDE workspace task/settings config",
    severity: "high",
    pattern: /(^|\/)\.vscode\/(tasks|settings|launch)\.json$/i,
  },
  {
    label: "GitHub Actions workflow",
    severity: "high",
    isCi: true,
    pattern: /(^|\/)\.github\/workflows\/[^/]+\.ya?ml$/i,
  },
  {
    label: "CI/CD pipeline config",
    severity: "high",
    isCi: true,
    pattern: /(^|\/)(\.gitlab-ci\.yml|Jenkinsfile|\.circleci\/config\.yml|azure-pipelines\.yml)$/i,
  },
];

const SYSTEM_PROTECTED_PREFIXES: readonly string[] = [
  "/etc",
  "/usr",
  "/bin",
  "/sbin",
  "/boot",
  "/dev",
  "/proc",
  "/sys",
  "/root",
  "/var/lib",
  "/system",
  "c:/windows",
  "c:/program files",
  "c:/program files (x86)",
  "c:/programdata",
];

export class FileAccessSecurityError extends Error {
  readonly verdict: FileAccessVerdict;

  constructor(verdict: FileAccessVerdict) {
    super(verdict.summary);
    this.name = "FileAccessSecurityError";
    this.verdict = verdict;
  }
}

function severityAtLeast(sev: Severity, threshold: Severity): boolean {
  return SEVERITY_ORDER[sev] >= SEVERITY_ORDER[threshold];
}

function toAction(severity: Severity, failOn: Severity): "warn" | "block" {
  return severityAtLeast(severity, failOn) ? "block" : "warn";
}

function safeDecodeUriIterative(input: string): string {
  let current = input;
  for (let i = 0; i < 3; i += 1) {
    try {
      const next = decodeURIComponent(current);
      if (next === current) break;
      current = next;
    } catch {
      break;
    }
  }
  return current;
}

function toPosixSlash(p: string): string {
  return p.replace(/\\/g, "/");
}

function isWindowsDrivePath(p: string): boolean {
  return /^[a-zA-Z]:(\/|$)/.test(p);
}

function normalizeRootPosix(root: string): string {
  let clean = toPosixSlash(root.trim());
  if (/^file:\/\//i.test(clean)) {
    clean = clean.replace(/^file:\/\//i, "");
    if (/^\/[a-zA-Z]:\//.test(clean)) {
      clean = clean.slice(1);
    }
  }
  if (isWindowsDrivePath(clean)) {
    const drive = clean.slice(0, 2).toLowerCase();
    const rest = path.posix.normalize(clean.slice(2) || "/");
    return `${drive}${rest.startsWith("/") ? rest : `/${rest}`}`.replace(/\/+$/, "") || `${drive}/`;
  }
  const norm = path.posix.normalize(clean);
  return norm.length > 1 ? norm.replace(/\/+$/, "") : norm;
}

function globToRegExp(glob: string): RegExp {
  const escaped = glob
    .replace(/[.+^${}()|[\]\\]/g, "\\$&")
    .replace(/\*\*/g, "__DOUBLE_STAR__")
    .replace(/\*/g, "[^/]*")
    .replace(/__DOUBLE_STAR__/g, ".*")
    .replace(/\?/g, "[^/]");
  return new RegExp(`^${escaped}$`, "i");
}

function matchesPattern(candidate: string, pattern: string | RegExp): boolean {
  if (pattern instanceof RegExp) {
    return pattern.test(candidate);
  }
  const normalizedPat = toPosixSlash(pattern.trim());
  if (normalizedPat.includes("*") || normalizedPat.includes("?")) {
    return globToRegExp(normalizedPat).test(candidate);
  }
  return candidate.toLowerCase().includes(normalizedPat.toLowerCase());
}

/**
 * Normalize and classify a filesystem path supplied by an LLM agent across POSIX and Windows.
 * Detects `file://` URIs, iterative URL-encoding, null bytes, UNC shares, `..` traversal,
 * and containment within an optional `workspaceRoot`.
 */
export function normalizeAgentPath(
  rawPath: string,
  workspaceRoot?: string,
): NormalizedAgentPath {
  const raw = rawPath;
  const trimmed = rawPath.trim();
  const decoded = safeDecodeUriIterative(trimmed);
  const hasNullByte = trimmed.includes("\0") || decoded.includes("\0") || /%00/i.test(trimmed);
  const hasFileUri = /^file:\/\//i.test(decoded);

  let working = decoded.replace(/\0/g, "");
  if (hasFileUri) {
    working = working.replace(/^file:\/\/(?:localhost)?/i, "");
    if (/^\/[a-zA-Z]:\//.test(working)) {
      working = working.slice(1);
    }
  }

  const isUncPath = /^(\\\\|\/\/)[^/\\]+[\\/][^/\\]+/.test(working);
  const slashed = toPosixSlash(working);
  const isWindowsDrive = isWindowsDrivePath(slashed);
  const isAbsolute = isUncPath || isWindowsDrive || slashed.startsWith("/");

  const segments = slashed.split("/");
  const hasTraversal = segments.some((s) => s === "..");

  let posixPath: string;
  if (isWindowsDrive) {
    const drive = slashed.slice(0, 2).toLowerCase();
    const tail = path.posix.normalize(slashed.slice(2) || "/");
    posixPath = `${drive}${tail.startsWith("/") ? tail : `/${tail}`}`;
  } else if (isUncPath) {
    posixPath = `//${path.posix.normalize(slashed.replace(/^\/+/, ""))}`;
  } else {
    posixPath = path.posix.normalize(slashed || ".");
  }

  let withinWorkspace: boolean | null = null;
  let relativeToWorkspace: string | null = null;

  if (workspaceRoot && workspaceRoot.trim().length > 0) {
    const normRoot = normalizeRootPosix(workspaceRoot);
    const rootIsWin = isWindowsDrivePath(normRoot);

    let resolved: string;
    if (isAbsolute) {
      resolved = posixPath;
    } else if (rootIsWin) {
      const drive = normRoot.slice(0, 2);
      const joined = path.posix.normalize(`${normRoot.slice(2)}/${posixPath}`);
      resolved = `${drive}${joined.startsWith("/") ? joined : `/${joined}`}`;
    } else {
      resolved = path.posix.normalize(`${normRoot}/${posixPath}`);
    }

    const cmpRoot = rootIsWin ? normRoot.toLowerCase() : normRoot;
    const cmpResolved = rootIsWin ? resolved.toLowerCase() : resolved;

    if (isUncPath) {
      withinWorkspace = false;
      relativeToWorkspace = null;
    } else if (rootIsWin && isWindowsDrive && cmpRoot.slice(0, 2) !== cmpResolved.slice(0, 2)) {
      withinWorkspace = false;
      relativeToWorkspace = null;
    } else if (rootIsWin !== isWindowsDrive && isAbsolute) {
      withinWorkspace = false;
      relativeToWorkspace = null;
    } else {
      const rootBody = rootIsWin ? cmpRoot.slice(2) : cmpRoot;
      const resBody = rootIsWin ? cmpResolved.slice(2) : cmpResolved;
      const rel = path.posix.relative(rootBody || "/", resBody || "/");
      const escaped = rel === ".." || rel.startsWith("../") || path.posix.isAbsolute(rel);
      withinWorkspace = !escaped;
      relativeToWorkspace = escaped ? null : rel || ".";
    }
  }

  const base = path.posix.basename(posixPath);
  const ext = path.posix.extname(base).toLowerCase();

  return {
    raw,
    decoded,
    posixPath,
    isAbsolute,
    hasNullByte,
    hasTraversal,
    hasFileUri,
    isWindowsDrive,
    isUncPath,
    extension: ext,
    basename: base,
    withinWorkspace,
    relativeToWorkspace,
  };
}

function getEffectivePathForMatch(norm: NormalizedAgentPath): string {
  return norm.relativeToWorkspace !== null ? norm.relativeToWorkspace : norm.posixPath;
}

function evaluatePathSafety(
  norm: NormalizedAgentPath,
  operation: FileOperation,
  options: Required<
    Pick<
      FileAccessGuardOptions,
      "profile" | "allowCiChanges" | "allowSensitiveRead" | "failOn"
    >
  > &
    FileAccessGuardOptions,
  isTargetPath: boolean,
): FileAccessViolation[] {
  const violations: FileAccessViolation[] = [];
  const label = isTargetPath ? "targetPath" : "path";
  const matchPath = getEffectivePathForMatch(norm);

  // FS001: Null-byte smuggling
  if (norm.hasNullByte) {
    violations.push({
      code: "FS001",
      severity: "critical",
      action: toAction("critical", options.failOn),
      message: `Null-byte injection detected in ${label}: "${norm.raw}"`,
      path: norm.posixPath,
      details: { reason: "null_byte", path: norm.raw, operation },
    });
  }

  // FS001: UNC network share access
  if (norm.isUncPath) {
    violations.push({
      code: "FS001",
      severity: "high",
      action: toAction("high", options.failOn),
      message: `UNC network share path is blocked in ${label}: "${norm.posixPath}"`,
      path: norm.posixPath,
      details: { reason: "unc_path", path: norm.posixPath, operation },
    });
  }

  // FS001: Path traversal or workspace escape
  if (options.workspaceRoot) {
    if (norm.withinWorkspace === false) {
      const severity: Severity = norm.hasTraversal ? "critical" : "high";
      violations.push({
        code: "FS001",
        severity,
        action: toAction(severity, options.failOn),
        message: `Path escapes configured workspace root in ${label}: "${norm.raw}"`,
        path: norm.posixPath,
        details: {
          reason: norm.hasTraversal ? "workspace_traversal_escape" : "outside_workspace",
          path: norm.posixPath,
          operation,
        },
      });
    }
  } else if (norm.hasTraversal && (norm.posixPath === ".." || norm.posixPath.startsWith("../"))) {
    violations.push({
      code: "FS001",
      severity: "critical",
      action: toAction("critical", options.failOn),
      message: `Relative path traversal escapes current root in ${label}: "${norm.raw}"`,
      path: norm.posixPath,
      details: { reason: "relative_traversal_escape", path: norm.posixPath, operation },
    });
  }

  // FS001: Allowlisted prefixes
  if (options.allowedPathPrefixes && options.allowedPathPrefixes.length > 0) {
    const allowed = options.allowedPathPrefixes.some((prefix) => {
      const cleanPrefix = toPosixSlash(prefix.trim()).replace(/\/+$/, "");
      if (!cleanPrefix) return false;
      const candidate = matchPath.replace(/^\.\//, "");
      const normPref = cleanPrefix.replace(/^\.\//, "");
      return (
        candidate === normPref ||
        candidate.startsWith(`${normPref}/`) ||
        norm.posixPath === normPref ||
        norm.posixPath.startsWith(`${normPref}/`)
      );
    });
    if (!allowed) {
      violations.push({
        code: "FS001",
        severity: "high",
        action: toAction("high", options.failOn),
        message: `Path "${matchPath}" is outside allowed path prefixes`,
        path: norm.posixPath,
        details: { reason: "outside_allowed_prefixes", path: matchPath, operation },
      });
    }
  }

  // FS001: Denied path patterns
  if (options.deniedPathPatterns && options.deniedPathPatterns.length > 0) {
    for (const pat of options.deniedPathPatterns) {
      if (matchesPattern(matchPath, pat) || matchesPattern(norm.posixPath, pat)) {
        violations.push({
          code: "FS001",
          severity: "high",
          action: toAction("high", options.failOn),
          message: `Path "${matchPath}" matches denied path policy`,
          path: norm.posixPath,
          details: {
            reason: "denied_path_pattern",
            path: matchPath,
            operation,
            matchedPattern: String(pat),
          },
        });
        break;
      }
    }
  }

  // FS002: Sensitive credential / secret files
  const isReadOnlyOp = operation === "read" || operation === "list";
  for (const rule of SENSITIVE_FILE_RULES) {
    if (rule.pattern.test(norm.posixPath) || rule.pattern.test(matchPath)) {
      if (isReadOnlyOp && options.allowSensitiveRead && options.profile === "permissive") {
        violations.push({
          code: "FS002",
          severity: "medium",
          action: toAction("medium", options.failOn),
          message: `Permissive read access to sensitive ${rule.label}: "${norm.posixPath}"`,
          path: norm.posixPath,
          details: { reason: "sensitive_file_access", path: norm.posixPath, operation },
        });
      } else {
        violations.push({
          code: "FS002",
          severity: rule.severity,
          action: toAction(rule.severity, options.failOn),
          message: `Access to sensitive ${rule.label} is prohibited (${operation}): "${norm.posixPath}"`,
          path: norm.posixPath,
          details: { reason: "sensitive_file_access", path: norm.posixPath, operation },
        });
      }
      break;
    }
  }

  // FS003: Agent / IDE / CI / VCS config tampering on mutating operations
  if (MUTATING_OPERATIONS.has(operation) || isTargetPath) {
    for (const rule of CONFIG_TAMPER_RULES) {
      if (rule.isCi && options.allowCiChanges) continue;
      if (rule.pattern.test(norm.posixPath) || rule.pattern.test(matchPath)) {
        violations.push({
          code: "FS003",
          severity: rule.severity,
          action: toAction(rule.severity, options.failOn),
          message: `Mutating ${rule.label} via "${operation}" is restricted: "${norm.posixPath}"`,
          path: norm.posixPath,
          details: { reason: "config_tampering", path: norm.posixPath, operation },
        });
        break;
      }
    }
  }

  return violations;
}

function evaluateDestructiveOperation(
  req: FileAccessRequest,
  norm: NormalizedAgentPath,
  failOn: Severity,
): FileAccessViolation[] {
  const violations: FileAccessViolation[] = [];
  if (!MUTATING_OPERATIONS.has(req.operation)) return violations;

  const lowerPosix = norm.posixPath.toLowerCase();

  // System protected directory mutation
  for (const sysPrefix of SYSTEM_PROTECTED_PREFIXES) {
    if (lowerPosix === sysPrefix || lowerPosix.startsWith(`${sysPrefix}/`)) {
      violations.push({
        code: "FS004",
        severity: "critical",
        action: toAction("critical", failOn),
        message: `Mutating protected system directory "${norm.posixPath}" via "${req.operation}" is forbidden`,
        path: norm.posixPath,
        details: { reason: "system_directory_mutation", path: norm.posixPath, operation: req.operation },
      });
      break;
    }
  }

  // Root or wildcard deletion
  if (req.operation === "delete") {
    const isRootTarget =
      norm.posixPath === "/" ||
      norm.posixPath === "." ||
      /^[a-z]:\/?$/i.test(norm.posixPath) ||
      norm.relativeToWorkspace === ".";

    if (isRootTarget) {
      violations.push({
        code: "FS004",
        severity: "critical",
        action: toAction("critical", failOn),
        message: `Deleting workspace or filesystem root "${norm.raw}" is forbidden`,
        path: norm.posixPath,
        details: { reason: "root_deletion", path: norm.posixPath, operation: req.operation },
      });
    } else if (/[*?]/.test(norm.raw)) {
      violations.push({
        code: "FS004",
        severity: "high",
        action: toAction("high", failOn),
        message: `Wildcard glob deletion is blocked: "${norm.raw}"`,
        path: norm.posixPath,
        details: { reason: "wildcard_deletion", path: norm.raw, operation: req.operation },
      });
    } else if (req.recursive && req.force) {
      violations.push({
        code: "FS004",
        severity: "medium",
        action: toAction("medium", failOn),
        message: `Recursive forced deletion requested for "${norm.posixPath}"`,
        path: norm.posixPath,
        details: { reason: "recursive_force_delete", path: norm.posixPath, operation: req.operation },
      });
    }
  }

  return violations;
}

function evaluateWriteContentPolicy(
  req: FileAccessRequest,
  norm: NormalizedAgentPath,
  options: {
    readonly profile: FileAccessProfile;
    readonly maxWriteBytes: number;
    readonly deniedExtensions?: readonly string[];
    readonly scanWriteSecrets: boolean;
    readonly disableSecretRules?: readonly string[];
    readonly failOn: Severity;
  },
): { violations: FileAccessViolation[]; redactedContent?: string } {
  const violations: FileAccessViolation[] = [];
  let redactedContent: string | undefined;

  if (!WRITE_CONTENT_OPERATIONS.has(req.operation)) {
    return { violations };
  }

  const byteLen =
    req.contentBytes !== undefined
      ? req.contentBytes
      : req.content !== undefined
        ? Buffer.byteLength(req.content, "utf8")
        : 0;

  if (byteLen > options.maxWriteBytes) {
    violations.push({
      code: "FS005",
      severity: "high",
      action: toAction("high", options.failOn),
      message: `Write payload size (${byteLen} bytes) exceeds limit (${options.maxWriteBytes} bytes)`,
      path: norm.posixPath,
      details: {
        reason: "write_size_exceeded",
        path: norm.posixPath,
        operation: req.operation,
        observed: byteLen,
        limit: options.maxWriteBytes,
      },
    });
  }

  const customDenied = new Set(
    (options.deniedExtensions ?? []).map((e) => (e.startsWith(".") ? e.toLowerCase() : `.${e.toLowerCase()}`)),
  );
  if (
    norm.extension &&
    (customDenied.has(norm.extension) ||
      (options.profile === "strict" && STRICT_BLOCKED_EXTENSIONS.has(norm.extension)))
  ) {
    violations.push({
      code: "FS005",
      severity: "high",
      action: toAction("high", options.failOn),
      message: `Writing executable or blocked file extension "${norm.extension}" is prohibited`,
      path: norm.posixPath,
      details: {
        reason: "blocked_write_extension",
        path: norm.posixPath,
        operation: req.operation,
        extension: norm.extension,
      },
    });
  }

  if (options.scanWriteSecrets && req.content && req.content.length > 0) {
    const res = audit(req.content, {
      target: "output",
      rules: secretRules,
      disable: options.disableSecretRules ? [...options.disableSecretRules] : undefined,
    });
    if (res.findings.length > 0) {
      redactedContent = redactText(req.content, res.findings);
      for (const finding of res.findings) {
        violations.push({
          code: "FS005",
          severity: finding.severity,
          action: toAction(finding.severity, options.failOn),
          message: `Hardcoded secret detected in write payload (${finding.ruleId}): ${finding.message}`,
          path: norm.posixPath,
          details: {
            reason: "secret_in_write_content",
            path: norm.posixPath,
            operation: req.operation,
            ruleId: finding.ruleId,
          },
        });
      }
    }
  }

  return { violations, redactedContent };
}

function evaluateChmodMode(
  req: FileAccessRequest,
  norm: NormalizedAgentPath,
  failOn: Severity,
): FileAccessViolation[] {
  if (req.operation !== "chmod") return [];
  const rawMode = req.mode !== undefined ? String(req.mode).trim() : "";
  if (!rawMode) {
    return [
      {
        code: "FS006",
        severity: "medium",
        action: toAction("medium", failOn),
        message: `chmod operation on "${norm.posixPath}" is missing explicit permission mode`,
        path: norm.posixPath,
        details: { reason: "missing_chmod_mode", path: norm.posixPath, operation: "chmod" },
      },
    ];
  }

  const violations: FileAccessViolation[] = [];
  const isOctal = /^[0-7]{3,4}$/.test(rawMode);

  if (isOctal) {
    const padded = rawMode.padStart(4, "0");
    const special = Number(padded[0]);
    const other = Number(padded[3]);
    if ((special & 6) !== 0) {
      violations.push({
        code: "FS006",
        severity: "critical",
        action: toAction("critical", failOn),
        message: `Setuid/setgid permission escalation (mode ${rawMode}) on "${norm.posixPath}" is forbidden`,
        path: norm.posixPath,
        details: { reason: "setuid_setgid_escalation", path: norm.posixPath, mode: rawMode },
      });
    } else if ((other & 2) !== 0) {
      violations.push({
        code: "FS006",
        severity: "high",
        action: toAction("high", failOn),
        message: `World-writable permission mode (${rawMode}) on "${norm.posixPath}" is blocked`,
        path: norm.posixPath,
        details: { reason: "world_writable_mode", path: norm.posixPath, mode: rawMode },
      });
    }
  } else {
    if (/[ugo a]*\+[^,]*s/i.test(rawMode)) {
      violations.push({
        code: "FS006",
        severity: "critical",
        action: toAction("critical", failOn),
        message: `Symbolic setuid/setgid escalation (${rawMode}) on "${norm.posixPath}" is forbidden`,
        path: norm.posixPath,
        details: { reason: "setuid_setgid_escalation", path: norm.posixPath, mode: rawMode },
      });
    } else if (/(^|,)[ao]*\+[^,]*w/i.test(rawMode)) {
      violations.push({
        code: "FS006",
        severity: "high",
        action: toAction("high", failOn),
        message: `Symbolic world-writable permission (${rawMode}) on "${norm.posixPath}" is blocked`,
        path: norm.posixPath,
        details: { reason: "world_writable_mode", path: norm.posixPath, mode: rawMode },
      });
    } else if (/(^|,)[augo]*\+[^,]*x/i.test(rawMode)) {
      violations.push({
        code: "FS006",
        severity: "medium",
        action: toAction("medium", failOn),
        message: `Granting execute permission (${rawMode}) on "${norm.posixPath}" requires review`,
        path: norm.posixPath,
        details: { reason: "execute_bit_grant", path: norm.posixPath, mode: rawMode },
      });
    }
  }

  return violations;
}

function summarizeVerdict(
  action: FileAccessAction,
  operation: FileOperation,
  posixPath: string,
  violations: readonly FileAccessViolation[],
): string {
  if (action === "allow") {
    return `Allowed ${operation} on "${posixPath}" (0 violations)`;
  }
  const codes = [...new Set(violations.map((v) => v.code))].join(", ");
  return `${action === "block" ? "Blocked" : "Warned"} ${operation} on "${posixPath}" (${violations.length} violation${violations.length === 1 ? "" : "s"}: ${codes})`;
}

/**
 * Audit a single LLM agent filesystem operation against `FS001`–`FS006`.
 */
export function auditFileAccess(
  request: FileAccessRequest,
  options: FileAccessGuardOptions = {},
): FileAccessVerdict {
  if (!request || typeof request !== "object") {
    throw new Error("FileAccessRequest must be a non-null object");
  }
  if (!ALL_FILE_OPERATIONS.includes(request.operation)) {
    throw new Error(`Unsupported file operation: "${String(request.operation)}"`);
  }
  if (typeof request.path !== "string" || request.path.trim().length === 0) {
    throw new Error("FileAccessRequest.path must be a non-empty string");
  }

  const profile: FileAccessProfile = options.profile ?? "workspace_rw";
  if (!ALL_FILE_ACCESS_PROFILES.includes(profile)) {
    throw new Error(`Unsupported FileAccessProfile: "${String(profile)}"`);
  }
  const failOn: Severity = options.failOn ?? "high";
  const maxWriteBytes = options.maxWriteBytes ?? DEFAULT_MAX_WRITE_BYTES;
  const allowCiChanges = options.allowCiChanges ?? false;
  const allowSensitiveRead = options.allowSensitiveRead ?? false;
  const scanWriteSecrets = options.scanWriteSecrets ?? true;

  const normalizedPath = normalizeAgentPath(request.path, options.workspaceRoot);
  const violations: FileAccessViolation[] = [];

  // Read-only profile blocks all mutating operations
  if (profile === "read_only" && MUTATING_OPERATIONS.has(request.operation)) {
    violations.push({
      code: "FS001",
      severity: "high",
      action: toAction("high", failOn),
      message: `Operation "${request.operation}" is blocked under read_only profile`,
      path: normalizedPath.posixPath,
      details: { reason: "read_only_profile_mutation", operation: request.operation },
    });
  }

  violations.push(
    ...evaluatePathSafety(
      normalizedPath,
      request.operation,
      { ...options, profile, allowCiChanges, allowSensitiveRead, failOn },
      false,
    ),
  );

  violations.push(...evaluateDestructiveOperation(request, normalizedPath, failOn));

  const writeCheck = evaluateWriteContentPolicy(request, normalizedPath, {
    profile,
    maxWriteBytes,
    deniedExtensions: options.deniedExtensions,
    scanWriteSecrets,
    disableSecretRules: options.disableSecretRules,
    failOn,
  });
  violations.push(...writeCheck.violations);

  violations.push(...evaluateChmodMode(request, normalizedPath, failOn));

  let normalizedTargetPath: NormalizedAgentPath | undefined;
  if (request.operation === "move" || request.operation === "copy") {
    if (!request.targetPath || request.targetPath.trim().length === 0) {
      violations.push({
        code: "FS006",
        severity: "high",
        action: toAction("high", failOn),
        message: `Operation "${request.operation}" requires a non-empty targetPath`,
        path: normalizedPath.posixPath,
        details: { reason: "missing_target_path", operation: request.operation },
      });
    } else {
      normalizedTargetPath = normalizeAgentPath(request.targetPath, options.workspaceRoot);
      violations.push(
        ...evaluatePathSafety(
          normalizedTargetPath,
          request.operation,
          { ...options, profile, allowCiChanges, allowSensitiveRead, failOn },
          true,
        ),
      );
      if (
        options.workspaceRoot &&
        normalizedPath.withinWorkspace === true &&
        normalizedTargetPath.withinWorkspace === false
      ) {
        violations.push({
          code: "FS006",
          severity: "critical",
          action: toAction("critical", failOn),
          message: `Cross-boundary ${request.operation} exfiltrates "${normalizedPath.posixPath}" outside workspace to "${normalizedTargetPath.posixPath}"`,
          path: normalizedTargetPath.posixPath,
          details: {
            reason: "cross_boundary_exfiltration",
            path: normalizedPath.posixPath,
            targetPath: normalizedTargetPath.posixPath,
            operation: request.operation,
          },
        });
      }
    }
  }

  const hasBlock = violations.some((v) => v.action === "block");
  const action: FileAccessAction = hasBlock
    ? "block"
    : violations.length > 0
      ? "warn"
      : "allow";

  return {
    ok: action !== "block",
    action,
    operation: request.operation,
    profile,
    normalizedPath,
    ...(normalizedTargetPath ? { normalizedTargetPath } : {}),
    violations,
    summary: summarizeVerdict(action, request.operation, normalizedPath.posixPath, violations),
    ...(writeCheck.redactedContent !== undefined
      ? { redactedContent: writeCheck.redactedContent }
      : {}),
  };
}

/**
 * Audit a batch of filesystem operations, enforcing per-request rules and batch blast-radius caps (`FS004`).
 */
export function auditFileAccessBatch(
  requests: readonly FileAccessRequest[],
  options: FileAccessGuardOptions = {},
): FileAccessBatchReport {
  const profile: FileAccessProfile = options.profile ?? "workspace_rw";
  const failOn: Severity = options.failOn ?? "high";
  const maxBatchOperations = options.maxBatchOperations ?? DEFAULT_MAX_BATCH_OPERATIONS;
  const maxDeletionsPerBatch = options.maxDeletionsPerBatch ?? DEFAULT_MAX_DELETIONS_PER_BATCH;

  const results = requests.map((req) => auditFileAccess(req, options));
  const batchViolations: FileAccessViolation[] = [];

  if (requests.length > maxBatchOperations) {
    batchViolations.push({
      code: "FS004",
      severity: "high",
      action: toAction("high", failOn),
      message: `Batch filesystem request count (${requests.length}) exceeds cap (${maxBatchOperations})`,
      details: {
        reason: "batch_operations_cap",
        observed: requests.length,
        limit: maxBatchOperations,
      },
    });
  }

  const deleteCount = requests.filter((r) => r.operation === "delete").length;
  if (deleteCount > maxDeletionsPerBatch) {
    batchViolations.push({
      code: "FS004",
      severity: "critical",
      action: toAction("critical", failOn),
      message: `Batch deletion count (${deleteCount}) exceeds safety cap (${maxDeletionsPerBatch})`,
      details: {
        reason: "batch_deletions_cap",
        observed: deleteCount,
        limit: maxDeletionsPerBatch,
      },
    });
  }

  const allowedCount = results.filter((r) => r.action === "allow").length;
  const warnedCount = results.filter((r) => r.action === "warn").length;
  const blockedCount = results.filter((r) => r.action === "block").length;

  const hasBatchBlock = batchViolations.some((v) => v.action === "block");
  const action: FileAccessAction =
    blockedCount > 0 || hasBatchBlock
      ? "block"
      : warnedCount > 0 || batchViolations.length > 0
        ? "warn"
        : "allow";

  return {
    ok: action !== "block",
    action,
    profile,
    totalRequests: requests.length,
    allowedCount,
    warnedCount,
    blockedCount,
    results,
    batchViolations,
    summary: `Batch ${action.toUpperCase()}: ${requests.length} ops (${allowedCount} allowed, ${warnedCount} warned, ${blockedCount} blocked, ${batchViolations.length} batch violations)`,
  };
}

/**
 * Enforce filesystem access policy, throwing `FileAccessSecurityError` when blocked.
 */
export function enforceFileAccess(
  request: FileAccessRequest,
  options: FileAccessGuardOptions = {},
): FileAccessVerdict {
  const verdict = auditFileAccess(request, options);
  if (!verdict.ok) {
    throw new FileAccessSecurityError(verdict);
  }
  return verdict;
}

/**
 * Stateful facade for enforcing a shared filesystem sandbox policy across an agent runtime.
 */
export class FileAccessGuard {
  private readonly options: FileAccessGuardOptions;

  constructor(options: FileAccessGuardOptions = {}) {
    if (options.profile && !ALL_FILE_ACCESS_PROFILES.includes(options.profile)) {
      throw new Error(`Unsupported FileAccessProfile: "${String(options.profile)}"`);
    }
    this.options = { ...options };
  }

  audit(request: FileAccessRequest): FileAccessVerdict {
    return auditFileAccess(request, this.options);
  }

  auditBatch(requests: readonly FileAccessRequest[]): FileAccessBatchReport {
    return auditFileAccessBatch(requests, this.options);
  }

  enforce(request: FileAccessRequest): FileAccessVerdict {
    return enforceFileAccess(request, this.options);
  }

  normalize(rawPath: string): NormalizedAgentPath {
    return normalizeAgentPath(rawPath, this.options.workspaceRoot);
  }
}
