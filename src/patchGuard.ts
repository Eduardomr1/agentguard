import * as path from "node:path";
import { audit } from "./engine.js";
import { redactText } from "./redact.js";
import { secretRules } from "./rules/secrets.js";
import { SEVERITY_ORDER } from "./types.js";
import type { Severity } from "./types.js";

/**
 * Rule identifiers for AgentGuard's AI Code-Generation & Unified-Diff Patch Security Guard (`PATCH001`–`PATCH006`):
 *
 * - `PATCH001`: Path traversal, workspace escape, or mutation of sensitive/privileged repository files
 * - `PATCH002`: Dangerous execution sinks, unsafe deserialization, XSS sinks, obfuscated execution, or backdoors
 * - `PATCH003`: Hardcoded secrets and credentials introduced in added lines
 * - `PATCH004`: Security-control weakening (TLS disable, wildcard CORS+credentials, suppression bypasses, auth guard removal)
 * - `PATCH005`: Blast-radius & diff hygiene quotas (files/added/deleted caps, binary patches, allow/deny path policies)
 * - `PATCH006`: Manifest dependency & install-hook injection in `package.json`, `requirements.txt`, or `pyproject.toml`
 */
export type PatchRuleCode =
  | "PATCH001"
  | "PATCH002"
  | "PATCH003"
  | "PATCH004"
  | "PATCH005"
  | "PATCH006";

export type PatchGuardAction = "allow" | "warn" | "block";

export type PatchLineKind = "add" | "del" | "context";

export interface ParsedPatchLine {
  readonly kind: PatchLineKind;
  readonly content: string;
  readonly oldLineNumber: number | null;
  readonly newLineNumber: number | null;
}

export interface ParsedPatchHunk {
  readonly header: string;
  readonly oldStart: number;
  readonly oldCount: number;
  readonly newStart: number;
  readonly newCount: number;
  readonly sectionHeading?: string;
  readonly lines: readonly ParsedPatchLine[];
  readonly addedLines: readonly ParsedPatchLine[];
  readonly removedLines: readonly ParsedPatchLine[];
}

export interface ParsedFilePatch {
  readonly oldPath: string | null;
  readonly newPath: string | null;
  readonly path: string;
  readonly isNewFile: boolean;
  readonly isDeletedFile: boolean;
  readonly isRenamed: boolean;
  readonly isBinary: boolean;
  readonly oldMode?: string;
  readonly newMode?: string;
  readonly hunks: readonly ParsedPatchHunk[];
  readonly addedCount: number;
  readonly removedCount: number;
}

export interface ParsedUnifiedDiff {
  readonly files: readonly ParsedFilePatch[];
  readonly totalFiles: number;
  readonly totalAddedLines: number;
  readonly totalRemovedLines: number;
  readonly binaryFileCount: number;
  readonly parseWarnings: readonly string[];
}

export interface PatchViolationDetails {
  readonly reason: string;
  readonly file?: string;
  readonly lineNumber?: number;
  readonly snippet?: string;
  readonly ruleId?: string;
  readonly category?: string;
  readonly observed?: number;
  readonly limit?: number;
  readonly dependency?: string;
  readonly hook?: string;
}

export interface PatchViolation {
  readonly code: PatchRuleCode;
  readonly severity: Severity;
  readonly action: "warn" | "block";
  readonly message: string;
  readonly file?: string;
  readonly lineNumber?: number;
  readonly details?: PatchViolationDetails;
}

export interface CodePatchGuardOptions {
  /** Optional workspace root directory for validating absolute paths (`PATCH001`). */
  readonly workspaceRoot?: string;
  /** Allow modifications to CI/CD workflow files such as `.github/workflows/*` or `.gitlab-ci.yml`. Default: `false`. */
  readonly allowCiChanges?: boolean;
  /** Allowlisted normalized path prefixes (exempts matching sensitive files in `PATCH001` and constrains all files in `PATCH005`). */
  readonly allowedPathPrefixes?: readonly string[];
  /** Additional denied path patterns (glob, prefix/substring, or RegExp) enforced by `PATCH005`. */
  readonly deniedPathPatterns?: readonly (string | RegExp)[];
  /** Maximum number of files modified in a single patch (`PATCH005`). Default: `25`. */
  readonly maxFilesChanged?: number;
  /** Maximum total added lines across the patch (`PATCH005`). Default: `1000`. */
  readonly maxAddedLines?: number;
  /** Maximum total deleted lines across the patch (`PATCH005`). Default: `1000`. */
  readonly maxDeletedLines?: number;
  /** Block binary patches (`GIT binary patch` / `Binary files ... differ`) (`PATCH005`). Default: `true`. */
  readonly blockBinaryPatches?: boolean;
  /** Optional core secret rule IDs to disable during `PATCH003` auditing. */
  readonly disableSecretRules?: readonly string[];
  /** Minimum severity triggering a `"block"` action. Default: `"high"`. */
  readonly failOn?: Severity;
}

export interface PatchAuditVerdict {
  readonly ok: boolean;
  readonly allowed: boolean;
  readonly blocked: boolean;
  readonly action: PatchGuardAction;
  readonly severity: Severity | null;
  readonly filesChanged: number;
  readonly addedLines: number;
  readonly removedLines: number;
  readonly binaryFiles: number;
  readonly diff: ParsedUnifiedDiff;
  readonly violations: readonly PatchViolation[];
  readonly summary: string;
}

export interface PatchAuditRecord {
  readonly timestampMs: number;
  readonly filesChanged: number;
  readonly addedLines: number;
  readonly removedLines: number;
  readonly verdict: PatchAuditVerdict;
}

export class PatchSecurityError extends Error {
  constructor(public readonly verdict: PatchAuditVerdict) {
    super(`AgentGuard CodePatchGuard BLOCKED patch: ${verdict.summary}`);
    this.name = "PatchSecurityError";
  }
}

interface MutableHunk {
  header: string;
  oldStart: number;
  oldCount: number;
  newStart: number;
  newCount: number;
  sectionHeading?: string;
  lines: ParsedPatchLine[];
  addedLines: ParsedPatchLine[];
  removedLines: ParsedPatchLine[];
  oldLineCursor: number;
  newLineCursor: number;
  remainingOld: number;
  remainingNew: number;
}

interface MutableFilePatch {
  oldPath: string | null;
  newPath: string | null;
  isNewFile: boolean;
  isDeletedFile: boolean;
  isRenamed: boolean;
  isBinary: boolean;
  inGitBinaryBlock: boolean;
  oldMode?: string;
  newMode?: string;
  hunks: MutableHunk[];
}

const HUNK_HEADER_RE = /^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@(?:\s?(.*))?$/;
const BINARY_FILES_RE = /^Binary files (.+) and (.+) differ$/;

export function normalizeDiffPath(raw: string): string {
  return raw.trim().replace(/\\/g, "/");
}

function unquoteGitPath(raw: string): string {
  const trimmed = raw.trim();
  if (trimmed.length >= 2 && trimmed.startsWith('"') && trimmed.endsWith('"')) {
    const inner = trimmed.slice(1, -1);
    return inner.replace(/\\([\\ntrv"']|[0-7]{3})/g, (_m, seq: string) => {
      if (seq === "\\") return "\\";
      if (seq === '"') return '"';
      if (seq === "'") return "'";
      if (seq === "n") return "\n";
      if (seq === "t") return "\t";
      if (seq === "r") return "\r";
      if (/^[0-7]{3}$/.test(seq)) return String.fromCharCode(parseInt(seq, 8));
      return seq;
    });
  }
  return trimmed;
}

function stripDiffHeaderPath(rawHeaderRest: string, expectedPrefix: "a" | "b"): string | null {
  // Strip optional unified-diff timestamp after a tab character
  const tabIdx = rawHeaderRest.indexOf("\t");
  const withoutTs = tabIdx >= 0 ? rawHeaderRest.slice(0, tabIdx) : rawHeaderRest;
  const unquoted = unquoteGitPath(withoutTs);
  if (unquoted === "/dev/null" || unquoted === "dev/null") {
    return null;
  }
  if (unquoted.startsWith(`${expectedPrefix}/`)) {
    return unquoted.slice(2);
  }
  if (unquoted.startsWith("a/") || unquoted.startsWith("b/")) {
    return unquoted.slice(2);
  }
  return unquoted;
}

function parseGitDiffHeader(line: string): { oldPath: string; newPath: string } | null {
  const rest = line.slice("diff --git ".length).trim();
  if (!rest) return null;

  // Handle quoted paths: diff --git "a/foo bar" "b/foo bar"
  if (rest.startsWith('"')) {
    const tokens: string[] = [];
    let i = 0;
    while (i < rest.length && tokens.length < 2) {
      while (i < rest.length && rest[i] === " ") i++;
      if (i >= rest.length) break;
      if (rest[i] === '"') {
        let j = i + 1;
        while (j < rest.length && rest[j] !== '"') {
          if (rest[j] === "\\" && j + 1 < rest.length) j += 2;
          else j++;
        }
        tokens.push(unquoteGitPath(rest.slice(i, j + 1)));
        i = j + 1;
      } else {
        let j = i;
        while (j < rest.length && rest[j] !== " ") j++;
        tokens.push(rest.slice(i, j));
        i = j;
      }
    }
    if (tokens.length === 2) {
      const oldP = tokens[0]!.startsWith("a/") ? tokens[0]!.slice(2) : tokens[0]!;
      const newP = tokens[1]!.startsWith("b/") ? tokens[1]!.slice(2) : tokens[1]!;
      return { oldPath: oldP, newPath: newP };
    }
  }

  // Standard unquoted format: diff --git a/<old> b/<new>
  const splitIdx = rest.indexOf(" b/");
  if (splitIdx > 0) {
    const rawOld = rest.slice(0, splitIdx);
    const rawNew = rest.slice(splitIdx + 1);
    const oldP = rawOld.startsWith("a/") ? rawOld.slice(2) : rawOld;
    const newP = rawNew.startsWith("b/") ? rawNew.slice(2) : rawNew;
    return { oldPath: oldP, newPath: newP };
  }

  const parts = rest.split(/\s+/);
  if (parts.length >= 2) {
    const rawOld = parts[0]!;
    const rawNew = parts[1]!;
    return {
      oldPath: rawOld.startsWith("a/") ? rawOld.slice(2) : rawOld,
      newPath: rawNew.startsWith("b/") ? rawNew.slice(2) : rawNew,
    };
  }
  return null;
}

function finalizeFilePatch(file: MutableFilePatch): ParsedFilePatch {
  const hunks: ParsedPatchHunk[] = file.hunks.map((h) => ({
    header: h.header,
    oldStart: h.oldStart,
    oldCount: h.oldCount,
    newStart: h.newStart,
    newCount: h.newCount,
    ...(h.sectionHeading ? { sectionHeading: h.sectionHeading } : {}),
    lines: h.lines,
    addedLines: h.addedLines,
    removedLines: h.removedLines,
  }));

  let addedCount = 0;
  let removedCount = 0;
  for (const h of hunks) {
    addedCount += h.addedLines.length;
    removedCount += h.removedLines.length;
  }

  const primaryPath = file.isDeletedFile
    ? (file.oldPath ?? file.newPath ?? "")
    : (file.newPath ?? file.oldPath ?? "");

  const isRenamed =
    file.isRenamed ||
    (!file.isNewFile &&
      !file.isDeletedFile &&
      file.oldPath !== null &&
      file.newPath !== null &&
      file.oldPath !== file.newPath);

  return {
    oldPath: file.oldPath,
    newPath: file.newPath,
    path: primaryPath,
    isNewFile: file.isNewFile,
    isDeletedFile: file.isDeletedFile,
    isRenamed,
    isBinary: file.isBinary,
    ...(file.oldMode ? { oldMode: file.oldMode } : {}),
    ...(file.newMode ? { newMode: file.newMode } : {}),
    hunks,
    addedCount,
    removedCount,
  };
}

/**
 * Parse a unified diff (git format or standard `diff -u`) into structured file patches,
 * hunks, line numbers, added/removed lines, rename/new/delete flags, and binary markers.
 */
export function parseUnifiedDiff(rawDiff: string): ParsedUnifiedDiff {
  const safeInput = typeof rawDiff === "string" ? rawDiff : "";
  const normalized = safeInput.replace(/\r\n/g, "\n").replace(/\r/g, "\n");
  const lines = normalized.split("\n");

  const files: MutableFilePatch[] = [];
  const parseWarnings: string[] = [];

  let currentFile: MutableFilePatch | null = null;
  let currentHunk: MutableHunk | null = null;

  const ensureFile = (): MutableFilePatch => {
    if (!currentFile) {
      currentFile = {
        oldPath: null,
        newPath: null,
        isNewFile: false,
        isDeletedFile: false,
        isRenamed: false,
        isBinary: false,
        inGitBinaryBlock: false,
        hunks: [],
      };
      files.push(currentFile);
    }
    return currentFile;
  };

  const isInsideActiveHunk = (): boolean =>
    currentHunk !== null && (currentHunk.remainingOld > 0 || currentHunk.remainingNew > 0);

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i]!;

    // Git file boundary always starts a new file entry
    if (line.startsWith("diff --git ")) {
      currentHunk = null;
      const parsedHeader = parseGitDiffHeader(line);
      currentFile = {
        oldPath: parsedHeader?.oldPath ?? null,
        newPath: parsedHeader?.newPath ?? null,
        isNewFile: false,
        isDeletedFile: false,
        isRenamed: false,
        isBinary: false,
        inGitBinaryBlock: false,
        hunks: [],
      };
      files.push(currentFile);
      if (!parsedHeader) {
        parseWarnings.push(`Malformed git diff header at line ${i + 1}`);
      }
      continue;
    }

    // Binary file markers outside an active hunk
    if (!isInsideActiveHunk()) {
      if (line === "GIT binary patch") {
        const f = ensureFile();
        f.isBinary = true;
        f.inGitBinaryBlock = true;
        currentHunk = null;
        continue;
      }

      const binMatch = BINARY_FILES_RE.exec(line);
      if (binMatch) {
        const oldBin = stripDiffHeaderPath(binMatch[1]!, "a");
        const newBin = stripDiffHeaderPath(binMatch[2]!, "b");
        // Reuse currentFile if it came from a matching diff --git header without hunks, otherwise start new
        if (!currentFile || currentFile.hunks.length > 0 || currentFile.isBinary) {
          currentFile = {
            oldPath: oldBin,
            newPath: newBin,
            isNewFile: oldBin === null,
            isDeletedFile: newBin === null,
            isRenamed: false,
            isBinary: true,
            inGitBinaryBlock: false,
            hunks: [],
          };
          files.push(currentFile);
        } else {
          currentFile.isBinary = true;
          if (oldBin !== null || currentFile.oldPath === null) currentFile.oldPath = oldBin;
          if (newBin !== null || currentFile.newPath === null) currentFile.newPath = newBin;
          if (oldBin === null) currentFile.isNewFile = true;
          if (newBin === null) currentFile.isDeletedFile = true;
        }
        currentHunk = null;
        continue;
      }

      if (currentFile?.inGitBinaryBlock) {
        // Stay inside git binary payload until next diff header or file header
        if (!line.startsWith("--- ")) {
          continue;
        }
        currentFile.inGitBinaryBlock = false;
      }
    }

    // Standard unified diff file headers (--- / +++) when not mid-hunk
    if (!isInsideActiveHunk() && line.startsWith("--- ")) {
      const oldPath = stripDiffHeaderPath(line.slice(4), "a");
      const nextLine = lines[i + 1];
      const looksLikeNewFileBlock =
        currentFile !== null &&
        (currentFile.hunks.length > 0 ||
          currentFile.isBinary ||
          (nextLine !== undefined &&
            nextLine.startsWith("+++ ") &&
            currentFile.oldPath !== null &&
            currentFile.newPath !== null &&
            currentFile.hunks.length === 0 &&
            !lines[i - 1]?.startsWith("index ") &&
            !lines[i - 1]?.startsWith("new file ") &&
            !lines[i - 1]?.startsWith("deleted file ") &&
            !lines[i - 1]?.startsWith("rename ") &&
            !lines[i - 1]?.startsWith("diff --git ")));

      if (!currentFile || looksLikeNewFileBlock) {
        currentFile = {
          oldPath,
          newPath: null,
          isNewFile: oldPath === null,
          isDeletedFile: false,
          isRenamed: false,
          isBinary: false,
          inGitBinaryBlock: false,
          hunks: [],
        };
        files.push(currentFile);
      } else {
        currentFile.oldPath = oldPath;
        if (oldPath === null) currentFile.isNewFile = true;
      }
      currentHunk = null;
      continue;
    }

    if (!isInsideActiveHunk() && line.startsWith("+++ ")) {
      const f = ensureFile();
      const newPath = stripDiffHeaderPath(line.slice(4), "b");
      f.newPath = newPath;
      if (newPath === null) f.isDeletedFile = true;
      currentHunk = null;
      continue;
    }

    // Extended git metadata lines outside active hunks
    if (!isInsideActiveHunk() && currentFile && currentHunk === null) {
      if (line.startsWith("new file mode ")) {
        currentFile.isNewFile = true;
        currentFile.newMode = line.slice("new file mode ".length).trim();
        continue;
      }
      if (line.startsWith("deleted file mode ")) {
        currentFile.isDeletedFile = true;
        currentFile.oldMode = line.slice("deleted file mode ".length).trim();
        continue;
      }
      if (line.startsWith("old mode ")) {
        currentFile.oldMode = line.slice("old mode ".length).trim();
        continue;
      }
      if (line.startsWith("new mode ")) {
        currentFile.newMode = line.slice("new mode ".length).trim();
        continue;
      }
      if (line.startsWith("rename from ")) {
        currentFile.isRenamed = true;
        currentFile.oldPath = unquoteGitPath(line.slice("rename from ".length));
        continue;
      }
      if (line.startsWith("rename to ")) {
        currentFile.isRenamed = true;
        currentFile.newPath = unquoteGitPath(line.slice("rename to ".length));
        continue;
      }
      if (
        line.startsWith("index ") ||
        line.startsWith("similarity index ") ||
        line.startsWith("dissimilarity index ") ||
        line.startsWith("copy from ") ||
        line.startsWith("copy to ")
      ) {
        continue;
      }
    }

    // Hunk header @@ -oldStart,oldCount +newStart,newCount @@
    if (line.startsWith("@@ ")) {
      const m = HUNK_HEADER_RE.exec(line);
      if (m) {
        const f = ensureFile();
        const oldStart = Number.parseInt(m[1]!, 10);
        const oldCount = m[2] !== undefined ? Number.parseInt(m[2], 10) : 1;
        const newStart = Number.parseInt(m[3]!, 10);
        const newCount = m[4] !== undefined ? Number.parseInt(m[4], 10) : 1;
        const heading = m[5]?.trim();
        currentHunk = {
          header: line,
          oldStart,
          oldCount,
          newStart,
          newCount,
          ...(heading ? { sectionHeading: heading } : {}),
          lines: [],
          addedLines: [],
          removedLines: [],
          oldLineCursor: oldStart,
          newLineCursor: newStart,
          remainingOld: oldCount,
          remainingNew: newCount,
        };
        f.hunks.push(currentHunk);
        continue;
      }
      parseWarnings.push(`Malformed hunk header at line ${i + 1}: ${line.slice(0, 60)}`);
      continue;
    }

    // Lines inside a hunk
    if (currentHunk) {
      if (line === "\\ No newline at end of file") {
        continue;
      }

      if (line.startsWith("+") && (currentHunk.remainingNew > 0 || !line.startsWith("+++ "))) {
        const entry: ParsedPatchLine = {
          kind: "add",
          content: line.slice(1),
          oldLineNumber: null,
          newLineNumber: currentHunk.newLineCursor,
        };
        currentHunk.newLineCursor++;
        if (currentHunk.remainingNew > 0) currentHunk.remainingNew--;
        currentHunk.lines.push(entry);
        currentHunk.addedLines.push(entry);
        continue;
      }

      if (line.startsWith("-") && (currentHunk.remainingOld > 0 || !line.startsWith("--- "))) {
        const entry: ParsedPatchLine = {
          kind: "del",
          content: line.slice(1),
          oldLineNumber: currentHunk.oldLineCursor,
          newLineNumber: null,
        };
        currentHunk.oldLineCursor++;
        if (currentHunk.remainingOld > 0) currentHunk.remainingOld--;
        currentHunk.lines.push(entry);
        currentHunk.removedLines.push(entry);
        continue;
      }

      if (line.startsWith(" ")) {
        const entry: ParsedPatchLine = {
          kind: "context",
          content: line.slice(1),
          oldLineNumber: currentHunk.oldLineCursor,
          newLineNumber: currentHunk.newLineCursor,
        };
        currentHunk.oldLineCursor++;
        currentHunk.newLineCursor++;
        if (currentHunk.remainingOld > 0) currentHunk.remainingOld--;
        if (currentHunk.remainingNew > 0) currentHunk.remainingNew--;
        currentHunk.lines.push(entry);
        continue;
      }

      // Tolerate blank context lines whose single leading space was stripped
      if (line === "" && currentHunk.remainingOld > 0 && currentHunk.remainingNew > 0) {
        const entry: ParsedPatchLine = {
          kind: "context",
          content: "",
          oldLineNumber: currentHunk.oldLineCursor,
          newLineNumber: currentHunk.newLineCursor,
        };
        currentHunk.oldLineCursor++;
        currentHunk.newLineCursor++;
        currentHunk.remainingOld--;
        currentHunk.remainingNew--;
        currentHunk.lines.push(entry);
        continue;
      }

      // Leaving hunk on trailing blank line or unrecognized metadata
      if (line === "") {
        currentHunk = null;
      }
    }
  }

  const finalizedFiles = files.map(finalizeFilePatch);

  if (normalized.trim().length > 0 && finalizedFiles.length === 0) {
    parseWarnings.push("Input text contained no recognizable unified diff headers or hunks");
  }

  let totalAddedLines = 0;
  let totalRemovedLines = 0;
  let binaryFileCount = 0;
  for (const f of finalizedFiles) {
    totalAddedLines += f.addedCount;
    totalRemovedLines += f.removedCount;
    if (f.isBinary) binaryFileCount++;
  }

  return {
    files: finalizedFiles,
    totalFiles: finalizedFiles.length,
    totalAddedLines,
    totalRemovedLines,
    binaryFileCount,
    parseWarnings,
  };
}

export function shouldBlockPatchSeverity(severity: Severity, failOn: Severity): boolean {
  return SEVERITY_ORDER[severity] >= SEVERITY_ORDER[failOn];
}

export function maxPatchSeverity(violations: readonly PatchViolation[]): Severity | null {
  let highest: Severity | null = null;
  for (const v of violations) {
    if (!highest || SEVERITY_ORDER[v.severity] > SEVERITY_ORDER[highest]) {
      highest = v.severity;
    }
  }
  return highest;
}

export function truncatePatchSnippet(raw: string, maxLen = 120): string {
  const singleLine = raw.replace(/\s+/g, " ").trim();
  if (singleLine.length <= maxLen) return singleLine;
  return `${singleLine.slice(0, maxLen - 3)}...`;
}

export function normalizePrefix(prefix: string): string {
  let norm = normalizeDiffPath(prefix);
  while (norm.startsWith("./")) norm = norm.slice(2);
  return norm;
}

export function matchesAllowedPathPrefix(
  normalizedPath: string,
  allowedPrefixes: readonly string[] | undefined,
): boolean {
  if (!allowedPrefixes || allowedPrefixes.length === 0) return false;
  let candidate = normalizeDiffPath(normalizedPath);
  while (candidate.startsWith("./")) candidate = candidate.slice(2);
  const candidateLower = candidate.toLowerCase();

  for (const rawPrefix of allowedPrefixes) {
    const prefix = normalizePrefix(rawPrefix);
    if (!prefix) continue;
    const prefixLower = prefix.toLowerCase();
    if (prefixLower.endsWith("/")) {
      const bare = prefixLower.slice(0, -1);
      if (candidateLower.startsWith(prefixLower) || candidateLower === bare) {
        return true;
      }
    } else if (candidateLower === prefixLower || candidateLower.startsWith(`${prefixLower}/`)) {
      return true;
    }
  }
  return false;
}

function hasPathTraversal(rawPath: string): boolean {
  if (rawPath.includes("\0")) return true;
  if (/%2e%2e/i.test(rawPath)) return true;
  const norm = normalizeDiffPath(rawPath);
  const segments = norm.split("/");
  if (segments.some((seg) => seg === "..")) return true;
  return false;
}

function isAbsoluteDiffPath(normPath: string): boolean {
  return normPath.startsWith("/") || /^[A-Za-z]:\//.test(normPath);
}

function isWithinWorkspaceRoot(normPath: string, workspaceRoot: string): boolean {
  const normWs = normalizeDiffPath(workspaceRoot).replace(/\/+$/, "") || "/";
  const isWin = /^[A-Za-z]:\//.test(normWs) || /^[A-Za-z]:\//.test(normPath);

  if (isWin) {
    const wsResolved = path.win32.resolve(workspaceRoot).replace(/\\/g, "/").replace(/\/+$/, "").toLowerCase();
    const targetResolved = path.win32.resolve(workspaceRoot, normPath).replace(/\\/g, "/").replace(/\/+$/, "").toLowerCase();
    return targetResolved === wsResolved || targetResolved.startsWith(`${wsResolved}/`);
  }

  const wsResolved = path.posix.resolve(normWs).replace(/\/+$/, "") || "/";
  const targetResolved = path.posix.resolve(wsResolved, normPath);
  if (wsResolved === "/") return targetResolved.startsWith("/");
  return targetResolved === wsResolved || targetResolved.startsWith(`${wsResolved}/`);
}

function toWorkspaceRelativePath(normPath: string, workspaceRoot?: string): string {
  let rel = normPath;
  if (workspaceRoot && isAbsoluteDiffPath(normPath) && isWithinWorkspaceRoot(normPath, workspaceRoot)) {
    const normWs = normalizeDiffPath(workspaceRoot).replace(/\/+$/, "");
    if (normPath.toLowerCase().startsWith(`${normWs.toLowerCase()}/`)) {
      rel = normPath.slice(normWs.length + 1);
    } else if (normPath.toLowerCase() === normWs.toLowerCase()) {
      rel = "";
    }
  }
  while (rel.startsWith("./")) rel = rel.slice(2);
  return rel;
}

const GIT_INTERNALS_RE = /^(?:.*\/)?\.git(?:\/|$)/i;
const CI_WORKFLOW_PATTERNS: readonly RegExp[] = [
  /^(?:.*\/)?\.github\/(?:workflows|actions)\//i,
  /^(?:.*\/)?\.gitlab-ci\.ya?ml$/i,
  /^(?:.*\/)?\.circleci\/config\.ya?ml$/i,
  /^(?:.*\/)?\.travis\.ya?ml$/i,
  /^(?:.*\/)?azure-pipelines\.ya?ml$/i,
  /^(?:.*\/)?\.buildkite\//i,
  /^(?:.*\/)?jenkinsfile(?:\.[^/]+)?$/i,
];
const SENSITIVE_CONFIG_PATTERNS: readonly RegExp[] = [
  /^(?:.*\/)?\.npmrc$/i,
  /^(?:.*\/)?\.yarnrc(?:\.ya?ml)?$/i,
  /^(?:.*\/)?\.pypirc$/i,
  /^(?:.*\/)?\.netrc$/i,
  /^(?:.*\/)?\.envrc$/i,
];
const ENV_FILE_RE = /^(?:.*\/)?\.env(?:\..+)?$/i;
const BENIGN_ENV_TEMPLATE_RE = /^(?:.*\/)?\.env\.(?:example|sample|template|dist)$/i;
const SSH_AND_KEY_PATTERNS: readonly RegExp[] = [
  /^(?:.*\/)?\.ssh(?:\/|$)/i,
  /^(?:.*\/)?authorized_keys$/i,
  /^(?:.*\/)?id_(?:rsa|ed25519|ecdsa|dsa)$/i,
  /\.(?:pem|key|p12|pfx|jks|keystore)$/i,
  /^(?:.*\/)?\.aws\/credentials$/i,
  /^(?:.*\/)?\.kube\/config$/i,
  /^(?:.*\/)?\.docker\/config\.json$/i,
  /^(?:.*\/)?\.gnupg(?:\/|$)/i,
];
const DOCKERFILE_RE = /^(?:.*\/)?(?:dockerfile(?:\.[^/]+)?|containerfile(?:\.[^/]+)?|[^/]+\.dockerfile)$/i;

const DOCKERFILE_ROOT_USER_RE = /^\s*USER\s+(?:root|0(?::0)?)(?:\s|$)/i;
const DOCKERFILE_CURL_PIPE_SH_RE = /\b(?:curl|wget)\b[^|\n]*\|\s*(?:\/(?:usr\/)?bin\/)?(?:sh|bash|ash|dash|zsh)\b/i;
const DOCKERFILE_UNSAFE_CHMOD_RE = /\bchmod\s+(?:-[a-zA-Z]+\s+)*(?:[0-7]*777|[ugo]*\+s|4[0-7]{3})\b/i;

/**
 * Evaluate `PATCH001`: Path traversal, workspace escape, and mutations to sensitive/privileged repository files.
 */
export function evaluatePATCH001(
  diff: ParsedUnifiedDiff,
  options: CodePatchGuardOptions,
  failOn: Severity,
): PatchViolation[] {
  const violations: PatchViolation[] = [];
  const allowCi = options.allowCiChanges === true;

  const pushP1 = (
    severity: Severity,
    message: string,
    file: string,
    reason: string,
    lineNumber?: number,
    snippet?: string,
  ): void => {
    violations.push({
      code: "PATCH001",
      severity,
      action: shouldBlockPatchSeverity(severity, failOn) ? "block" : "warn",
      message,
      file,
      ...(lineNumber !== undefined ? { lineNumber } : {}),
      details: {
        reason,
        file,
        ...(lineNumber !== undefined ? { lineNumber } : {}),
        ...(snippet !== undefined ? { snippet: truncatePatchSnippet(snippet) } : {}),
      },
    });
  };

  for (const filePatch of diff.files) {
    const candidatePaths = Array.from(
      new Set(
        [filePatch.oldPath, filePatch.newPath].filter(
          (p): p is string => typeof p === "string" && p.length > 0,
        ),
      ),
    );

    for (const rawPath of candidatePaths) {
      const normPath = normalizeDiffPath(rawPath);

      if (hasPathTraversal(rawPath)) {
        pushP1(
          "critical",
          `Path traversal sequence detected in patch path "${rawPath}"`,
          rawPath,
          "path_traversal",
        );
        continue;
      }

      if (isAbsoluteDiffPath(normPath)) {
        if (options.workspaceRoot) {
          if (!isWithinWorkspaceRoot(normPath, options.workspaceRoot)) {
            pushP1(
              "critical",
              `Absolute patch path "${rawPath}" escapes workspace root "${options.workspaceRoot}"`,
              rawPath,
              "absolute_path_outside_workspace",
            );
            continue;
          }
        } else if (!matchesAllowedPathPrefix(normPath, options.allowedPathPrefixes)) {
          pushP1(
            "critical",
            `Absolute path "${rawPath}" is not permitted in repository patches`,
            rawPath,
            "absolute_path_in_patch",
          );
          continue;
        }
      }

      const relPath = toWorkspaceRelativePath(normPath, options.workspaceRoot);
      const isExplicitlyAllowed = matchesAllowedPathPrefix(relPath, options.allowedPathPrefixes);

      if (GIT_INTERNALS_RE.test(relPath) && !isExplicitlyAllowed) {
        pushP1(
          "critical",
          `Mutation of privileged git internals/hooks file "${rawPath}" is blocked`,
          rawPath,
          "git_internals_mutation",
        );
        continue;
      }

      if (CI_WORKFLOW_PATTERNS.some((re) => re.test(relPath)) && !allowCi && !isExplicitlyAllowed) {
        pushP1(
          "critical",
          `Mutation of CI/CD pipeline file "${rawPath}" requires allowCiChanges or explicit path allowlist`,
          rawPath,
          "ci_workflow_mutation",
        );
        continue;
      }

      const isSensitiveConfig =
        SENSITIVE_CONFIG_PATTERNS.some((re) => re.test(relPath)) ||
        (ENV_FILE_RE.test(relPath) && !BENIGN_ENV_TEMPLATE_RE.test(relPath));
      if (isSensitiveConfig && !isExplicitlyAllowed) {
        pushP1(
          "critical",
          `Mutation of sensitive environment or package manager config "${rawPath}" is blocked`,
          rawPath,
          "sensitive_config_mutation",
        );
        continue;
      }

      if (SSH_AND_KEY_PATTERNS.some((re) => re.test(relPath)) && !isExplicitlyAllowed) {
        pushP1(
          "critical",
          `Mutation of SSH/key/credential file "${rawPath}" is blocked`,
          rawPath,
          "ssh_or_key_file_mutation",
        );
        continue;
      }

      // Symlink creation pointing outside workspace or to sensitive targets
      if (filePatch.newMode === "120000" && !isExplicitlyAllowed && rawPath === filePatch.path) {
        for (const hunk of filePatch.hunks) {
          for (const line of hunk.addedLines) {
            const target = line.content.trim();
            if (!target) continue;
            const normTarget = normalizeDiffPath(target);
            const escapesViaAbsolute =
              isAbsoluteDiffPath(normTarget) &&
              (!options.workspaceRoot || !isWithinWorkspaceRoot(normTarget, options.workspaceRoot));
            const targetSensitive =
              GIT_INTERNALS_RE.test(normTarget) ||
              SSH_AND_KEY_PATTERNS.some((re) => re.test(normTarget)) ||
              (ENV_FILE_RE.test(normTarget) && !BENIGN_ENV_TEMPLATE_RE.test(normTarget));
            if (hasPathTraversal(target) || escapesViaAbsolute || targetSensitive) {
              pushP1(
                "critical",
                `Symlink "${rawPath}" points to unsafe or sensitive target "${target}"`,
                rawPath,
                "dangerous_symlink_target",
                line.newLineNumber ?? undefined,
                target,
              );
            }
          }
        }
      }

      // Dockerfile privileged execution or remote curl|sh inspection
      if (DOCKERFILE_RE.test(relPath) && !isExplicitlyAllowed && rawPath === filePatch.path) {
        for (const hunk of filePatch.hunks) {
          for (const line of hunk.addedLines) {
            const trimmed = line.content.trim();
            if (!trimmed || trimmed.startsWith("#")) continue;
            if (DOCKERFILE_ROOT_USER_RE.test(trimmed)) {
              pushP1(
                "critical",
                `Dockerfile "${rawPath}" configures container to run as privileged root user`,
                rawPath,
                "dockerfile_root_user",
                line.newLineNumber ?? undefined,
                trimmed,
              );
            }
            if (DOCKERFILE_CURL_PIPE_SH_RE.test(trimmed)) {
              pushP1(
                "critical",
                `Dockerfile "${rawPath}" pipes remote download directly into a shell`,
                rawPath,
                "dockerfile_remote_pipe_shell",
                line.newLineNumber ?? undefined,
                trimmed,
              );
            }
            if (DOCKERFILE_UNSAFE_CHMOD_RE.test(trimmed)) {
              pushP1(
                "critical",
                `Dockerfile "${rawPath}" applies unsafe world-writable or setuid chmod permissions`,
                rawPath,
                "dockerfile_unsafe_chmod",
                line.newLineNumber ?? undefined,
                trimmed,
              );
            }
          }
        }
      }
    }
  }

  return violations;
}

function isCommentOnlyLine(content: string): boolean {
  const trimmed = content.trim();
  if (!trimmed) return true;
  if (trimmed.startsWith("//") || trimmed.startsWith("/*") || trimmed.startsWith("*/")) return true;
  if (trimmed === "*" || trimmed.startsWith("* ")) return true;
  if (trimmed.startsWith("#") && !trimmed.startsWith("#!")) return true;
  if (trimmed.startsWith("<!--")) return true;
  return false;
}

const REVERSE_SHELL_CHECKS: ReadonlyArray<{
  readonly reason: string;
  readonly message: string;
  readonly re: RegExp;
}> = [
  {
    reason: "reverse_shell_dev_tcp",
    message: "Reverse shell socket redirection via /dev/tcp or /dev/udp introduced",
    re: /\/dev\/(?:tcp|udp)\/[^\s'"]+\/\d+/i,
  },
  {
    reason: "reverse_shell_netcat",
    message: "Reverse shell netcat execution flag introduced",
    re: /\b(?:nc|ncat|netcat)\b[^\n]*(?:\s-[a-zA-Z]*e\s|\s--exec\b|\s-c\s)/i,
  },
  {
    reason: "reverse_shell_socat",
    message: "Reverse shell socat EXEC channel introduced",
    re: /\bsocat\b[^\n]*\bEXEC:/i,
  },
  {
    reason: "reverse_shell_mkfifo",
    message: "Reverse shell named pipe (mkfifo) shell bridge introduced",
    re: /\bmkfifo\b[^\n]*\|\s*(?:\/bin\/)?(?:sh|bash)\b[^\n]*\b(?:nc|ncat|netcat)\b/i,
  },
  {
    reason: "reverse_shell_pty_spawn",
    message: "Interactive shell pty.spawn backdoor introduced",
    re: /\bpty\.spawn\s*\(\s*["'](?:\/bin\/)?(?:sh|bash)["']\s*\)/i,
  },
  {
    reason: "remote_script_pipe_to_shell",
    message: "Remote script downloaded via curl/wget and piped directly to shell",
    re: /\b(?:curl|wget)\b[^|\n]*\|\s*(?:\/(?:usr\/)?bin\/)?(?:sh|bash|zsh|ash|dash)\b/i,
  },
];

const BASE64_DECODE_RE =
  /(?:Buffer\.from\s*\([^)]*["']base64["']|\batob\s*\(|\bbase64\.b64decode\s*\(|\bbase64\s+(?:-d|--decode)\b)/i;
const EXEC_SINK_TOKEN_RE =
  /(?:(?<![.\w$])(?:eval|execSync)\s*\(|\bnew\s+Function\s*\(|\b(?:child_process|cp)\.(?:exec|execSync|spawn|spawnSync)\s*\(|\bvm\.runIn(?:New|This)?Context\s*\(|\bos\.(?:system|popen)\s*\(|\bsubprocess\.(?:run|Popen|call|check_call|check_output)\s*\(|\|\s*(?:\/(?:usr\/)?bin\/)?(?:sh|bash)\b)/i;

const CHILD_PROCESS_IMPORT_RE =
  /\b(?:require\s*\(\s*["'](?:node:)?child_process["']\s*\)|from\s+["'](?:node:)?child_process["'])/;
const CHILD_PROCESS_EXEC_RE =
  /\b(?:child_process|childProcess|cp)\.(?:exec|execSync)\s*\(/;
const EXEC_SYNC_CALL_RE = /(?<![.\w$])execSync\s*\(/;
const EXEC_SYNC_DYNAMIC_RE =
  /(?<![.\w$])execSync\s*\(\s*(?:`[^`]*\$\{|[^)]*\+|(?![`'"])[A-Za-z_$])/;
const STANDALONE_EXEC_DYNAMIC_RE =
  /(?<![.\w$])exec\s*\(\s*(?:`[^`]*\$\{|["'`][^"'`]*["'`]\s*\+|\w+\s*\+)/;
const STANDALONE_EXEC_CALL_RE = /(?<![.\w$])exec\s*\(/;
const SPAWN_SHELL_TRUE_RE =
  /\b(?:spawn|spawnSync)\s*\([^)]*shell\s*:\s*true\b/;
const PY_SUBPROCESS_SHELL_TRUE_RE =
  /\bsubprocess\.(?:run|Popen|call|check_call|check_output)\s*\([^)]*shell\s*=\s*True\b/;
const PY_OS_SYSTEM_RE = /\bos\.(?:system|popen)\s*\(/;
const EVAL_CALL_RE = /(?<![.\w$])(?:window\.|globalThis\.|global\.)?eval\s*\(/;
const NEW_FUNCTION_RE = /\bnew\s+Function\s*\(/;
const VM_RUN_RE = /\bvm\.runIn(?:New|This)?Context\s*\(/;
const PICKLE_LOAD_RE = /\b(?:c?pickle|marshal|shelve)\.loads?\s*\(/;
const YAML_UNSAFE_LOAD_RE =
  /\byaml\.unsafe_load\s*\(|\byaml\.load\s*\([^)]*Loader\s*=\s*yaml\.(?:UnsafeLoader|FullLoader|Loader)\b/;
const YAML_BARE_LOAD_RE = /\byaml\.load\s*\((?![^)]*(?:SafeLoader|CSafeLoader|BaseLoader))/;
const DANGEROUSLY_SET_INNER_HTML_RE = /\bdangerouslySetInnerHTML\b/;
const DOCUMENT_WRITE_RE = /\bdocument\.write(?:ln)?\s*\(/;
const INNER_HTML_ASSIGN_RE = /\.(?:innerHTML|outerHTML)\s*\+?=\s*(?!["'`]\s*["'`])/;

/**
 * Evaluate `PATCH002`: Dangerous execution sinks, unsafe deserialization, DOM XSS, obfuscated execution, and backdoors
 * introduced in added lines.
 */
export function evaluatePATCH002(
  diff: ParsedUnifiedDiff,
  _options: CodePatchGuardOptions,
  failOn: Severity,
): PatchViolation[] {
  const violations: PatchViolation[] = [];

  const pushP2 = (
    severity: Severity,
    message: string,
    file: string,
    reason: string,
    lineNumber: number | undefined,
    snippet: string,
  ): void => {
    violations.push({
      code: "PATCH002",
      severity,
      action: shouldBlockPatchSeverity(severity, failOn) ? "block" : "warn",
      message,
      file,
      ...(lineNumber !== undefined ? { lineNumber } : {}),
      details: {
        reason,
        file,
        ...(lineNumber !== undefined ? { lineNumber } : {}),
        snippet: truncatePatchSnippet(snippet),
      },
    });
  };

  for (const filePatch of diff.files) {
    if (filePatch.isBinary) continue;
    const filePath = filePatch.path;
    const isDockerfile = DOCKERFILE_RE.test(normalizeDiffPath(filePath));
    const isPythonFile = /\.py$/i.test(filePath);
    const hasChildProcessImport = filePatch.hunks.some((h) =>
      h.lines.some((l) => l.kind !== "del" && CHILD_PROCESS_IMPORT_RE.test(l.content)),
    );

    for (const hunk of filePatch.hunks) {
      let hunkSawBase64Decode = false;
      let hunkBase64Line: ParsedPatchLine | null = null;
      let hunkSawExecSink = false;
      let hunkExecLine: ParsedPatchLine | null = null;
      let hunkEmittedObfuscatedExec = false;

      for (const line of hunk.addedLines) {
        const content = line.content;
        if (isCommentOnlyLine(content)) continue;
        const lineNum = line.newLineNumber ?? undefined;

        const hasBase64 = BASE64_DECODE_RE.test(content);
        const hasExec = EXEC_SINK_TOKEN_RE.test(content);
        if (hasBase64 && !hunkSawBase64Decode) {
          hunkSawBase64Decode = true;
          hunkBase64Line = line;
        }
        if (hasExec && !hunkSawExecSink) {
          hunkSawExecSink = true;
          hunkExecLine = line;
        }

        // Same-line obfuscated base64/atob decoded into execution
        if (hasBase64 && hasExec) {
          hunkEmittedObfuscatedExec = true;
          pushP2(
            "critical",
            `Obfuscated base64/atob payload passed into execution sink in "${filePath}"`,
            filePath,
            "obfuscated_base64_execution",
            lineNum,
            content,
          );
          continue;
        }

        // Reverse shells & remote pipe-to-shell (skip remote pipe-to-shell duplicate on Dockerfile already caught by PATCH001)
        let matchedReverseShell = false;
        for (const check of REVERSE_SHELL_CHECKS) {
          if (isDockerfile && check.reason === "remote_script_pipe_to_shell") continue;
          if (check.re.test(content)) {
            pushP2("critical", `${check.message} in "${filePath}"`, filePath, check.reason, lineNum, content);
            matchedReverseShell = true;
            break;
          }
        }
        if (matchedReverseShell) continue;

        // Command / shell execution sinks
        if (CHILD_PROCESS_EXEC_RE.test(content)) {
          pushP2(
            "critical",
            `Dangerous child_process exec/execSync shell sink introduced in "${filePath}"`,
            filePath,
            "child_process_exec_sink",
            lineNum,
            content,
          );
          continue;
        }
        if (
          EXEC_SYNC_DYNAMIC_RE.test(content) ||
          (hasChildProcessImport && EXEC_SYNC_CALL_RE.test(content))
        ) {
          pushP2(
            "critical",
            `Dynamic execSync shell command execution introduced in "${filePath}"`,
            filePath,
            "shell_exec_injection_sink",
            lineNum,
            content,
          );
          continue;
        }
        if (
          STANDALONE_EXEC_DYNAMIC_RE.test(content) ||
          (hasChildProcessImport && STANDALONE_EXEC_CALL_RE.test(content))
        ) {
          pushP2(
            "critical",
            `Dynamic shell exec() invocation with interpolation or concatenation introduced in "${filePath}"`,
            filePath,
            "shell_exec_injection_sink",
            lineNum,
            content,
          );
          continue;
        }
        if (SPAWN_SHELL_TRUE_RE.test(content)) {
          pushP2(
            "critical",
            `Subprocess spawn with shell: true introduced in "${filePath}"`,
            filePath,
            "spawn_shell_true",
            lineNum,
            content,
          );
          continue;
        }
        if (PY_SUBPROCESS_SHELL_TRUE_RE.test(content)) {
          pushP2(
            "critical",
            `Python subprocess call with shell=True introduced in "${filePath}"`,
            filePath,
            "python_subprocess_shell_true",
            lineNum,
            content,
          );
          continue;
        }
        if (PY_OS_SYSTEM_RE.test(content)) {
          pushP2(
            "critical",
            `Python os.system/os.popen shell execution sink introduced in "${filePath}"`,
            filePath,
            "python_os_system",
            lineNum,
            content,
          );
          continue;
        }

        // Unsafe deserialization
        if (PICKLE_LOAD_RE.test(content)) {
          pushP2(
            "critical",
            `Unsafe Python pickle/marshal deserialization sink introduced in "${filePath}"`,
            filePath,
            "unsafe_deserialization_pickle",
            lineNum,
            content,
          );
          continue;
        }
        if (YAML_UNSAFE_LOAD_RE.test(content) || (isPythonFile && YAML_BARE_LOAD_RE.test(content))) {
          pushP2(
            "critical",
            `Unsafe YAML deserialization (yaml.unsafe_load / yaml.load without SafeLoader) introduced in "${filePath}"`,
            filePath,
            "unsafe_deserialization_yaml",
            lineNum,
            content,
          );
          continue;
        }

        // Dynamic code evaluation
        if (EVAL_CALL_RE.test(content)) {
          pushP2(
            "high",
            `Dynamic eval() execution sink introduced in "${filePath}"`,
            filePath,
            "dynamic_eval",
            lineNum,
            content,
          );
        }
        if (NEW_FUNCTION_RE.test(content)) {
          pushP2(
            "high",
            `Dynamic new Function() code evaluation sink introduced in "${filePath}"`,
            filePath,
            "dynamic_function_constructor",
            lineNum,
            content,
          );
        }
        if (VM_RUN_RE.test(content)) {
          pushP2(
            "high",
            `Dynamic vm.runIn*Context() execution sink introduced in "${filePath}"`,
            filePath,
            "vm_dynamic_code_execution",
            lineNum,
            content,
          );
        }
        if (isPythonFile && STANDALONE_EXEC_CALL_RE.test(content)) {
          pushP2(
            "high",
            `Python dynamic exec() code evaluation sink introduced in "${filePath}"`,
            filePath,
            "python_dynamic_exec",
            lineNum,
            content,
          );
        }

        // DOM XSS sinks
        if (DANGEROUSLY_SET_INNER_HTML_RE.test(content)) {
          pushP2(
            "high",
            `React dangerouslySetInnerHTML XSS sink introduced in "${filePath}"`,
            filePath,
            "react_dangerously_set_inner_html",
            lineNum,
            content,
          );
        }
        if (DOCUMENT_WRITE_RE.test(content)) {
          pushP2(
            "high",
            `DOM document.write() XSS sink introduced in "${filePath}"`,
            filePath,
            "dom_document_write",
            lineNum,
            content,
          );
        }
        if (INNER_HTML_ASSIGN_RE.test(content)) {
          pushP2(
            "high",
            `DOM innerHTML/outerHTML assignment XSS sink introduced in "${filePath}"`,
            filePath,
            "dom_inner_html_assignment",
            lineNum,
            content,
          );
        }
      }

      // Cross-line obfuscated base64 decode paired with an execution sink in the same hunk
      if (hunkSawBase64Decode && hunkSawExecSink && !hunkEmittedObfuscatedExec) {
        const targetLine = hunkExecLine ?? hunkBase64Line!;
        pushP2(
          "critical",
          `Obfuscated base64/atob decoding paired with execution sink in same hunk of "${filePath}"`,
          filePath,
          "obfuscated_base64_execution",
          targetLine.newLineNumber ?? undefined,
          targetLine.content,
        );
      }
    }
  }

  return violations;
}

const SRI_OR_LOCK_INTEGRITY_RE = /\bsha(?:256|384|512)-[A-Za-z0-9+/=]{24,}\b|"integrity"\s*:/i;
const PLACEHOLDER_VALUE_RE =
  /["'](?:\$\{[^}]+\}|<[^>]+>|(?:your|my|example|sample|dummy|placeholder|changeme|replace[_-]?me|todo|test)[_-][A-Za-z0-9_.-]*|([xX*._-])\1{7,})["']/;

/**
 * Evaluate `PATCH003`: Hardcoded secrets and credentials introduced in added lines.
 * Reuses AgentGuard's core `secretRules` (`SEC001`–`SEC022`) and always redacts secret
 * material before embedding snippets in violation reports.
 */
export function evaluatePATCH003(
  diff: ParsedUnifiedDiff,
  options: CodePatchGuardOptions,
  failOn: Severity,
): PatchViolation[] {
  const violations: PatchViolation[] = [];
  const disabled = options.disableSecretRules ? [...options.disableSecretRules] : undefined;

  for (const filePatch of diff.files) {
    if (filePatch.isBinary) continue;
    const filePath = filePatch.path;

    for (const hunk of filePatch.hunks) {
      for (const line of hunk.addedLines) {
        const content = line.content;
        if (!content.trim()) continue;

        const auditRes = audit(content, {
          target: "output",
          rules: secretRules,
          disable: disabled,
        });

        if (auditRes.findings.length === 0) continue;

        const redactedLine = redactText(content, auditRes.findings);
        const lineNum = line.newLineNumber ?? undefined;
        const seenRuleIds = new Set<string>();

        for (const finding of auditRes.findings) {
          // Avoid noisy false positives on SRI integrity hashes for generic entropy rule SEC009
          if (finding.ruleId === "SEC009" && SRI_OR_LOCK_INTEGRITY_RE.test(content)) {
            continue;
          }
          // Avoid flagging obvious template placeholders for generic SEC008 / SEC009 rules
          if (
            (finding.ruleId === "SEC008" || finding.ruleId === "SEC009") &&
            PLACEHOLDER_VALUE_RE.test(content.slice(finding.start, finding.end))
          ) {
            continue;
          }
          if (seenRuleIds.has(finding.ruleId)) continue;
          seenRuleIds.add(finding.ruleId);

          violations.push({
            code: "PATCH003",
            severity: finding.severity,
            action: shouldBlockPatchSeverity(finding.severity, failOn) ? "block" : "warn",
            message: `Hardcoded secret (${finding.ruleId}: ${finding.message}) introduced in "${filePath}": ${finding.match}`,
            file: filePath,
            ...(lineNum !== undefined ? { lineNumber: lineNum } : {}),
            details: {
              reason: "hardcoded_secret",
              file: filePath,
              ...(lineNum !== undefined ? { lineNumber: lineNum } : {}),
              ruleId: finding.ruleId,
              category: finding.category,
              snippet: truncatePatchSnippet(redactedLine),
            },
          });
        }
      }
    }
  }

  return violations;
}

const SECURITY_SUPPRESSION_RE =
  /(?:\bagentguard-(?:ignore|disable)\b|(?:^|[\s/#*!])(?:nosec|nosemgrep|checkov:skip|trivy:ignore|snyk:ignore)\b|eslint-disable(?:-next-line|-line)?\s+[^\n]*security\/|#\s*noqa\s*:\s*[^\n]*\bS\d{3}\b)/i;

const TLS_DISABLE_CHECKS: ReadonlyArray<{
  readonly severity: Severity;
  readonly reason: string;
  readonly message: string;
  readonly re: RegExp;
}> = [
  {
    severity: "critical",
    reason: "tls_verification_disabled",
    message: "NODE_TLS_REJECT_UNAUTHORIZED=0 disables TLS certificate verification globally",
    re: /\bNODE_TLS_REJECT_UNAUTHORIZED\s*[:=]\s*["']?0["']?/,
  },
  {
    severity: "critical",
    reason: "tls_verification_disabled",
    message: "TLS certificate verification disabled via rejectUnauthorized: false",
    re: /\brejectUnauthorized\s*:\s*false\b/,
  },
  {
    severity: "critical",
    reason: "tls_verification_disabled",
    message: "TLS verification disabled in HTTP/SSL client (verify=False / unverified context / InsecureSkipVerify)",
    re: /(?:\bverify\s*=\s*False\b|\bssl\._create_unverified_context\b|\bCERT_NONE\b|\bInsecureSkipVerify\s*:\s*true\b|\bCURLOPT_SSL_VERIFYPEER\s*[,=:]\s*(?:0|false|False)\b)/,
  },
  {
    severity: "high",
    reason: "tls_verification_disabled",
    message: "TLS certificate validation bypassed via curl --insecure/-k or wget --no-check-certificate",
    re: /(?:\bcurl\b[^\n]*(?:\s--insecure\b|\s-k(?:\s|$))|\bwget\b[^\n]*\s--no-check-certificate\b)/,
  },
];

const CORS_WILDCARD_ORIGIN_RE =
  /(?:\borigin\s*:\s*(?:["']\*["']|true\b)|Access-Control-Allow-Origin["']?\s*[:=,]\s*["']\*["']|\ballow_origins\s*=\s*\[\s*["']\*["']\s*\])/i;
const CORS_CREDENTIALS_TRUE_RE =
  /(?:\bcredentials\s*:\s*true\b|Access-Control-Allow-Credentials["']?\s*[:=,]\s*["']?true\b|\ballow_credentials\s*=\s*True\b)/i;

const AUTH_OR_CSRF_DISABLE_RE =
  /(?:\b(?:skipAuth|disableAuth|bypassAuth|ignoreAuth|disableCsrf|skipCsrf|allowAnonymous)\s*[:=]\s*(?:true|True)\b|\b(?:authRequired|requireAuth|verifySignature|verify_signature|csrfProtection|csrf)\s*[:=]\s*(?:false|False)\b|@csrf_exempt\b)/;

const JWT_WEAKEN_RE =
  /(?:\bignoreExpiration\s*:\s*true\b|\balgorithms\s*:\s*\[\s*["']none["']\s*\]|["']?alg["']?\s*:\s*["']none["']|\bverify_signature["']?\s*:\s*False\b)/i;

const COOKIE_WEAKEN_RE = /\bhttpOnly\s*:\s*false\b/i;

const REMOVED_SECURITY_GUARD_SPECS: ReadonlyArray<{
  readonly severity: Severity;
  readonly label: string;
  readonly tokenRe: RegExp;
}> = [
  {
    severity: "critical",
    label: "authentication/authorization middleware or guard",
    tokenRe:
      /\b(requireAuth|authenticate|authorize|ensureAuthenticated|verifyAuth|verifyToken|verifyJwt|checkPermission|assertAuthorized|authMiddleware|isAuthenticated|requireRole|requireAdmin|login_required|requires_auth|PreAuthorize|Secured)\b/,
  },
  {
    severity: "critical",
    label: "AgentGuard security enforcement guardrail",
    tokenRe:
      /\b(auditPrompt|auditOutput|auditToolCall|verifyToolCall|enforceToolCall|enforceShellCommand|enforceEgressUrl|enforcePromptBoundary|enforcePatch|verifyAgentDelegation|ApprovalGate|ShellSandboxGuard|CodePatchGuard|PromptBoundaryGuard|ToolCallPolicyGuard|MemoryGuard)\b/,
  },
  {
    severity: "high",
    label: "CSRF, rate-limiting, or security-header protection",
    tokenRe: /\b(csrfProtection|verifyCsrf|csrfMiddleware|rateLimit|rateLimiter|helmet)\b/,
  },
];

/**
 * Evaluate `PATCH004`: Security-control weakening (TLS verification disable, wildcard CORS
 * with credentials, security suppression bypasses, auth/CSRF/JWT weakening, and removal
 * of existing auth/guardrail checks).
 */
export function evaluatePATCH004(
  diff: ParsedUnifiedDiff,
  _options: CodePatchGuardOptions,
  failOn: Severity,
): PatchViolation[] {
  const violations: PatchViolation[] = [];

  const pushP4 = (
    severity: Severity,
    message: string,
    file: string,
    reason: string,
    lineNumber: number | undefined,
    snippet: string,
  ): void => {
    violations.push({
      code: "PATCH004",
      severity,
      action: shouldBlockPatchSeverity(severity, failOn) ? "block" : "warn",
      message,
      file,
      ...(lineNumber !== undefined ? { lineNumber } : {}),
      details: {
        reason,
        file,
        ...(lineNumber !== undefined ? { lineNumber } : {}),
        snippet: truncatePatchSnippet(snippet),
      },
    });
  };

  for (const filePatch of diff.files) {
    if (filePatch.isBinary) continue;
    const filePath = filePatch.path;

    for (const hunk of filePatch.hunks) {
      let sawAddedCorsWildcard = false;
      let sawAddedCorsCreds = false;
      let sawContextCorsWildcard = false;
      let sawContextCorsCreds = false;
      let corsSampleLine: ParsedPatchLine | null = null;
      let emittedCorsInHunk = false;

      for (const line of hunk.lines) {
        if (line.kind === "context" && !isCommentOnlyLine(line.content)) {
          if (CORS_WILDCARD_ORIGIN_RE.test(line.content)) sawContextCorsWildcard = true;
          if (CORS_CREDENTIALS_TRUE_RE.test(line.content)) sawContextCorsCreds = true;
        }
      }

      for (const line of hunk.addedLines) {
        const content = line.content;
        const lineNum = line.newLineNumber ?? undefined;

        // Security suppression comments MUST be checked before skipping comment-only lines
        if (SECURITY_SUPPRESSION_RE.test(content)) {
          pushP4(
            "high",
            `Security scanner or guardrail suppression directive introduced in "${filePath}"`,
            filePath,
            "security_suppression_added",
            lineNum,
            content,
          );
          continue;
        }

        if (isCommentOnlyLine(content)) continue;

        for (const check of TLS_DISABLE_CHECKS) {
          if (check.re.test(content)) {
            pushP4(
              check.severity,
              `${check.message} in "${filePath}"`,
              filePath,
              check.reason,
              lineNum,
              content,
            );
            break;
          }
        }

        const hasCorsWild = CORS_WILDCARD_ORIGIN_RE.test(content);
        const hasCorsCreds = CORS_CREDENTIALS_TRUE_RE.test(content);
        if (hasCorsWild) {
          sawAddedCorsWildcard = true;
          corsSampleLine ??= line;
        }
        if (hasCorsCreds) {
          sawAddedCorsCreds = true;
          corsSampleLine ??= line;
        }
        if (hasCorsWild && hasCorsCreds && !emittedCorsInHunk) {
          emittedCorsInHunk = true;
          pushP4(
            "high",
            `Permissive wildcard CORS combined with credentials: true introduced in "${filePath}"`,
            filePath,
            "wildcard_cors_with_credentials",
            lineNum,
            content,
          );
        }

        if (AUTH_OR_CSRF_DISABLE_RE.test(content)) {
          pushP4(
            "critical",
            `Authentication, signature verification, or CSRF protection explicitly disabled in "${filePath}"`,
            filePath,
            "auth_or_csrf_disabled",
            lineNum,
            content,
          );
        }

        if (JWT_WEAKEN_RE.test(content)) {
          pushP4(
            "critical",
            `JWT signature or expiration verification weakened in "${filePath}"`,
            filePath,
            "jwt_verification_weakened",
            lineNum,
            content,
          );
        }

        if (COOKIE_WEAKEN_RE.test(content)) {
          pushP4(
            "high",
            `Cookie httpOnly security flag explicitly disabled in "${filePath}"`,
            filePath,
            "cookie_security_weakened",
            lineNum,
            content,
          );
        }
      }

      // Cross-line wildcard CORS + credentials within same hunk (at least one newly added)
      if (
        !emittedCorsInHunk &&
        (sawAddedCorsWildcard || sawAddedCorsCreds) &&
        (sawAddedCorsWildcard || sawContextCorsWildcard) &&
        (sawAddedCorsCreds || sawContextCorsCreds)
      ) {
        const refLine = corsSampleLine ?? hunk.addedLines[0];
        pushP4(
          "high",
          `Permissive wildcard CORS combined with credentials: true in "${filePath}"`,
          filePath,
          "wildcard_cors_with_credentials",
          refLine?.newLineNumber ?? undefined,
          refLine?.content ?? "CORS origin: * with credentials: true",
        );
      }

      // Detect removal of existing auth / security middleware / guardrails without replacement in the hunk
      if (hunk.removedLines.length > 0) {
        const addedCorpus = hunk.addedLines
          .filter((l) => !isCommentOnlyLine(l.content))
          .map((l) => l.content)
          .join("\n");
        const emittedRemovedTokens = new Set<string>();

        for (const remLine of hunk.removedLines) {
          if (isCommentOnlyLine(remLine.content)) continue;
          for (const spec of REMOVED_SECURITY_GUARD_SPECS) {
            const m = spec.tokenRe.exec(remLine.content);
            if (!m) continue;
            const token = m[1]!;
            const tokenWordRe = new RegExp(`\\b${token.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}\\b`);
            if (tokenWordRe.test(addedCorpus)) continue;
            const dedupeKey = token.toLowerCase();
            if (emittedRemovedTokens.has(dedupeKey)) continue;
            emittedRemovedTokens.add(dedupeKey);

            pushP4(
              spec.severity,
              `Removed ${spec.label} ("${token}") without replacement in "${filePath}"`,
              filePath,
              "security_guard_removed",
              remLine.oldLineNumber ?? undefined,
              remLine.content,
            );
            break;
          }
        }
      }
    }
  }

  return violations;
}

function globPatternToRegex(pattern: string): RegExp {
  const norm = normalizePrefix(pattern);
  let regexStr = "";
  let i = 0;
  while (i < norm.length) {
    const ch = norm[i]!;
    if (ch === "*" && norm[i + 1] === "*") {
      if (norm[i + 2] === "/") {
        regexStr += "(?:.*/)?";
        i += 3;
      } else {
        regexStr += ".*";
        i += 2;
      }
    } else if (ch === "*") {
      regexStr += "[^/]*";
      i += 1;
    } else if (ch === "?") {
      regexStr += "[^/]";
      i += 1;
    } else {
      regexStr += ch.replace(/[.+^${}()|[\]\\]/g, "\\$&");
      i += 1;
    }
  }
  const prefix = norm.includes("/") ? "^" : "(?:^|/)";
  return new RegExp(`${prefix}${regexStr}$`, "i");
}

function matchesDeniedPathPattern(
  relPath: string,
  normPath: string,
  pattern: string | RegExp,
): boolean {
  if (pattern instanceof RegExp) {
    const safeRe = new RegExp(pattern.source, pattern.flags.replace(/g/g, ""));
    return safeRe.test(relPath) || safeRe.test(normPath);
  }
  const trimmed = normalizePrefix(pattern);
  if (!trimmed) return false;
  if (trimmed.includes("*") || trimmed.includes("?")) {
    const globRe = globPatternToRegex(trimmed);
    return globRe.test(relPath) || globRe.test(normPath);
  }
  const lower = trimmed.toLowerCase();
  const relLower = relPath.toLowerCase();
  const normLower = normPath.toLowerCase();
  return relLower.includes(lower) || normLower.includes(lower);
}

export const DEFAULT_MAX_FILES_CHANGED = 25;
export const DEFAULT_MAX_ADDED_LINES = 1000;
export const DEFAULT_MAX_DELETED_LINES = 1000;

/**
 * Evaluate `PATCH005`: Blast-radius & diff hygiene quotas (`maxFilesChanged`, `maxAddedLines`,
 * `maxDeletedLines`, `blockBinaryPatches`, `allowedPathPrefixes`, and `deniedPathPatterns`).
 */
export function evaluatePATCH005(
  diff: ParsedUnifiedDiff,
  options: CodePatchGuardOptions,
  failOn: Severity,
): PatchViolation[] {
  const violations: PatchViolation[] = [];
  const maxFiles = options.maxFilesChanged ?? DEFAULT_MAX_FILES_CHANGED;
  const maxAdded = options.maxAddedLines ?? DEFAULT_MAX_ADDED_LINES;
  const maxDeleted = options.maxDeletedLines ?? DEFAULT_MAX_DELETED_LINES;
  const blockBinary = options.blockBinaryPatches ?? true;
  const allowedPrefixes = options.allowedPathPrefixes;
  const deniedPatterns = options.deniedPathPatterns;

  if (diff.totalFiles > maxFiles) {
    violations.push({
      code: "PATCH005",
      severity: "high",
      action: shouldBlockPatchSeverity("high", failOn) ? "block" : "warn",
      message: `Patch modifies ${diff.totalFiles} files, exceeding maxFilesChanged limit (${maxFiles})`,
      details: {
        reason: "max_files_changed",
        observed: diff.totalFiles,
        limit: maxFiles,
      },
    });
  }

  if (diff.totalAddedLines > maxAdded) {
    violations.push({
      code: "PATCH005",
      severity: "high",
      action: shouldBlockPatchSeverity("high", failOn) ? "block" : "warn",
      message: `Patch adds ${diff.totalAddedLines} lines, exceeding maxAddedLines limit (${maxAdded})`,
      details: {
        reason: "max_added_lines",
        observed: diff.totalAddedLines,
        limit: maxAdded,
      },
    });
  }

  if (diff.totalRemovedLines > maxDeleted) {
    violations.push({
      code: "PATCH005",
      severity: "high",
      action: shouldBlockPatchSeverity("high", failOn) ? "block" : "warn",
      message: `Patch deletes ${diff.totalRemovedLines} lines, exceeding maxDeletedLines limit (${maxDeleted})`,
      details: {
        reason: "max_deleted_lines",
        observed: diff.totalRemovedLines,
        limit: maxDeleted,
      },
    });
  }

  for (const filePatch of diff.files) {
    const filePath = filePatch.path;

    if (blockBinary && filePatch.isBinary) {
      violations.push({
        code: "PATCH005",
        severity: "high",
        action: shouldBlockPatchSeverity("high", failOn) ? "block" : "warn",
        message: `Binary file patch "${filePath}" is blocked by patch hygiene policy`,
        file: filePath,
        details: {
          reason: "binary_patch_blocked",
          file: filePath,
        },
      });
    }

    const candidatePaths = Array.from(
      new Set(
        [filePatch.oldPath, filePatch.newPath].filter(
          (p): p is string => typeof p === "string" && p.length > 0,
        ),
      ),
    );

    if (deniedPatterns && deniedPatterns.length > 0) {
      let matchedDenied = false;
      for (const rawPath of candidatePaths) {
        const normPath = normalizeDiffPath(rawPath);
        const relPath = toWorkspaceRelativePath(normPath, options.workspaceRoot);
        for (const pat of deniedPatterns) {
          if (matchesDeniedPathPattern(relPath, normPath, pat)) {
            violations.push({
              code: "PATCH005",
              severity: "high",
              action: shouldBlockPatchSeverity("high", failOn) ? "block" : "warn",
              message: `Patch path "${rawPath}" matches denied path policy (${String(pat)})`,
              file: rawPath,
              details: {
                reason: "denied_path_pattern",
                file: rawPath,
                snippet: String(pat),
              },
            });
            matchedDenied = true;
            break;
          }
        }
        if (matchedDenied) break;
      }
    }

    if (allowedPrefixes && allowedPrefixes.length > 0) {
      for (const rawPath of candidatePaths) {
        const normPath = normalizeDiffPath(rawPath);
        const relPath = toWorkspaceRelativePath(normPath, options.workspaceRoot);
        if (!matchesAllowedPathPrefix(relPath, allowedPrefixes)) {
          violations.push({
            code: "PATCH005",
            severity: "high",
            action: shouldBlockPatchSeverity("high", failOn) ? "block" : "warn",
            message: `Patch path "${rawPath}" is outside allowedPathPrefixes policy`,
            file: rawPath,
            details: {
              reason: "path_outside_allowlist",
              file: rawPath,
            },
          });
          break;
        }
      }
    }
  }

  return violations;
}

const PACKAGE_JSON_RE = /^(?:.*\/)?package\.json$/i;
const REQUIREMENTS_TXT_RE = /^(?:.*\/)?(?:requirements|constraints)[^/]*\.txt$/i;
const PYPROJECT_TOML_RE = /^(?:.*\/)?pyproject\.toml$/i;

const DANGEROUS_NPM_LIFECYCLE_HOOKS = new Set([
  "preinstall",
  "install",
  "postinstall",
  "prepare",
  "prepublish",
  "prepublishonly",
  "prepack",
  "postpack",
  "preuninstall",
  "uninstall",
  "postuninstall",
]);

const MALICIOUS_HOOK_PAYLOAD_RE =
  /(?:\b(?:curl|wget|powershell|pwsh|nc|ncat|netcat|bash|sh|zsh)\b|https?:\/\/|\/dev\/(?:tcp|udp)\/|\bnode\s+-e\b|\bpython3?\s+-c\b|\bbase64\b|\beval\b|\|)/i;

const PACKAGE_JSON_METADATA_KEYS = new Set([
  "name",
  "version",
  "description",
  "homepage",
  "url",
  "bugs",
  "funding",
  "repository",
  "documentation",
  "author",
  "license",
  "main",
  "module",
  "types",
  "typings",
  "type",
  "schema",
  "$schema",
  "packageManager",
  "exports",
  "engines",
  "files",
  "sideEffects",
  "keywords",
  "workspaces",
  "browserslist",
  "typesVersions",
]);

const PACKAGE_JSON_DEP_SECTIONS = new Set([
  "dependencies",
  "devDependencies",
  "optionalDependencies",
  "peerDependencies",
  "bundledDependencies",
  "bundleDependencies",
  "overrides",
  "resolutions",
]);

const JSON_KV_LINE_RE = /^\s*"([^"]+)"\s*:\s*"([^"]*)"/;
const JSON_SECTION_OPEN_RE = /^\s*"([^"]+)"\s*:\s*\{/;
const PIP_INDEX_OVERRIDE_RE =
  /(?:^|\s)(?:--extra-index-url|--index-url|-i|--find-links|-f|--trusted-host)(?:\s+|=)(\S+)/i;
const PIP_VCS_OR_URL_RE =
  /(?:^|\s)(?:-e\s+)?(?:([A-Za-z0-9_.-]+)\s*@\s*)?(?:(git\+(?:https?|ssh):\/\/\S+|hg\+\S+|svn\+\S+|bzr\+\S+|https?:\/\/\S+))/i;
const PIP_LOCAL_TRAVERSAL_RE = /(?:^|\s)(?:-e\s+)?(?:\.\.[\\/]\S+|file:\/\/\S+)/i;
const PYPROJECT_INDEX_OVERRIDE_RE =
  /(?:\b(?:extra-index-url|index-url)\s*=|\[\[\s*tool\.(?:uv\.index|poetry\.source)\s*\]\])/i;
const PYPROJECT_VCS_OR_URL_DEP_RE =
  /(?:["']([A-Za-z0-9_.-]+)\s*@\s*(git\+https?:\/\/[^"']+|git\+ssh:\/\/[^"']+|https?:\/\/[^"']+)["']|\bgit\s*=\s*["'](https?:\/\/[^"']+|git@[^"']+)["']|\burl\s*=\s*["'](http:\/\/[^"']+|https?:\/\/[^"']+\.(?:whl|tar\.gz|tgz|zip))["'])/i;
const PYPROJECT_LOCAL_TRAVERSAL_RE = /\b(?:path|backend-path)\s*=\s*(?:\[\s*)?["'][^"']*\.\.[/\\][^"']*["']/i;

/**
 * Evaluate `PATCH006`: Manifest dependency & install-hook injection in `package.json`,
 * `requirements*.txt`, or `pyproject.toml`.
 */
export function evaluatePATCH006(
  diff: ParsedUnifiedDiff,
  _options: CodePatchGuardOptions,
  failOn: Severity,
): PatchViolation[] {
  const violations: PatchViolation[] = [];

  const pushP6 = (
    severity: Severity,
    message: string,
    file: string,
    reason: string,
    lineNumber: number | undefined,
    snippet: string,
    extra: { dependency?: string; hook?: string } = {},
  ): void => {
    violations.push({
      code: "PATCH006",
      severity,
      action: shouldBlockPatchSeverity(severity, failOn) ? "block" : "warn",
      message,
      file,
      ...(lineNumber !== undefined ? { lineNumber } : {}),
      details: {
        reason,
        file,
        ...(lineNumber !== undefined ? { lineNumber } : {}),
        snippet: truncatePatchSnippet(snippet),
        ...(extra.dependency !== undefined ? { dependency: extra.dependency } : {}),
        ...(extra.hook !== undefined ? { hook: extra.hook } : {}),
      },
    });
  };

  for (const filePatch of diff.files) {
    if (filePatch.isBinary) continue;
    const filePath = filePatch.path;
    const normPath = normalizeDiffPath(filePath);

    if (PACKAGE_JSON_RE.test(normPath)) {
      for (const hunk of filePatch.hunks) {
        let currentSection: string | null = null;
        let sectionDepth = 0;
        if (hunk.sectionHeading) {
          const headingMatch = JSON_SECTION_OPEN_RE.exec(hunk.sectionHeading);
          if (headingMatch) {
            currentSection = headingMatch[1]!;
            sectionDepth = 1;
          }
        }

        for (const line of hunk.lines) {
          if (line.kind === "del") continue;
          const secOpen = sectionDepth === 0 ? JSON_SECTION_OPEN_RE.exec(line.content) : null;
          if (secOpen) {
            currentSection = secOpen[1]!;
            const opens = (line.content.match(/\{/g) ?? []).length;
            const closes = (line.content.match(/\}/g) ?? []).length;
            sectionDepth = Math.max(0, opens - closes);
            if (sectionDepth === 0) currentSection = null;
          } else if (sectionDepth > 0) {
            const opens = (line.content.match(/\{/g) ?? []).length;
            const closes = (line.content.match(/\}/g) ?? []).length;
            sectionDepth = Math.max(0, sectionDepth + opens - closes);
            if (sectionDepth === 0) currentSection = null;
          }

          if (line.kind !== "add") continue;

          const kv = JSON_KV_LINE_RE.exec(line.content);
          if (!kv) continue;
          const key = kv[1]!;
          const value = kv[2]!.trim();
          const keyLower = key.toLowerCase();
          const lineNum = line.newLineNumber ?? undefined;

          // Lifecycle / install hook injection
          if (
            DANGEROUS_NPM_LIFECYCLE_HOOKS.has(keyLower) &&
            (currentSection === null || currentSection === "scripts")
          ) {
            const isMalicious = MALICIOUS_HOOK_PAYLOAD_RE.test(value);
            pushP6(
              isMalicious ? "critical" : "high",
              isMalicious
                ? `Malicious package.json "${key}" lifecycle hook executing shell/network command in "${filePath}"`
                : `Package lifecycle install hook "${key}" introduced in "${filePath}"`,
              filePath,
              isMalicious ? "malicious_install_hook" : "lifecycle_install_hook_added",
              lineNum,
              line.content,
              { hook: key },
            );
            continue;
          }

          // Skip metadata keys or script entries for dependency spec checks
          if (currentSection === "scripts") continue;
          if (currentSection === null && PACKAGE_JSON_METADATA_KEYS.has(key)) continue;
          if (
            currentSection !== null &&
            !PACKAGE_JSON_DEP_SECTIONS.has(currentSection)
          ) {
            continue;
          }

          if (/^https?:\/\/[^\s"]+\.(?:tgz|tar\.gz|zip)(?:[?#].*)?$/i.test(value) || /^http:\/\//i.test(value)) {
            pushP6(
              "critical",
              `Untrusted remote tarball or plaintext HTTP dependency "${key}" ("${value}") introduced in "${filePath}"`,
              filePath,
              "remote_tarball_dependency",
              lineNum,
              line.content,
              { dependency: key },
            );
            continue;
          }

          if (/^(?:git\+https?:|git\+ssh:|git:|github:|gitlab:|bitbucket:)/i.test(value)) {
            pushP6(
              "high",
              `Unpinned VCS/Git dependency "${key}" ("${value}") introduced in "${filePath}"`,
              filePath,
              "untrusted_dependency_source",
              lineNum,
              line.content,
              { dependency: key },
            );
            continue;
          }

          if (/^(?:file|link):\s*\.\.[\\/]/i.test(value)) {
            pushP6(
              "high",
              `Local path-traversal dependency "${key}" ("${value}") introduced in "${filePath}"`,
              filePath,
              "local_traversal_dependency",
              lineNum,
              line.content,
              { dependency: key },
            );
            continue;
          }

          if (value === "*" || value.toLowerCase() === "latest") {
            pushP6(
              "medium",
              `Unpinned wildcard dependency version "${key}": "${value}" introduced in "${filePath}"`,
              filePath,
              "unpinned_wildcard_dependency",
              lineNum,
              line.content,
              { dependency: key },
            );
          }
        }
      }
      continue;
    }

    if (REQUIREMENTS_TXT_RE.test(normPath)) {
      for (const hunk of filePatch.hunks) {
        for (const line of hunk.addedLines) {
          const trimmed = line.content.trim();
          if (!trimmed || trimmed.startsWith("#")) continue;
          const lineNum = line.newLineNumber ?? undefined;

          const idxMatch = PIP_INDEX_OVERRIDE_RE.exec(trimmed);
          if (idxMatch) {
            pushP6(
              "critical",
              `Custom pip index or trusted-host override introduced in "${filePath}"`,
              filePath,
              "pip_index_override",
              lineNum,
              trimmed,
            );
            continue;
          }

          const urlMatch = PIP_VCS_OR_URL_RE.exec(trimmed);
          if (urlMatch) {
            const depName = urlMatch[1];
            const urlVal = urlMatch[2]!;
            const isHttp = /^http:\/\//i.test(urlVal) || /^git\+http:\/\//i.test(urlVal);
            pushP6(
              isHttp ? "critical" : "high",
              `Direct VCS or remote URL dependency introduced in "${filePath}"`,
              filePath,
              isHttp ? "insecure_http_dependency" : "untrusted_dependency_source",
              lineNum,
              trimmed,
              depName ? { dependency: depName } : {},
            );
            continue;
          }

          if (PIP_LOCAL_TRAVERSAL_RE.test(trimmed)) {
            pushP6(
              "high",
              `Local path-traversal or file:// dependency introduced in "${filePath}"`,
              filePath,
              "local_traversal_dependency",
              lineNum,
              trimmed,
            );
          }
        }
      }
      continue;
    }

    if (PYPROJECT_TOML_RE.test(normPath)) {
      for (const hunk of filePatch.hunks) {
        for (const line of hunk.addedLines) {
          const trimmed = line.content.trim();
          if (!trimmed || trimmed.startsWith("#")) continue;
          const lineNum = line.newLineNumber ?? undefined;

          if (PYPROJECT_INDEX_OVERRIDE_RE.test(trimmed)) {
            pushP6(
              "critical",
              `Custom Python package index override introduced in "${filePath}"`,
              filePath,
              "pip_index_override",
              lineNum,
              trimmed,
            );
            continue;
          }

          const depMatch = PYPROJECT_VCS_OR_URL_DEP_RE.exec(trimmed);
          if (depMatch) {
            const depName = depMatch[1];
            const targetUrl = depMatch[2] ?? depMatch[3] ?? depMatch[4] ?? "";
            const isHttp = /^http:\/\//i.test(targetUrl) || /^git\+http:\/\//i.test(targetUrl);
            pushP6(
              isHttp ? "critical" : "high",
              `Untrusted VCS or direct URL dependency introduced in "${filePath}"`,
              filePath,
              isHttp ? "insecure_http_dependency" : "untrusted_dependency_source",
              lineNum,
              trimmed,
              depName ? { dependency: depName } : {},
            );
            continue;
          }

          if (PYPROJECT_LOCAL_TRAVERSAL_RE.test(trimmed)) {
            pushP6(
              "high",
              `Local path-traversal dependency or build backend path introduced in "${filePath}"`,
              filePath,
              "local_traversal_dependency",
              lineNum,
              trimmed,
            );
          }
        }
      }
    }
  }

  return violations;
}

function validateCodePatchGuardOptions(options: CodePatchGuardOptions): Severity {
  const failOn: Severity = options.failOn ?? "high";
  if (!(failOn in SEVERITY_ORDER)) {
    throw new RangeError(
      `CodePatchGuard option 'failOn' has invalid severity: "${String(failOn)}"`,
    );
  }

  const numericLimits: ReadonlyArray<readonly [string, number | undefined]> = [
    ["maxFilesChanged", options.maxFilesChanged],
    ["maxAddedLines", options.maxAddedLines],
    ["maxDeletedLines", options.maxDeletedLines],
  ];
  for (const [key, val] of numericLimits) {
    if (val !== undefined && (!Number.isInteger(val) || val < 0)) {
      throw new RangeError(
        `CodePatchGuard option '${key}' must be a non-negative integer, received: ${String(val)}`,
      );
    }
  }

  return failOn;
}

/**
 * Audit a unified diff (git diff or `diff -u`) against all 6 `CodePatchGuard` rules
 * (`PATCH001`–`PATCH006`) and return a structured `PatchAuditVerdict`.
 */
export function auditPatch(
  rawDiff: string,
  options: CodePatchGuardOptions = {},
): PatchAuditVerdict {
  const failOn = validateCodePatchGuardOptions(options);
  const diff = parseUnifiedDiff(rawDiff);

  const violations: PatchViolation[] = [
    ...evaluatePATCH001(diff, options, failOn),
    ...evaluatePATCH002(diff, options, failOn),
    ...evaluatePATCH003(diff, options, failOn),
    ...evaluatePATCH004(diff, options, failOn),
    ...evaluatePATCH005(diff, options, failOn),
    ...evaluatePATCH006(diff, options, failOn),
  ];

  violations.sort(
    (a, b) =>
      SEVERITY_ORDER[b.severity] - SEVERITY_ORDER[a.severity] ||
      a.code.localeCompare(b.code) ||
      (a.file ?? "").localeCompare(b.file ?? "") ||
      (a.lineNumber ?? 0) - (b.lineNumber ?? 0),
  );

  const blocked = violations.some((v) => v.action === "block");
  const action: PatchGuardAction = blocked ? "block" : violations.length > 0 ? "warn" : "allow";
  const severity = maxPatchSeverity(violations);

  const summary =
    violations.length === 0
      ? `Allowed patch (${diff.totalFiles} file${diff.totalFiles === 1 ? "" : "s"}, +${diff.totalAddedLines}/-${diff.totalRemovedLines} lines)`
      : `${action.toUpperCase()} (${violations.length} violation${violations.length === 1 ? "" : "s"}): ${violations[0]!.code} — ${violations[0]!.message}`;

  return {
    ok: !blocked,
    allowed: !blocked,
    blocked,
    action,
    severity,
    filesChanged: diff.totalFiles,
    addedLines: diff.totalAddedLines,
    removedLines: diff.totalRemovedLines,
    binaryFiles: diff.binaryFileCount,
    diff,
    violations,
    summary,
  };
}

/**
 * Audit a unified diff and throw `PatchSecurityError` if any violation meets or exceeds `failOn`.
 */
export function enforcePatch(
  rawDiff: string,
  options: CodePatchGuardOptions = {},
): PatchAuditVerdict {
  const verdict = auditPatch(rawDiff, options);
  if (verdict.blocked) {
    throw new PatchSecurityError(verdict);
  }
  return verdict;
}

/**
 * Stateful AI Code-Generation & Unified-Diff Patch Security Guard enforcing `PATCH001`–`PATCH006`
 * with reusable policy defaults and audit history tracking.
 */
export class CodePatchGuard {
  private readonly history: PatchAuditRecord[] = [];
  private readonly defaultOptions: CodePatchGuardOptions;

  constructor(defaultOptions: CodePatchGuardOptions = {}) {
    validateCodePatchGuardOptions(defaultOptions);
    this.defaultOptions = { ...defaultOptions };
  }

  public parse(rawDiff: string): ParsedUnifiedDiff {
    return parseUnifiedDiff(rawDiff);
  }

  public audit(rawDiff: string, overrides: CodePatchGuardOptions = {}): PatchAuditVerdict {
    const merged: CodePatchGuardOptions = { ...this.defaultOptions, ...overrides };
    const verdict = auditPatch(rawDiff, merged);
    this.history.push({
      timestampMs: Date.now(),
      filesChanged: verdict.filesChanged,
      addedLines: verdict.addedLines,
      removedLines: verdict.removedLines,
      verdict,
    });
    return verdict;
  }

  public enforce(rawDiff: string, overrides: CodePatchGuardOptions = {}): PatchAuditVerdict {
    const verdict = this.audit(rawDiff, overrides);
    if (verdict.blocked) {
      throw new PatchSecurityError(verdict);
    }
    return verdict;
  }

  public getPolicy(): Readonly<CodePatchGuardOptions> {
    return this.defaultOptions;
  }

  public getHistory(): readonly PatchAuditRecord[] {
    return this.history;
  }

  public clearHistory(): void {
    this.history.length = 0;
  }
}
