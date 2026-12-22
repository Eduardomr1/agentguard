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
