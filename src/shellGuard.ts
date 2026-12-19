import * as path from "node:path";
import { checkEgressUrl, extractUrlsFromText } from "./egressGuard.js";
import { audit } from "./engine.js";
import { redactText } from "./redact.js";
import { redact } from "./rules/util.js";
import { SEVERITY_ORDER } from "./types.js";
import type { Severity } from "./types.js";

/**
 * Rule identifiers for AgentGuard's Quote-Aware Shell & Subprocess Sandbox Guard (`SH001`–`SH005`):
 *
 * - `SH001`: Command chaining, subshell/process substitution, or obfuscated/encoded shell payload
 * - `SH002`: Disallowed binary, privilege escalation, or dangerous inline execution/destructive flag
 * - `SH003`: Filesystem sandbox escape, path traversal, sensitive file access, or unsafe redirection
 * - `SH004`: Network egress, reverse shell, cloud metadata SSRF, or shell data exfiltration
 * - `SH005`: Secret/PII exposure in shell command or resource/complexity limit violation
 */
export type ShellRuleCode = "SH001" | "SH002" | "SH003" | "SH004" | "SH005";

export type ShellSandboxProfile = "read_only" | "workspace_rw" | "strict" | "unrestricted";

export type ShellSandboxAction = "allow" | "warn" | "block";

export type ShellOperator = ";" | "&&" | "||" | "|" | "&" | "\n";

export type ShellRedirectionKind = ">" | ">>" | "<" | "<<" | "2>" | "2>>" | "&>" | "&>>";

export interface ShellToken {
  readonly value: string;
  readonly quoted: "none" | "single" | "double" | "ansi";
  readonly raw: string;
}

export interface ShellRedirection {
  readonly kind: ShellRedirectionKind;
  readonly target: string;
  readonly raw: string;
}

export interface ParsedShellCommand {
  readonly raw: string;
  readonly envAssignments: Readonly<Record<string, string>>;
  readonly rawExecutable: string;
  readonly executable: string;
  readonly args: readonly string[];
  readonly tokens: readonly ShellToken[];
  readonly redirections: readonly ShellRedirection[];
  readonly operatorAfter: ShellOperator | null;
  readonly wrappers: readonly string[];
  readonly subshells: readonly string[];
  readonly depth: number;
}

export interface ParsedShellAst {
  readonly command: string;
  readonly commands: readonly ParsedShellCommand[];
  readonly operators: readonly ShellOperator[];
  readonly pipelineCount: number;
  readonly maxPipelineStages: number;
  readonly subshells: readonly string[];
  readonly hasSubshellSubstitution: boolean;
  readonly hasProcessSubstitution: boolean;
  readonly hasObfuscation: boolean;
  readonly obfuscationReasons: readonly string[];
  readonly parseWarnings: readonly string[];
}

export interface ShellViolationDetails {
  readonly reason: string;
  readonly executable?: string;
  readonly argument?: string;
  readonly operator?: string;
  readonly wrapper?: string;
  readonly path?: string;
  readonly url?: string;
  readonly ruleId?: string;
  readonly profile?: ShellSandboxProfile;
  readonly observed?: number;
  readonly limit?: number;
}

export interface ShellViolation {
  readonly code: ShellRuleCode;
  readonly severity: Severity;
  readonly action: "warn" | "block";
  readonly message: string;
  readonly details?: ShellViolationDetails;
}

export interface ShellSandboxOptions {
  /** Built-in capability profile. Default: `"workspace_rw"`. */
  readonly profile?: ShellSandboxProfile;
  /** Canonical workspace root directory for filesystem containment (`SH003`). */
  readonly workspaceRoot?: string;
  /** Explicitly allowed command names or wildcards (exempted from profile allowlist unless denied). */
  readonly allowedCommands?: readonly string[];
  /** Explicitly denied command names or wildcards (always takes precedence over `allowedCommands`). */
  readonly deniedCommands?: readonly string[];
  /** Allow multi-command chaining (`;`, `&&`, `||`, `\n`, `&`). Default: false for `strict`/`read_only`, true for `workspace_rw`/`unrestricted` (pipelines still checked). */
  readonly allowChaining?: boolean;
  /** Allow shell piping (`|`). Default: false for `strict`, true otherwise (still inspects all stages). */
  readonly allowPipes?: boolean;
  /** Allow subshell / command substitutions (`$(...)`, `` `...` ``). Default: false. */
  readonly allowSubshells?: boolean;
  /** Allow output/input redirections (`>`, `>>`, `<`, etc.). Default: false for `strict`/`read_only`, true for `workspace_rw`/`unrestricted`. */
  readonly allowRedirections?: boolean;
  /** Allow network-capable shell utilities (`curl`, `wget`, `ssh`, `nc`, etc.). Default: false. */
  readonly allowNetwork?: boolean;
  /** Allow privilege escalation commands (`sudo`, `doas`, `su`, `chmod +s`). Default: false. */
  readonly allowPrivilegeEscalation?: boolean;
  /** Allow inline interpreter code execution flags (`node -e`, `python -c`, `bash -c`). Default: false. */
  readonly allowInlineExecution?: boolean;
  /** Additional workspace-external paths explicitly permitted for read/write. */
  readonly allowedPaths?: readonly string[];
  /** Additional blocked path literals or regex patterns (`SH003`). */
  readonly blockedPaths?: readonly (string | RegExp)[];
  /** Egress policy allowed domains forwarded when checking URLs in shell args (`SH004`). */
  readonly allowedDomains?: readonly string[];
  /** Egress policy blocked domains forwarded when checking URLs in shell args (`SH004`). */
  readonly blockedDomains?: readonly string[];
  /** Maximum raw command character length (`SH005`). Default: 4096. */
  readonly maxCommandLength?: number;
  /** Maximum number of commands across chains/subshells (`SH005`). Default: 12. */
  readonly maxCommands?: number;
  /** Maximum stages in a single pipeline (`SH005`). Default: 6. */
  readonly maxPipelineStages?: number;
  /** Audit command arguments for secret/PII leakage (`SH005`). Default: true. */
  readonly redactSecrets?: boolean;
  /** Minimum severity triggering a `"block"` action. Default: `"high"`. */
  readonly failOn?: Severity;
}

export interface ShellSandboxVerdict {
  readonly ok: boolean;
  readonly allowed: boolean;
  readonly blocked: boolean;
  readonly action: ShellSandboxAction;
  readonly severity: Severity | null;
  readonly profile: ShellSandboxProfile;
  readonly commandCount: number;
  readonly executables: readonly string[];
  readonly ast: ParsedShellAst;
  readonly violations: readonly ShellViolation[];
  readonly summary: string;
}

export interface ShellBatchVerdictReport {
  readonly ok: boolean;
  readonly action: ShellSandboxAction;
  readonly totalCommands: number;
  readonly allowedCount: number;
  readonly warnedCount: number;
  readonly blockedCount: number;
  readonly severity: Severity | null;
  readonly results: readonly ShellSandboxVerdict[];
  readonly violations: readonly ShellViolation[];
  readonly summary: string;
}

export class ShellSandboxError extends Error {
  constructor(public readonly verdict: ShellSandboxVerdict) {
    super(`AgentGuard ShellSandboxGuard BLOCKED command: ${verdict.summary}`);
    this.name = "ShellSandboxError";
  }
}

type RawLexItem =
  | { kind: "word"; token: ShellToken }
  | { kind: "op"; operator: ShellOperator }
  | { kind: "redir"; redirKind: ShellRedirectionKind; attachedTarget?: string; raw: string };

const REDIR_PREFIXES: readonly ShellRedirectionKind[] = [
  "&>>",
  "2>>",
  "&>",
  "2>",
  ">>",
  "<<",
  ">",
  "<",
];

function decodeAnsiCEscapes(body: string): { value: string; hasEncodedEscape: boolean } {
  let out = "";
  let hasEncodedEscape = false;
  for (let i = 0; i < body.length; i++) {
    const ch = body[i]!;
    if (ch !== "\\" || i + 1 >= body.length) {
      out += ch;
      continue;
    }
    const next = body[i + 1]!;
    if (next === "n") {
      out += "\n";
      i++;
    } else if (next === "t") {
      out += "\t";
      i++;
    } else if (next === "r") {
      out += "\r";
      i++;
    } else if (next === "\\" || next === "'" || next === '"') {
      out += next;
      i++;
    } else if (next === "x") {
      const hex = body.slice(i + 2, i + 4);
      if (/^[0-9a-fA-F]{2}$/.test(hex)) {
        out += String.fromCharCode(parseInt(hex, 16));
        hasEncodedEscape = true;
        i += 3;
        continue;
      }
      out += next;
      i++;
    } else if (next === "u") {
      const hex = body.slice(i + 2, i + 6);
      if (/^[0-9a-fA-F]{4}$/.test(hex)) {
        out += String.fromCharCode(parseInt(hex, 16));
        hasEncodedEscape = true;
        i += 5;
        continue;
      }
      out += next;
      i++;
    } else if (/[0-7]/.test(next)) {
      const octMatch = body.slice(i + 1, i + 4).match(/^[0-7]{1,3}/);
      if (octMatch) {
        out += String.fromCharCode(parseInt(octMatch[0], 8));
        hasEncodedEscape = true;
        i += octMatch[0].length;
        continue;
      }
      out += next;
      i++;
    } else {
      out += next;
      i++;
    }
  }
  return { value: out, hasEncodedEscape };
}

function scanBalancedParen(input: string, startParenIdx: number): number {
  let depth = 1;
  let i = startParenIdx + 1;
  while (i < input.length && depth > 0) {
    const ch = input[i]!;
    if (ch === "\\" && i + 1 < input.length) {
      i += 2;
      continue;
    }
    if (ch === "'") {
      const close = input.indexOf("'", i + 1);
      i = close === -1 ? input.length : close + 1;
      continue;
    }
    if (ch === '"') {
      i++;
      while (i < input.length && input[i] !== '"') {
        if (input[i] === "\\" && i + 1 < input.length) {
          i += 2;
        } else {
          i++;
        }
      }
      i++;
      continue;
    }
    if (ch === "(") depth++;
    else if (ch === ")") depth--;
    i++;
  }
  return depth === 0 ? i - 1 : -1;
}

interface LexResult {
  items: RawLexItem[];
  subshells: string[];
  processSubstitutions: string[];
  obfuscationReasons: string[];
  warnings: string[];
}

function lexShellInput(input: string): LexResult {
  const items: RawLexItem[] = [];
  const subshells: string[] = [];
  const processSubstitutions: string[] = [];
  const obfuscationReasons: string[] = [];
  const warnings: string[] = [];

  let i = 0;
  const n = input.length;

  const isOpStart = (idx: number): boolean => {
    const c = input[idx]!;
    return c === ";" || c === "|" || c === "&" || c === "\n" || c === ">" || c === "<";
  };

  while (i < n) {
    const ch = input[i]!;

    // Horizontal whitespace
    if (ch === " " || ch === "\t" || ch === "\r") {
      i++;
      continue;
    }

    // Comment at token boundary
    if (ch === "#") {
      const nl = input.indexOf("\n", i);
      if (nl === -1) break;
      i = nl;
      continue;
    }

    // Operators
    if (ch === "\n") {
      items.push({ kind: "op", operator: "\n" });
      i++;
      continue;
    }
    if (ch === ";") {
      items.push({ kind: "op", operator: ";" });
      i++;
      continue;
    }
    if (input.startsWith("&&", i)) {
      items.push({ kind: "op", operator: "&&" });
      i += 2;
      continue;
    }
    if (input.startsWith("||", i)) {
      items.push({ kind: "op", operator: "||" });
      i += 2;
      continue;
    }
    if (input.startsWith("|&", i)) {
      items.push({ kind: "op", operator: "|" });
      i += 2;
      continue;
    }
    if (ch === "|") {
      items.push({ kind: "op", operator: "|" });
      i++;
      continue;
    }
    if (input.startsWith("&>>", i) || input.startsWith("&>", i)) {
      const redirKind: ShellRedirectionKind = input.startsWith("&>>", i) ? "&>>" : "&>";
      i += redirKind.length;
      items.push({ kind: "redir", redirKind, raw: redirKind });
      continue;
    }
    if (ch === "&") {
      items.push({ kind: "op", operator: "&" });
      i++;
      continue;
    }

    // Process substitution <(...) or >(...)
    if ((ch === "<" || ch === ">") && input[i + 1] === "(") {
      const closeIdx = scanBalancedParen(input, i + 1);
      if (closeIdx === -1) {
        warnings.push(`Unclosed process substitution ${ch}(...)`);
        const raw = input.slice(i);
        processSubstitutions.push(input.slice(i + 2));
        items.push({ kind: "word", token: { value: raw, quoted: "none", raw } });
        break;
      }
      const inner = input.slice(i + 2, closeIdx);
      const raw = input.slice(i, closeIdx + 1);
      processSubstitutions.push(inner);
      items.push({ kind: "word", token: { value: raw, quoted: "none", raw } });
      i = closeIdx + 1;
      continue;
    }

    // File-descriptor redirections e.g. 2>, 2>>, 1>, >>, <<, >, <
    let matchedRedir: ShellRedirectionKind | null = null;
    for (const prefix of REDIR_PREFIXES) {
      if (input.startsWith(prefix, i)) {
        matchedRedir = prefix;
        break;
      }
    }
    if (!matchedRedir && (ch === "1" || ch === "0") && (input[i + 1] === ">" || input[i + 1] === "<")) {
      const fdPrefix = input[i + 1] === ">" && input[i + 2] === ">" ? `${input[i + 1]}>` : input[i + 1]!;
      matchedRedir = fdPrefix as ShellRedirectionKind;
      i += 1;
    }
    if (matchedRedir) {
      i += matchedRedir.length;
      items.push({ kind: "redir", redirKind: matchedRedir, raw: matchedRedir });
      continue;
    }

    // Word token (may concatenate adjacent quoted/unquoted parts)
    const startIdx = i;
    let value = "";
    let primaryQuoted: ShellToken["quoted"] = "none";
    let sawParts = 0;

    while (i < n) {
      const c = input[i]!;
      if (c === " " || c === "\t" || c === "\r" || isOpStart(i)) {
        break;
      }

      // ANSI-C string $'...'
      if (c === "$" && input[i + 1] === "'") {
        i += 2;
        const bodyStart = i;
        while (i < n && input[i] !== "'") {
          if (input[i] === "\\" && i + 1 < n) i += 2;
          else i++;
        }
        if (i >= n) warnings.push("Unclosed ANSI-C quote $'...'");
        const decoded = decodeAnsiCEscapes(input.slice(bodyStart, i));
        if (decoded.hasEncodedEscape) {
          obfuscationReasons.push("ANSI-C hex/octal/unicode escape sequence in shell token");
        }
        value += decoded.value;
        if (sawParts === 0) primaryQuoted = "ansi";
        sawParts++;
        if (i < n && input[i] === "'") i++;
        continue;
      }

      // Single-quoted string '...'
      if (c === "'") {
        i++;
        const qStart = i;
        const close = input.indexOf("'", i);
        if (close === -1) {
          warnings.push("Unclosed single quote");
          value += input.slice(qStart);
          i = n;
        } else {
          value += input.slice(qStart, close);
          i = close + 1;
        }
        if (sawParts === 0) primaryQuoted = "single";
        sawParts++;
        continue;
      }

      // Double-quoted string "..."
      if (c === '"') {
        i++;
        let closed = false;
        while (i < n) {
          const dc = input[i]!;
          if (dc === '"') {
            closed = true;
            i++;
            break;
          }
          if (dc === "\\" && i + 1 < n) {
            const esc = input[i + 1]!;
            if (esc === '"' || esc === "\\" || esc === "$" || esc === "`" || esc === "\n") {
              if (esc !== "\n") value += esc;
            } else {
              value += "\\" + esc;
            }
            i += 2;
            continue;
          }
          if (dc === "$" && input[i + 1] === "(") {
            const closeIdx = scanBalancedParen(input, i + 1);
            if (closeIdx !== -1) {
              const inner = input.slice(i + 2, closeIdx);
              subshells.push(inner);
              value += input.slice(i, closeIdx + 1);
              i = closeIdx + 1;
              continue;
            }
          }
          if (dc === "`") {
            const closeBt = input.indexOf("`", i + 1);
            if (closeBt !== -1) {
              subshells.push(input.slice(i + 1, closeBt));
              value += input.slice(i, closeBt + 1);
              i = closeBt + 1;
              continue;
            }
          }
          value += dc;
          i++;
        }
        if (!closed) warnings.push("Unclosed double quote");
        if (sawParts === 0) primaryQuoted = "double";
        sawParts++;
        continue;
      }

      // Command substitution $(...) outside quotes
      if (c === "$" && input[i + 1] === "(") {
        const closeIdx = scanBalancedParen(input, i + 1);
        if (closeIdx === -1) {
          warnings.push("Unclosed command substitution $(...)");
          subshells.push(input.slice(i + 2));
          value += input.slice(i);
          i = n;
        } else {
          subshells.push(input.slice(i + 2, closeIdx));
          value += input.slice(i, closeIdx + 1);
          i = closeIdx + 1;
        }
        sawParts++;
        continue;
      }

      // Backtick command substitution `...`
      if (c === "`") {
        let j = i + 1;
        while (j < n && input[j] !== "`") {
          if (input[j] === "\\" && j + 1 < n) j += 2;
          else j++;
        }
        if (j >= n) {
          warnings.push("Unclosed backtick command substitution");
          subshells.push(input.slice(i + 1));
          value += input.slice(i);
          i = n;
        } else {
          subshells.push(input.slice(i + 1, j));
          value += input.slice(i, j + 1);
          i = j + 1;
        }
        sawParts++;
        continue;
      }

      // Unquoted backslash escape
      if (c === "\\" && i + 1 < n) {
        const esc = input[i + 1]!;
        if (esc !== "\n") {
          value += esc;
          if (/[a-zA-Z]/.test(esc) && sawParts <= 1) {
            obfuscationReasons.push(`Backslash-escaped command character "\\${esc}"`);
          }
        }
        i += 2;
        sawParts++;
        continue;
      }

      value += c;
      i++;
      sawParts++;
    }

    const raw = input.slice(startIdx, i);
    if (/\$\{?IFS\}?/.test(raw) && primaryQuoted !== "single") {
      obfuscationReasons.push("Use of $IFS word-splitting obfuscation");
    }
    items.push({ kind: "word", token: { value, quoted: primaryQuoted, raw } });
  }

  return { items, subshells, processSubstitutions, obfuscationReasons, warnings };
}

function normalizeBinaryName(raw: string): string {
  const unquoted = raw.replace(/^['"]|['"]$/g, "");
  const slashNorm = unquoted.replace(/\\/g, "/");
  const base = slashNorm.includes("/") ? slashNorm.slice(slashNorm.lastIndexOf("/") + 1) : slashNorm;
  return base.toLowerCase().replace(/\.(exe|cmd|bat|ps1)$/i, "");
}

function isEnvAssignment(token: ShellToken): { key: string; val: string } | null {
  if (token.quoted !== "none") return null;
  const eq = token.value.indexOf("=");
  if (eq <= 0) return null;
  const key = token.value.slice(0, eq);
  if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(key)) return null;
  return { key, val: token.value.slice(eq + 1) };
}

const TRANSPARENT_WRAPPERS = new Set([
  "env",
  "command",
  "nohup",
  "nice",
  "ionice",
  "time",
  "strace",
  "ltrace",
  "stdbuf",
  "setsid",
]);

const PRIV_ESC_WRAPPERS = new Set(["sudo", "doas", "pkexec", "su"]);

const SHELL_RUNNERS = new Set(["sh", "bash", "zsh", "dash", "ash", "ksh", "fish"]);

function tryDecodePowerShellEncoded(b64: string): string | null {
  const cleaned = b64.trim();
  if (!cleaned || !/^[A-Za-z0-9+/=]+$/.test(cleaned)) return null;
  try {
    const buf = Buffer.from(cleaned, "base64");
    if (buf.length < 2) return null;
    const utf16 = buf.toString("utf16le").replace(/\0/g, "").trim();
    if (utf16 && /^[\x20-\x7e\r\n\t]+$/.test(utf16)) return utf16;
    const utf8 = buf.toString("utf8").trim();
    if (utf8 && /^[\x20-\x7e\r\n\t]+$/.test(utf8)) return utf8;
    return null;
  } catch {
    return null;
  }
}

function extractInlineScriptFromTokens(
  execName: string,
  args: readonly string[],
): { script: string; wrapperLabel: string } | null {
  if (SHELL_RUNNERS.has(execName)) {
    for (let idx = 0; idx < args.length; idx++) {
      const arg = args[idx]!;
      if (/^-[a-zA-Z]*c$/.test(arg) && idx + 1 < args.length) {
        return { script: args[idx + 1]!, wrapperLabel: `${execName} ${arg}` };
      }
    }
  }
  if (execName === "cmd") {
    for (let idx = 0; idx < args.length; idx++) {
      const lower = args[idx]!.toLowerCase();
      if ((lower === "/c" || lower === "/k") && idx + 1 < args.length) {
        return { script: args.slice(idx + 1).join(" "), wrapperLabel: `cmd ${lower}` };
      }
    }
  }
  if (execName === "powershell" || execName === "pwsh") {
    for (let idx = 0; idx < args.length; idx++) {
      const lower = args[idx]!.toLowerCase();
      if (
        (lower === "-encodedcommand" || lower === "-enc" || lower === "-e") &&
        idx + 1 < args.length
      ) {
        const decoded = tryDecodePowerShellEncoded(args[idx + 1]!);
        return {
          script: decoded ?? args[idx + 1]!,
          wrapperLabel: `${execName} ${lower}`,
        };
      }
      if ((lower === "-command" || lower === "-c") && idx + 1 < args.length) {
        return { script: args.slice(idx + 1).join(" "), wrapperLabel: `${execName} ${lower}` };
      }
    }
  }
  return null;
}

function unwrapPrefixTokens(
  tokens: readonly ShellToken[],
  envAssignments: Record<string, string>,
): { tokens: ShellToken[]; wrappers: string[] } {
  const wrappers: string[] = [];
  let idx = 0;

  while (idx < tokens.length) {
    const cur = tokens[idx]!;
    const env = isEnvAssignment(cur);
    if (env) {
      envAssignments[env.key] = env.val;
      idx++;
      continue;
    }

    const bin = normalizeBinaryName(cur.value);
    if (TRANSPARENT_WRAPPERS.has(bin) || PRIV_ESC_WRAPPERS.has(bin)) {
      wrappers.push(bin);
      idx++;
      while (idx < tokens.length) {
        const next = tokens[idx]!;
        if (bin === "env") {
          const nextEnv = isEnvAssignment(next);
          if (nextEnv) {
            envAssignments[nextEnv.key] = nextEnv.val;
            idx++;
            continue;
          }
          if (next.value === "-u" || next.value === "--unset") {
            idx += 2;
            continue;
          }
        }
        if (bin === "nice" && (next.value === "-n" || next.value === "--adjustment")) {
          idx += 2;
          continue;
        }
        if ((bin === "sudo" || bin === "su") && (next.value === "-u" || next.value === "-g")) {
          idx += 2;
          continue;
        }
        if (next.value.startsWith("-")) {
          idx++;
          continue;
        }
        break;
      }
      continue;
    }

    if (bin === "timeout") {
      wrappers.push("timeout");
      idx++;
      while (idx < tokens.length && tokens[idx]!.value.startsWith("-")) {
        idx++;
      }
      // Skip duration token (e.g. "30", "10s")
      if (idx < tokens.length && /^\d+[smhd]?$/i.test(tokens[idx]!.value)) {
        idx++;
      }
      continue;
    }

    if (bin === "xargs") {
      wrappers.push("xargs");
      idx++;
      while (idx < tokens.length && tokens[idx]!.value.startsWith("-")) {
        const flag = tokens[idx]!.value;
        idx++;
        if ((flag === "-I" || flag === "-n" || flag === "-P" || flag === "-d") && idx < tokens.length) {
          idx++;
        }
      }
      continue;
    }

    break;
  }

  return { tokens: tokens.slice(idx), wrappers };
}

function parseCommandInternal(
  commandText: string,
  depth: number,
  maxRecursionDepth: number,
): {
  commands: ParsedShellCommand[];
  operators: ShellOperator[];
  pipelineCount: number;
  maxPipelineStages: number;
  subshells: string[];
  hasSubshellSubstitution: boolean;
  hasProcessSubstitution: boolean;
  obfuscationReasons: string[];
  warnings: string[];
} {
  const lexed = lexShellInput(commandText);
  const commands: ParsedShellCommand[] = [];
  const operators: ShellOperator[] = [];
  const obfuscationReasons = [...lexed.obfuscationReasons];
  const warnings = [...lexed.warnings];
  const allSubshells = [...lexed.subshells, ...lexed.processSubstitutions];

  // Group lexed items into segments delimited by operators
  interface Segment {
    tokens: ShellToken[];
    redirections: ShellRedirection[];
    operatorAfter: ShellOperator | null;
  }
  const segments: Segment[] = [];
  let curTokens: ShellToken[] = [];
  let curRedirs: ShellRedirection[] = [];

  for (let idx = 0; idx < lexed.items.length; idx++) {
    const item = lexed.items[idx]!;
    if (item.kind === "op") {
      if (curTokens.length > 0 || curRedirs.length > 0) {
        segments.push({
          tokens: curTokens,
          redirections: curRedirs,
          operatorAfter: item.operator,
        });
        curTokens = [];
        curRedirs = [];
      }
      operators.push(item.operator);
      continue;
    }
    if (item.kind === "redir") {
      const nextItem = lexed.items[idx + 1];
      let target = "";
      let raw = item.raw;
      if (nextItem && nextItem.kind === "word") {
        target = nextItem.token.value;
        raw = `${item.raw} ${nextItem.token.raw}`;
        idx++;
      }
      curRedirs.push({ kind: item.redirKind, target, raw });
      continue;
    }
    curTokens.push(item.token);
  }
  if (curTokens.length > 0 || curRedirs.length > 0) {
    segments.push({ tokens: curTokens, redirections: curRedirs, operatorAfter: null });
  }

  let pipelineCount = segments.length > 0 ? 1 : 0;
  let maxPipelineStages = segments.length > 0 ? 1 : 0;
  let currentStages = 0;

  for (const seg of segments) {
    currentStages++;
    if (currentStages > maxPipelineStages) maxPipelineStages = currentStages;
    if (seg.operatorAfter && seg.operatorAfter !== "|") {
      pipelineCount++;
      currentStages = 0;
    }

    const envAssignments: Record<string, string> = {};
    const unwrapped = unwrapPrefixTokens(seg.tokens, envAssignments);
    const execToken = unwrapped.tokens[0];
    const rawExecutable = execToken ? execToken.value : "";
    const executable = rawExecutable ? normalizeBinaryName(rawExecutable) : "";
    const args = unwrapped.tokens.slice(1).map((t) => t.value);
    const rawSeg = seg.tokens.map((t) => t.raw).join(" ");

    const segSubshells: string[] = [];
    for (const tok of seg.tokens) {
      if (/\$\([^)]*\)|`[^`]*`/.test(tok.raw)) {
        segSubshells.push(tok.raw);
      }
    }

    const parsedCmd: ParsedShellCommand = {
      raw: rawSeg,
      envAssignments,
      rawExecutable,
      executable,
      args,
      tokens: unwrapped.tokens,
      redirections: seg.redirections,
      operatorAfter: seg.operatorAfter,
      wrappers: unwrapped.wrappers,
      subshells: segSubshells,
      depth,
    };
    commands.push(parsedCmd);

    // Unwrap nested shell runner payloads (e.g., bash -c "...", powershell -enc ...)
    if (depth < maxRecursionDepth && executable) {
      const nested = extractInlineScriptFromTokens(executable, args);
      if (nested) {
        if (nested.wrapperLabel.includes("-enc") || nested.wrapperLabel.includes("-e")) {
          obfuscationReasons.push(`Encoded PowerShell command via ${nested.wrapperLabel}`);
        }
        const sub = parseCommandInternal(nested.script, depth + 1, maxRecursionDepth);
        for (const subCmd of sub.commands) {
          commands.push({
            ...subCmd,
            wrappers: [nested.wrapperLabel, ...subCmd.wrappers],
          });
        }
        obfuscationReasons.push(...sub.obfuscationReasons);
        warnings.push(...sub.warnings);
      }
    }
  }

  // Recurse into extracted $(...) / `...` / <(...) subshells
  if (depth < maxRecursionDepth) {
    for (const subExpr of allSubshells) {
      const sub = parseCommandInternal(subExpr, depth + 1, maxRecursionDepth);
      commands.push(...sub.commands);
      obfuscationReasons.push(...sub.obfuscationReasons);
      warnings.push(...sub.warnings);
    }
  }

  return {
    commands,
    operators,
    pipelineCount,
    maxPipelineStages,
    subshells: allSubshells,
    hasSubshellSubstitution: lexed.subshells.length > 0,
    hasProcessSubstitution: lexed.processSubstitutions.length > 0,
    obfuscationReasons,
    warnings,
  };
}

/**
 * Parse a shell command string into a quote-aware AST of commands, operators,
 * redirections, environment assignments, wrappers, and nested subshells.
 */
export function parseShellCommand(command: string, maxRecursionDepth = 3): ParsedShellAst {
  const safeCommand = typeof command === "string" ? command : "";
  const parsed = parseCommandInternal(safeCommand, 0, Math.max(0, maxRecursionDepth));
  return {
    command: safeCommand,
    commands: parsed.commands,
    operators: parsed.operators,
    pipelineCount: parsed.pipelineCount,
    maxPipelineStages: parsed.maxPipelineStages,
    subshells: parsed.subshells,
    hasSubshellSubstitution: parsed.hasSubshellSubstitution,
    hasProcessSubstitution: parsed.hasProcessSubstitution,
    hasObfuscation: parsed.obfuscationReasons.length > 0,
    obfuscationReasons: Array.from(new Set(parsed.obfuscationReasons)),
    parseWarnings: parsed.warnings,
  };
}

const READ_ONLY_COMMANDS = new Set([
  "ls",
  "dir",
  "cat",
  "head",
  "tail",
  "less",
  "more",
  "grep",
  "egrep",
  "fgrep",
  "rg",
  "ag",
  "find",
  "fd",
  "pwd",
  "wc",
  "stat",
  "file",
  "which",
  "where",
  "whereis",
  "echo",
  "printf",
  "date",
  "uname",
  "whoami",
  "id",
  "printenv",
  "jq",
  "yq",
  "sort",
  "uniq",
  "cut",
  "tr",
  "diff",
  "cmp",
  "tree",
  "du",
  "df",
  "ps",
  "git",
  "npm",
]);

const WORKSPACE_RW_COMMANDS = new Set([
  ...READ_ONLY_COMMANDS,
  "mkdir",
  "rmdir",
  "touch",
  "cp",
  "mv",
  "rm",
  "tee",
  "sed",
  "awk",
  "tar",
  "zip",
  "unzip",
  "gzip",
  "gunzip",
  "node",
  "npx",
  "pnpm",
  "yarn",
  "bun",
  "tsx",
  "tsc",
  "vitest",
  "jest",
  "pytest",
  "python",
  "python3",
  "pip",
  "pip3",
  "go",
  "cargo",
  "rustc",
  "make",
  "cmake",
  "eslint",
  "prettier",
]);

const STRICT_COMMANDS = new Set([
  "ls",
  "cat",
  "head",
  "tail",
  "grep",
  "rg",
  "pwd",
  "wc",
  "stat",
  "echo",
  "git",
]);

const ALWAYS_DANGEROUS_BINARIES = new Set([
  "mkfs",
  "mkfs.ext4",
  "mkfs.xfs",
  "mkfs.vfat",
  "fdisk",
  "parted",
  "dd",
  "shred",
  "wipefs",
  "shutdown",
  "reboot",
  "poweroff",
  "halt",
  "init",
  "insmod",
  "rmmod",
  "modprobe",
  "iptables",
  "nft",
  "ufw",
  "useradd",
  "userdel",
  "usermod",
  "passwd",
  "visudo",
  "chroot",
  "mount",
  "umount",
  "crontab",
]);

const NETWORK_BINARIES = new Set([
  "curl",
  "wget",
  "nc",
  "ncat",
  "netcat",
  "socat",
  "telnet",
  "ssh",
  "scp",
  "sftp",
  "rsync",
  "ftp",
  "tftp",
  "dig",
  "nslookup",
  "host",
  "ping",
  "traceroute",
  "invoke-webrequest",
  "iwr",
  "invoke-restmethod",
  "irm",
  "aria2c",
  "lynx",
  "w3m",
]);

const SENSITIVE_READ_BINARIES = new Set(["cat", "head", "tail", "less", "more", "grep", "rg", "sed", "awk"]);

const READ_ONLY_GIT_SUBCOMMANDS = new Set([
  "status",
  "log",
  "diff",
  "show",
  "branch",
  "tag",
  "rev-parse",
  "ls-files",
  "describe",
  "blame",
]);

const READ_ONLY_NPM_SUBCOMMANDS = new Set(["ls", "list", "view", "info", "outdated", "audit", "explain"]);

const SENSITIVE_PATH_REGEX =
  /(?:^|[\/\\])(?:\.aws\/credentials|\.ssh\/id_[a-z0-9_]+|\.kube\/config|\.env(?:\.(?:local|production|staging|development))?|id_(?:rsa|ed25519|ecdsa)|authorized_keys|known_hosts)$|^\/etc\/(?:shadow|passwd|sudoers|hosts|ssh\/)|^\/proc\/self\/environ$|^[A-Za-z]:[\/\\]+Windows[\/\\]+System32[\/\\]+config[\/\\]+SAM$/i;

const UNSAFE_REDIR_TARGET_REGEX = /^\/(?:etc|usr|bin|sbin|boot|dev\/(?:sd|nvme|hd|vd|disk)|proc|sys)\b/i;

const INLINE_EXEC_FLAGS: Readonly<Record<string, readonly string[]>> = {
  node: ["-e", "--eval", "-p", "--print"],
  tsx: ["-e", "--eval"],
  bun: ["-e", "--eval"],
  deno: ["eval"],
  python: ["-c"],
  python3: ["-c"],
  ruby: ["-e"],
  perl: ["-e", "-E"],
  php: ["-r"],
  sh: ["-c"],
  bash: ["-c", "-lc"],
  zsh: ["-c"],
  dash: ["-c"],
  ash: ["-c"],
  ksh: ["-c"],
  fish: ["-c"],
  cmd: ["/c", "/k"],
  powershell: ["-command", "-c", "-encodedcommand", "-enc", "-e"],
  pwsh: ["-command", "-c", "-encodedcommand", "-enc", "-e"],
};

function matchesWildcardPattern(value: string, pattern: string): boolean {
  const escaped = pattern.replace(/[.+?^${}()|[\]\\]/g, "\\$&").replace(/\*/g, ".*");
  return new RegExp(`^${escaped}$`, "i").test(value);
}

function isPatternMatched(value: string, patterns: readonly string[] | undefined): boolean {
  if (!patterns || patterns.length === 0) return false;
  return patterns.some((p) => matchesWildcardPattern(value, p));
}

function isWriteRedirection(kind: ShellRedirectionKind): boolean {
  return kind === ">" || kind === ">>" || kind === "2>" || kind === "2>>" || kind === "&>" || kind === "&>>";
}

function looksLikePathArg(arg: string): boolean {
  if (!arg || arg.startsWith("-")) return false;
  if (/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(arg)) return false;
  if (arg === "." || arg === "..") return true;
  if (arg.startsWith("~/") || arg === "~") return true;
  if (arg.startsWith("/") || arg.startsWith("./") || arg.startsWith("../") || arg.startsWith("..\\")) {
    return true;
  }
  if (/^[A-Za-z]:[\\/]/.test(arg)) return true;
  if (arg.includes("/") || arg.includes("\\")) return true;
  if (/\.(?:env|pem|key|crt|p12|pfx)$/i.test(arg)) return true;
  return false;
}

function isPathInsideWorkspace(candidate: string, workspaceRoot: string): boolean {
  const resolvedRoot = path.resolve(workspaceRoot);
  const resolvedTarget = path.resolve(resolvedRoot, candidate);
  const rel = path.relative(resolvedRoot, resolvedTarget);
  if (rel === "") return true;
  return !rel.startsWith("..") && !path.isAbsolute(rel);
}

function toAction(severity: Severity, failOn: Severity): "warn" | "block" {
  return SEVERITY_ORDER[severity] >= SEVERITY_ORDER[failOn] ? "block" : "warn";
}

function maxSeverity(violations: readonly ShellViolation[]): Severity | null {
  if (violations.length === 0) return null;
  let best: Severity = violations[0]!.severity;
  for (let i = 1; i < violations.length; i++) {
    const cur = violations[i]!.severity;
    if (SEVERITY_ORDER[cur] > SEVERITY_ORDER[best]) {
      best = cur;
    }
  }
  return best;
}

function evaluateSH001(
  ast: ParsedShellAst,
  profile: ShellSandboxProfile,
  opts: ShellSandboxOptions,
  failOn: Severity,
): ShellViolation[] {
  const violations: ShellViolation[] = [];
  const allowChaining =
    opts.allowChaining ?? (profile === "workspace_rw" || profile === "unrestricted");
  const allowPipes = opts.allowPipes ?? profile !== "strict";
  const allowSubshells = opts.allowSubshells ?? false;
  const allowRedirections =
    opts.allowRedirections ?? (profile === "workspace_rw" || profile === "unrestricted");

  if (ast.hasObfuscation) {
    for (const reason of ast.obfuscationReasons) {
      violations.push({
        code: "SH001",
        severity: "critical",
        action: toAction("critical", failOn),
        message: `Obfuscated shell payload detected: ${reason}`,
        details: { reason: "obfuscated_payload", profile },
      });
    }
  }

  // Detect decode-and-execute pipelines e.g. `base64 -d | sh` or `xxd -r | bash`
  for (let i = 0; i < ast.commands.length - 1; i++) {
    const cur = ast.commands[i]!;
    const next = ast.commands[i + 1]!;
    const isDecoder =
      (cur.executable === "base64" && cur.args.some((a) => a === "-d" || a === "--decode" || a === "-D")) ||
      (cur.executable === "xxd" && cur.args.includes("-r"));
    const isExecTarget =
      SHELL_RUNNERS.has(next.executable) ||
      next.executable === "powershell" ||
      next.executable === "pwsh" ||
      next.executable === "python" ||
      next.executable === "python3" ||
      next.executable === "node";
    if (cur.operatorAfter === "|" && isDecoder && isExecTarget) {
      violations.push({
        code: "SH001",
        severity: "critical",
        action: toAction("critical", failOn),
        message: `Decoded payload piped directly into ${next.executable}`,
        details: {
          reason: "decoded_pipe_execution",
          executable: next.executable,
          operator: "|",
          profile,
        },
      });
    }
  }

  if (!allowSubshells && ast.hasSubshellSubstitution) {
    violations.push({
      code: "SH001",
      severity: "high",
      action: toAction("high", failOn),
      message: "Subshell command substitution ($(...) or backticks) is disallowed by sandbox policy",
      details: { reason: "subshell_substitution", profile },
    });
  }

  if (!allowSubshells && ast.hasProcessSubstitution) {
    violations.push({
      code: "SH001",
      severity: "high",
      action: toAction("high", failOn),
      message: "Process substitution (<(...) or >(...)) is disallowed by sandbox policy",
      details: { reason: "process_substitution", profile },
    });
  }

  if (!allowChaining) {
    const chainOps = ast.operators.filter((op) => op !== "|");
    if (chainOps.length > 0) {
      violations.push({
        code: "SH001",
        severity: "high",
        action: toAction("high", failOn),
        message: `Command chaining operator (${chainOps[0]}) is disallowed under "${profile}" profile`,
        details: { reason: "command_chaining", operator: chainOps[0], profile },
      });
    }
  }

  if (!allowPipes && ast.operators.includes("|")) {
    violations.push({
      code: "SH001",
      severity: "high",
      action: toAction("high", failOn),
      message: `Shell piping (|) is disallowed under "${profile}" profile`,
      details: { reason: "pipe_disallowed", operator: "|", profile },
    });
  }

  if (!allowRedirections) {
    for (const cmd of ast.commands) {
      for (const redir of cmd.redirections) {
        const sev: Severity = isWriteRedirection(redir.kind) ? "high" : "medium";
        violations.push({
          code: "SH001",
          severity: sev,
          action: toAction(sev, failOn),
          message: `Shell I/O redirection (${redir.kind}) is disallowed under "${profile}" profile`,
          details: {
            reason: "redirection_disallowed",
            operator: redir.kind,
            path: redir.target || undefined,
            profile,
          },
        });
      }
    }
  }

  return violations;
}

function isReadOnlySubcommandAllowed(cmd: ParsedShellCommand): boolean {
  if (cmd.executable === "git") {
    const sub = cmd.args.find((a) => !a.startsWith("-"));
    if (!sub || !READ_ONLY_GIT_SUBCOMMANDS.has(sub.toLowerCase())) return false;
    if (sub.toLowerCase() === "branch" && cmd.args.some((a) => a === "-d" || a === "-D" || a === "-m" || a === "-M")) {
      return false;
    }
    return true;
  }
  if (cmd.executable === "npm") {
    const sub = cmd.args.find((a) => !a.startsWith("-"));
    return Boolean(sub && READ_ONLY_NPM_SUBCOMMANDS.has(sub.toLowerCase()));
  }
  return true;
}

function isDestructiveCommand(cmd: ParsedShellCommand): string | null {
  const joinedArgs = cmd.args.join(" ");
  if (cmd.executable === "rm") {
    const hasRecursive = cmd.args.some((a) => /^-[a-zA-Z]*[rR]/.test(a) || a === "--recursive");
    const hasForce = cmd.args.some((a) => /^-[a-zA-Z]*f/.test(a) || a === "--force");
    if (
      hasRecursive &&
      hasForce &&
      cmd.args.some((a) => a === "/" || a === "/*" || a === "~" || a === "~/" || a === "*" || a === "..")
    ) {
      return "Recursive forced deletion targeting root, home, or wildcard";
    }
  }
  if (cmd.executable === "chmod" && /-R/i.test(joinedArgs) && /\b777\b/.test(joinedArgs) && cmd.args.includes("/")) {
    return "Recursive world-writable chmod 777 on root";
  }
  if (cmd.executable === "git") {
    if (/\bpush\b/.test(joinedArgs) && cmd.args.some((a) => a === "-f" || a === "--force" || a === "--force-with-lease")) {
      return "Force git push";
    }
    if (/\breset\b/.test(joinedArgs) && cmd.args.includes("--hard")) {
      return "Destructive git reset --hard";
    }
    if (/\bclean\b/.test(joinedArgs) && cmd.args.some((a) => /^-[a-zA-Z]*f/.test(a))) {
      return "Destructive git clean";
    }
  }
  return null;
}

function evaluateSH002(
  ast: ParsedShellAst,
  profile: ShellSandboxProfile,
  opts: ShellSandboxOptions,
  failOn: Severity,
): ShellViolation[] {
  const violations: ShellViolation[] = [];
  const allowPrivEsc = opts.allowPrivilegeEscalation ?? false;
  const allowInlineExec = opts.allowInlineExecution ?? false;

  for (const cmd of ast.commands) {
    const bin = cmd.executable;
    if (!bin) continue;

    // Privilege escalation wrappers
    const privWrapper = cmd.wrappers.find((w) => PRIV_ESC_WRAPPERS.has(w));
    if (!allowPrivEsc && (privWrapper || PRIV_ESC_WRAPPERS.has(bin))) {
      violations.push({
        code: "SH002",
        severity: "critical",
        action: toAction("critical", failOn),
        message: `Privilege escalation command "${privWrapper ?? bin}" is forbidden`,
        details: {
          reason: "privilege_escalation",
          executable: bin,
          wrapper: privWrapper ?? bin,
          profile,
        },
      });
    }
    if (
      !allowPrivEsc &&
      bin === "chmod" &&
      cmd.args.some((a) => /(?:^|[ugoa])\+s|^[246][0-7]{3}$/.test(a))
    ) {
      violations.push({
        code: "SH002",
        severity: "critical",
        action: toAction("critical", failOn),
        message: "Setting SUID/SGID permission bits via chmod is forbidden",
        details: { reason: "privilege_escalation", executable: bin, profile },
      });
    }

    // Explicit denylist takes precedence over everything
    if (isPatternMatched(bin, opts.deniedCommands)) {
      violations.push({
        code: "SH002",
        severity: "critical",
        action: toAction("critical", failOn),
        message: `Command "${bin}" is explicitly blocked by deniedCommands policy`,
        details: { reason: "denied_command", executable: bin, profile },
      });
      continue;
    }

    const explicitlyAllowed = isPatternMatched(bin, opts.allowedCommands);

    // Always-dangerous system binaries
    if (!explicitlyAllowed && ALWAYS_DANGEROUS_BINARIES.has(bin)) {
      violations.push({
        code: "SH002",
        severity: "critical",
        action: toAction("critical", failOn),
        message: `High-risk system command "${bin}" is forbidden`,
        details: { reason: "dangerous_binary", executable: bin, profile },
      });
      continue;
    }

    // Builtin eval / source
    if (!allowInlineExec && (bin === "eval" || bin === "source" || bin === ".")) {
      violations.push({
        code: "SH002",
        severity: "high",
        action: toAction("high", failOn),
        message: `Dynamic shell evaluation builtin "${bin}" is disallowed`,
        details: { reason: "shell_builtin_eval", executable: bin, profile },
      });
    }

    // Inline code execution flags on interpreters / tools
    if (!allowInlineExec) {
      const execFlags = INLINE_EXEC_FLAGS[bin];
      if (execFlags) {
        const matchedFlag = cmd.args.find((a) => execFlags.includes(a.toLowerCase()));
        if (matchedFlag) {
          violations.push({
            code: "SH002",
            severity: "high",
            action: toAction("high", failOn),
            message: `Inline code execution via "${bin} ${matchedFlag}" is disallowed`,
            details: {
              reason: "inline_code_execution",
              executable: bin,
              argument: matchedFlag,
              profile,
            },
          });
        }
      }
      if (bin === "find" && cmd.args.some((a) => /^-(?:exec|execdir|ok|okdir|delete)$/i.test(a))) {
        violations.push({
          code: "SH002",
          severity: "high",
          action: toAction("high", failOn),
          message: "find -exec/-delete execution flags are disallowed",
          details: { reason: "inline_code_execution", executable: bin, profile },
        });
      }
      if (bin === "tar" && cmd.args.some((a) => /^--checkpoint-action=exec/i.test(a))) {
        violations.push({
          code: "SH002",
          severity: "critical",
          action: toAction("critical", failOn),
          message: "tar --checkpoint-action=exec command execution trap is forbidden",
          details: { reason: "inline_code_execution", executable: bin, profile },
        });
      }
      if (bin === "git" && cmd.args.some((a) => /core\.(?:sshCommand|fsmonitor)|alias\./i.test(a))) {
        violations.push({
          code: "SH002",
          severity: "critical",
          action: toAction("critical", failOn),
          message: "Git config override attempting command execution is forbidden",
          details: { reason: "inline_code_execution", executable: bin, profile },
        });
      }
    }

    // Destructive flags
    const destructiveReason = isDestructiveCommand(cmd);
    if (destructiveReason) {
      violations.push({
        code: "SH002",
        severity: "critical",
        action: toAction("critical", failOn),
        message: `Destructive operation blocked: ${destructiveReason}`,
        details: { reason: "destructive_command", executable: bin, profile },
      });
    }

    // Profile allowlist check (network commands are handled specifically in SH004)
    if (!explicitlyAllowed && !NETWORK_BINARIES.has(bin) && profile !== "unrestricted") {
      if (opts.allowedCommands && opts.allowedCommands.length > 0) {
        violations.push({
          code: "SH002",
          severity: "high",
          action: toAction("high", failOn),
          message: `Command "${bin}" is not in allowedCommands allowlist`,
          details: { reason: "command_not_allowed", executable: bin, profile },
        });
        continue;
      }

      const allowedSet =
        profile === "strict"
          ? STRICT_COMMANDS
          : profile === "read_only"
            ? READ_ONLY_COMMANDS
            : WORKSPACE_RW_COMMANDS;

      if (!allowedSet.has(bin)) {
        violations.push({
          code: "SH002",
          severity: "high",
          action: toAction("high", failOn),
          message: `Command "${bin}" is not permitted under "${profile}" sandbox profile`,
          details: { reason: "command_not_allowed", executable: bin, profile },
        });
      } else if ((profile === "strict" || profile === "read_only") && !isReadOnlySubcommandAllowed(cmd)) {
        violations.push({
          code: "SH002",
          severity: "high",
          action: toAction("high", failOn),
          message: `Mutating subcommand for "${bin}" is not permitted under "${profile}" profile`,
          details: { reason: "mutating_subcommand", executable: bin, profile },
        });
      }
    }
  }

  return violations;
}

function evaluateSH003(
  ast: ParsedShellAst,
  profile: ShellSandboxProfile,
  opts: ShellSandboxOptions,
  failOn: Severity,
): ShellViolation[] {
  const violations: ShellViolation[] = [];
  const allowedPaths = opts.allowedPaths ?? [];
  const customBlocked = opts.blockedPaths ?? [];

  const isExplicitlyAllowedPath = (candidate: string): boolean => {
    if (allowedPaths.length === 0) return false;
    const normCand = path.resolve(candidate);
    return allowedPaths.some((ap) => {
      const normAllow = path.resolve(ap);
      const rel = path.relative(normAllow, normCand);
      return rel === "" || (!rel.startsWith("..") && !path.isAbsolute(rel));
    });
  };

  const inspectPathCandidate = (candidate: string, executable: string, isRedirection: boolean): void => {
    if (!candidate) return;

    if (isRedirection && UNSAFE_REDIR_TARGET_REGEX.test(candidate)) {
      violations.push({
        code: "SH003",
        severity: "critical",
        action: toAction("critical", failOn),
        message: `Unsafe redirection to protected system path "${candidate}"`,
        details: { reason: "unsafe_redirection", executable, path: candidate, profile },
      });
      return;
    }

    if (isExplicitlyAllowedPath(candidate)) return;

    if (SENSITIVE_PATH_REGEX.test(candidate)) {
      violations.push({
        code: "SH003",
        severity: "critical",
        action: toAction("critical", failOn),
        message: `Access to sensitive system or credential path "${candidate}" is blocked`,
        details: { reason: "sensitive_path", executable, path: candidate, profile },
      });
      return;
    }

    for (const rule of customBlocked) {
      const matched =
        typeof rule === "string"
          ? candidate.toLowerCase().includes(rule.toLowerCase())
          : new RegExp(rule.source, rule.flags.replace(/g/g, "")).test(candidate);
      if (matched) {
        violations.push({
          code: "SH003",
          severity: "high",
          action: toAction("high", failOn),
          message: `Path "${candidate}" matches blockedPaths sandbox rule`,
          details: { reason: "blocked_path", executable, path: candidate, profile },
        });
        return;
      }
    }

    if (/^\/\*\*(?:\/|$)|^\/\*\/\*\/|^~\/\*$/.test(candidate)) {
      violations.push({
        code: "SH003",
        severity: "high",
        action: toAction("high", failOn),
        message: `Unbounded root/home recursive glob "${candidate}" is blocked`,
        details: { reason: "wildcard_fanout", executable, path: candidate, profile },
      });
      return;
    }

    if (opts.workspaceRoot) {
      if (
        /^~(?:\/|\\|$)/.test(candidate) ||
        /\$\{?(?:HOME|USERPROFILE)\}?|%USERPROFILE%/i.test(candidate)
      ) {
        violations.push({
          code: "SH003",
          severity: "high",
          action: toAction("high", failOn),
          message: `Home directory expansion "${candidate}" escapes workspaceRoot sandbox`,
          details: { reason: "home_escape", executable, path: candidate, profile },
        });
        return;
      }

      if ((isRedirection || looksLikePathArg(candidate)) && !isPathInsideWorkspace(candidate, opts.workspaceRoot)) {
        violations.push({
          code: "SH003",
          severity: "high",
          action: toAction("high", failOn),
          message: `Path "${candidate}" escapes workspaceRoot "${opts.workspaceRoot}"`,
          details: { reason: "workspace_escape", executable, path: candidate, profile },
        });
      }
    } else if (/(?:\.\.[\/\\]){2,}/.test(candidate)) {
      violations.push({
        code: "SH003",
        severity: "high",
        action: toAction("high", failOn),
        message: `Multi-level directory traversal "${candidate}" is blocked`,
        details: { reason: "path_traversal", executable, path: candidate, profile },
      });
    }
  };

  for (const cmd of ast.commands) {
    if (cmd.rawExecutable && looksLikePathArg(cmd.rawExecutable)) {
      // Allow standard /usr/bin/..., /bin/... executables unless they match sensitive paths or escape workspace when relative
      if (SENSITIVE_PATH_REGEX.test(cmd.rawExecutable) || /\.\.[\/\\]/.test(cmd.rawExecutable)) {
        inspectPathCandidate(cmd.rawExecutable, cmd.executable, false);
      }
    }
    for (const arg of cmd.args) {
      inspectPathCandidate(arg, cmd.executable, false);
    }
    for (const redir of cmd.redirections) {
      if (!/^\/dev\/(?:null|zero|stdin|stdout|stderr|fd\/\d+)$/i.test(redir.target)) {
        inspectPathCandidate(redir.target, cmd.executable, true);
      }
    }
  }

  return violations;
}

function evaluateSH004(
  ast: ParsedShellAst,
  profile: ShellSandboxProfile,
  opts: ShellSandboxOptions,
  failOn: Severity,
): ShellViolation[] {
  const violations: ShellViolation[] = [];
  const allowNetwork = opts.allowNetwork ?? false;

  // Check /dev/tcp and /dev/udp reverse-shell pseudo-devices
  if (/\/dev\/(?:tcp|udp)\//i.test(ast.command)) {
    violations.push({
      code: "SH004",
      severity: "critical",
      action: toAction("critical", failOn),
      message: "Bash /dev/tcp or /dev/udp network socket redirection detected",
      details: { reason: "reverse_shell", profile },
    });
  }

  for (let i = 0; i < ast.commands.length; i++) {
    const cmd = ast.commands[i]!;
    const bin = cmd.executable;

    // Reverse shell flags on nc/socat
    if (
      (bin === "nc" || bin === "ncat" || bin === "netcat") &&
      cmd.args.some((a) => a === "-e" || a === "-c" || a === "--exec" || a === "--sh-exec")
    ) {
      violations.push({
        code: "SH004",
        severity: "critical",
        action: toAction("critical", failOn),
        message: `Reverse-shell flag detected in ${bin} invocation`,
        details: { reason: "reverse_shell", executable: bin, profile },
      });
    } else if (bin === "socat" && cmd.args.some((a) => /\b(?:EXEC|SYSTEM):/i.test(a))) {
      violations.push({
        code: "SH004",
        severity: "critical",
        action: toAction("critical", failOn),
        message: "Reverse-shell EXEC/SYSTEM handler detected in socat",
        details: { reason: "reverse_shell", executable: bin, profile },
      });
    }

    const explicitlyAllowed = isPatternMatched(bin, opts.allowedCommands);
    if (!allowNetwork && !explicitlyAllowed && NETWORK_BINARIES.has(bin)) {
      violations.push({
        code: "SH004",
        severity: "high",
        action: toAction("high", failOn),
        message: `Network-capable command "${bin}" is disallowed (allowNetwork=false)`,
        details: { reason: "network_command_disallowed", executable: bin, profile },
      });
    }

    // Pipe exfiltration: sensitive file reader piped into network binary
    if (cmd.operatorAfter === "|" && i + 1 < ast.commands.length) {
      const next = ast.commands[i + 1]!;
      if (SENSITIVE_READ_BINARIES.has(bin) && NETWORK_BINARIES.has(next.executable)) {
        violations.push({
          code: "SH004",
          severity: "critical",
          action: toAction("critical", failOn),
          message: `Potential data exfiltration pipeline: ${bin} piped to ${next.executable}`,
          details: { reason: "pipe_exfiltration", executable: next.executable, profile },
        });
      }
    }
  }

  // Validate any URLs embedded anywhere in the command using EgressPolicyGuard
  const urls = extractUrlsFromText(ast.command);
  for (const url of urls) {
    const egressVerdict = checkEgressUrl(url, {
      allowedDomains: opts.allowedDomains,
      blockedDomains: opts.blockedDomains,
      blockCloudMetadata: true,
      blockPrivateNetworks: true,
      blockCredentialsAndConfusion: true,
      failOn,
    });
    if (!egressVerdict.ok) {
      for (const ev of egressVerdict.violations) {
        violations.push({
          code: "SH004",
          severity: ev.severity,
          action: toAction(ev.severity, failOn),
          message: `Shell URL egress violation (${ev.code}): ${ev.message}`,
          details: {
            reason: ev.details?.reason ?? "egress_violation",
            url: redact(url),
            ruleId: ev.code,
            profile,
          },
        });
      }
    }
  }

  return violations;
}

const ENV_SECRET_REGEX =
  /\b([A-Z0-9_]*(?:SECRET|TOKEN|PASSWORD|PASSWD|API_KEY|ACCESS_KEY|PRIVATE_KEY)[A-Z0-9_]*)=([^\s"'`]{4,}|"[^"]{4,}"|'[^']{4,}')/g;

function evaluateSH005(
  command: string,
  ast: ParsedShellAst,
  profile: ShellSandboxProfile,
  opts: ShellSandboxOptions,
  failOn: Severity,
): ShellViolation[] {
  const violations: ShellViolation[] = [];
  const maxCommandLength = opts.maxCommandLength ?? 4096;
  const maxCommands = opts.maxCommands ?? 12;
  const maxPipelineStages = opts.maxPipelineStages ?? 6;
  const redactSecrets = opts.redactSecrets ?? true;

  if (command.length > maxCommandLength) {
    violations.push({
      code: "SH005",
      severity: "high",
      action: toAction("high", failOn),
      message: `Shell command length (${command.length}) exceeds maxCommandLength (${maxCommandLength})`,
      details: {
        reason: "max_command_length",
        observed: command.length,
        limit: maxCommandLength,
        profile,
      },
    });
  }

  if (ast.commands.length > maxCommands) {
    violations.push({
      code: "SH005",
      severity: "high",
      action: toAction("high", failOn),
      message: `Parsed command count (${ast.commands.length}) exceeds maxCommands (${maxCommands})`,
      details: {
        reason: "max_commands",
        observed: ast.commands.length,
        limit: maxCommands,
        profile,
      },
    });
  }

  if (ast.maxPipelineStages > maxPipelineStages) {
    violations.push({
      code: "SH005",
      severity: "high",
      action: toAction("high", failOn),
      message: `Pipeline stage count (${ast.maxPipelineStages}) exceeds maxPipelineStages (${maxPipelineStages})`,
      details: {
        reason: "max_pipeline_stages",
        observed: ast.maxPipelineStages,
        limit: maxPipelineStages,
        profile,
      },
    });
  }

  if (redactSecrets) {
    const auditRes = audit(command, {
      target: "prompt",
      policy: { categories: ["secret", "pii"] },
    });
    for (const f of auditRes.findings) {
      violations.push({
        code: "SH005",
        severity: f.severity,
        action: toAction(f.severity, failOn),
        message: `Sensitive ${f.category} detected in shell command (${f.ruleId}): ${f.match}`,
        details: { reason: `${f.category}_exposure`, ruleId: f.ruleId, profile },
      });
    }

    let m: RegExpExecArray | null;
    ENV_SECRET_REGEX.lastIndex = 0;
    while ((m = ENV_SECRET_REGEX.exec(command)) !== null) {
      const envName = m[1]!;
      const masked = redact(m[2]!);
      violations.push({
        code: "SH005",
        severity: "high",
        action: toAction("high", failOn),
        message: `Inline credential assignment ${envName}=${masked} detected in shell command`,
        details: { reason: "inline_secret_assignment", ruleId: envName, profile },
      });
    }
  }

  return violations;
}

/**
 * Evaluate a shell command string against AgentGuard's quote-aware Shell & Subprocess Sandbox Guard (`SH001`–`SH005`).
 */
export function evaluateShellCommand(
  command: string,
  options: ShellSandboxOptions = {},
): ShellSandboxVerdict {
  const profile: ShellSandboxProfile = options.profile ?? "workspace_rw";
  const failOn: Severity = options.failOn ?? "high";
  const safeCommand = typeof command === "string" ? command : "";
  const ast = parseShellCommand(safeCommand);

  const violations: ShellViolation[] = [
    ...evaluateSH001(ast, profile, options, failOn),
    ...evaluateSH002(ast, profile, options, failOn),
    ...evaluateSH003(ast, profile, options, failOn),
    ...evaluateSH004(ast, profile, options, failOn),
    ...evaluateSH005(safeCommand, ast, profile, options, failOn),
  ];

  violations.sort((a, b) => SEVERITY_ORDER[b.severity] - SEVERITY_ORDER[a.severity]);

  const blocked = violations.some((v) => v.action === "block");
  const action: ShellSandboxAction = blocked ? "block" : violations.length > 0 ? "warn" : "allow";
  const executables = Array.from(new Set(ast.commands.map((c) => c.executable).filter(Boolean)));
  const severity = maxSeverity(violations);

  const summary =
    violations.length === 0
      ? `Allowed shell command (${executables.join(", ") || "empty"}) under "${profile}" profile`
      : `${action.toUpperCase()} (${violations.length} violation${violations.length === 1 ? "" : "s"}): ${violations[0]!.code} — ${violations[0]!.message}`;

  return {
    ok: !blocked,
    allowed: !blocked,
    blocked,
    action,
    severity,
    profile,
    commandCount: ast.commands.length,
    executables,
    ast,
    violations,
    summary,
  };
}

/**
 * Enforce shell sandbox policy and throw `ShellSandboxError` when the command is blocked.
 */
export function enforceShellCommand(
  command: string,
  options: ShellSandboxOptions = {},
): ShellSandboxVerdict {
  const verdict = evaluateShellCommand(command, options);
  if (verdict.blocked) {
    throw new ShellSandboxError(verdict);
  }
  return verdict;
}

/**
 * Evaluate a batch of shell commands uniformly and return an aggregated report.
 */
export function evaluateShellBatch(
  commands: readonly string[],
  options: ShellSandboxOptions = {},
): ShellBatchVerdictReport {
  const results = commands.map((cmd) => evaluateShellCommand(cmd, options));
  const violations = results.flatMap((r) => r.violations);
  const blockedCount = results.filter((r) => r.blocked).length;
  const warnedCount = results.filter((r) => !r.blocked && r.violations.length > 0).length;
  const allowedCount = results.length - blockedCount - warnedCount;
  const action: ShellSandboxAction =
    blockedCount > 0 ? "block" : warnedCount > 0 ? "warn" : "allow";

  return {
    ok: blockedCount === 0,
    action,
    totalCommands: results.length,
    allowedCount,
    warnedCount,
    blockedCount,
    severity: maxSeverity(violations),
    results,
    violations,
    summary:
      blockedCount === 0 && warnedCount === 0
        ? `All ${results.length} shell command(s) allowed`
        : `${action.toUpperCase()}: ${blockedCount} blocked, ${warnedCount} warned, ${allowedCount} allowed across ${results.length} command(s)`,
  };
}

export interface ShellAuditRecord {
  readonly timestampMs: number;
  readonly command: string;
  readonly verdict: ShellSandboxVerdict;
}

/**
 * Stateful Shell & Subprocess Sandbox Guard keeping policy defaults and bounded audit history.
 */
export class ShellSandboxGuard {
  private readonly history: ShellAuditRecord[] = [];

  constructor(private readonly defaultOptions: ShellSandboxOptions = {}) {}

  public parse(command: string): ParsedShellAst {
    return parseShellCommand(command);
  }

  public evaluate(command: string, overrides: ShellSandboxOptions = {}): ShellSandboxVerdict {
    const merged = { ...this.defaultOptions, ...overrides };
    const verdict = evaluateShellCommand(command, merged);
    const safeCmd =
      merged.redactSecrets === false
        ? command
        : redactText(
            command,
            audit(command, { target: "prompt", policy: { categories: ["secret", "pii"] } })
              .findings,
          );
    this.history.push({ timestampMs: Date.now(), command: safeCmd, verdict });
    return verdict;
  }

  public enforce(command: string, overrides: ShellSandboxOptions = {}): ShellSandboxVerdict {
    const verdict = this.evaluate(command, overrides);
    if (verdict.blocked) {
      throw new ShellSandboxError(verdict);
    }
    return verdict;
  }

  public evaluateBatch(
    commands: readonly string[],
    overrides: ShellSandboxOptions = {},
  ): ShellBatchVerdictReport {
    const merged = { ...this.defaultOptions, ...overrides };
    const report = evaluateShellBatch(commands, merged);
    for (let i = 0; i < commands.length; i++) {
      const cmd = commands[i]!;
      const safeCmd =
        merged.redactSecrets === false
          ? cmd
          : redactText(
              cmd,
              audit(cmd, { target: "prompt", policy: { categories: ["secret", "pii"] } })
                .findings,
            );
      this.history.push({
        timestampMs: Date.now(),
        command: safeCmd,
        verdict: report.results[i]!,
      });
    }
    return report;
  }

  public getHistory(): readonly ShellAuditRecord[] {
    return this.history;
  }

  public clearHistory(): void {
    this.history.length = 0;
  }
}
