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
