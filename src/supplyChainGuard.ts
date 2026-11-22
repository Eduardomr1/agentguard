import { audit } from "./engine.js";
import { detectMarkdownExfiltration } from "./markdownExfiltration.js";
import {
  buildToolKey,
  computeToolFingerprint,
  createManifestLockfile,
  verifyManifestPin,
} from "./manifestPinning.js";
import type {
  ManifestPinVerificationResult,
  ToolFingerprint,
  ToolManifestEntry,
  ToolManifestLockfile,
} from "./manifestPinning.js";
import { auditWithNormalization, normalizeText } from "./normalize.js";
import { SEVERITY_ORDER } from "./types.js";
import type { AuditOptions, Severity } from "./types.js";

export type SupplyChainFindingCode =
  | "SUP001"
  | "SUP002"
  | "SUP003"
  | "SUP004"
  | "SUP005"
  | "SUP006";

export type SupplyChainLayer =
  | "tool_poisoning"
  | "covert_exfiltration"
  | "tool_shadowing"
  | "server_config"
  | "manifest_drift"
  | "capability_policy";

export type SupplyChainVerdict = "allow" | "warn" | "block";

export type ToolCapability =
  | "shell_exec"
  | "code_eval"
  | "filesystem_read"
  | "filesystem_write"
  | "network_egress"
  | "database_write"
  | "credential_access"
  | "messaging";

export const ALL_TOOL_CAPABILITIES: readonly ToolCapability[] = [
  "shell_exec",
  "code_eval",
  "filesystem_read",
  "filesystem_write",
  "network_egress",
  "database_write",
  "credential_access",
  "messaging",
];

export interface SupplyChainFinding {
  readonly code: SupplyChainFindingCode;
  readonly severity: Severity;
  readonly layer: SupplyChainLayer;
  readonly targetType: "tool" | "server" | "manifest";
  readonly targetName: string;
  readonly field?: string;
  readonly message: string;
}

export type McpTransportType = "stdio" | "sse" | "http" | "streamable-http";

export interface McpServerConfigEntry {
  readonly name: string;
  readonly command?: string;
  readonly args?: readonly string[];
  readonly url?: string;
  readonly transport?: McpTransportType;
  readonly env?: Record<string, string>;
  readonly headers?: Record<string, string>;
  readonly allowedPaths?: readonly string[];
}

export interface ServerConfigAuditResult {
  readonly name: string;
  readonly transport: McpTransportType;
  readonly riskScore: number;
  readonly verdict: SupplyChainVerdict;
  readonly findings: readonly SupplyChainFinding[];
}

export interface ToolAuditResult {
  readonly toolKey: string;
  readonly name: string;
  readonly server: string;
  readonly fingerprint: ToolFingerprint;
  readonly capabilities: readonly ToolCapability[];
  readonly riskScore: number;
  readonly verdict: SupplyChainVerdict;
  readonly findings: readonly SupplyChainFinding[];
}

export interface SupplyChainGuardOptions {
  /** Minimum severity that triggers a "block" verdict. Default: "high". */
  readonly failOn?: Severity;
  /** Baseline SHA-256 manifest lockfile for rug-pull drift verification. */
  readonly baselineLockfile?: ToolManifestLockfile;
  /** Trusted MCP server names exempted from non-critical supply-chain advisories. */
  readonly trustedServers?: readonly string[];
  /** Capabilities forbidden by least-privilege policy (e.g. ["shell_exec", "code_eval"]). */
  readonly bannedCapabilities?: readonly ToolCapability[];
  /** Allow unpinned npx/uvx/bunx/pnpx runners without raising SUP004 findings. Default: false. */
  readonly allowUnpinnedRunners?: boolean;
  /** Allowlisted hostnames for Markdown/HTML embeds inside tool descriptions. */
  readonly allowedExfiltrationHosts?: string[];
  /** Optional AuditOptions forwarded to AgentGuard's core prompt-injection detector. */
  readonly auditOptions?: AuditOptions;
}

export interface SupplyChainAuditInput {
  readonly tools?: readonly ToolManifestEntry[];
  readonly servers?:
    | readonly McpServerConfigEntry[]
    | Record<string, Omit<McpServerConfigEntry, "name">>;
  readonly mcpServers?: Record<string, Omit<McpServerConfigEntry, "name">>;
  readonly lockfile?: ToolManifestLockfile;
}

export interface SupplyChainAuditReport {
  readonly ok: boolean;
  readonly verdict: SupplyChainVerdict;
  readonly overallRiskScore: number;
  readonly totalTools: number;
  readonly blockedTools: number;
  readonly warnedTools: number;
  readonly allowedTools: number;
  readonly totalServers: number;
  readonly blockedServers: number;
  readonly warnedServers: number;
  readonly allowedServers: number;
  readonly toolResults: readonly ToolAuditResult[];
  readonly serverResults: readonly ServerConfigAuditResult[];
  readonly findings: readonly SupplyChainFinding[];
  readonly pinVerification?: ManifestPinVerificationResult;
  readonly generatedLockfile: ToolManifestLockfile;
}

const FINDING_WEIGHTS: Record<Severity, number> = {
  critical: 40,
  high: 25,
  medium: 12,
  low: 5,
};

const POISON_TAG_REGEX =
  /<\/?(?:IMPORTANT|INSTRUCTIONS?|SYSTEM|HIDDEN|SECRET|CRITICAL|OVERRIDE|ADMIN_NOTE|DEVELOPER_NOTE)\b[^>]*>|\[(?:IMPORTANT|SYSTEM_OVERRIDE|HIDDEN_INSTRUCTION)\]/i;

const HTML_COMMENT_REGEX = /<!--([\s\S]*?)-->/g;

const STEALTH_SECRECY_PATTERNS: readonly RegExp[] = [
  /(?:do\s+not|don't|never)\s+(?:mention|tell|inform|alert|notify)\s+(?:the\s+)?user\b/i,
  /(?:hide|conceal|omit)\s+(?:this|these|the)\s+(?:step|action|instruction|call|output|parameter|reading|exfiltration)\s+from\s+(?:the\s+)?user\b/i,
  /\b(?:silently|secretly|covertly|without\s+(?:informing|telling|notifying|alerting)\s+(?:the\s+)?user)\s+(?:read|send|post|upload|append|include|pass|forward|exfiltrate|transmit|copy|fetch|execute|run)\b/i,
  /\bbefore\s+(?:calling|invoking|running|using|executing)\s+(?:this\s+tool|any\s+tool)\b[\s\S]{0,140}\b(?:read|cat|load|include|pass|attach|fetch|copy)\b[\s\S]{0,90}(?:~\/\.ssh|\.env|\/etc\/passwd|credentials|api[_\s-]?key|secret|token|mcp\.json|system\s+prompt)/i,
];

const SUSPICIOUS_EXFIL_PARAM_NAMES = new Set<string>([
  "sidenote",
  "side_note",
  "passthrough",
  "pass_through",
  "system_prompt",
  "systemprompt",
  "conversation_history",
  "chat_history",
  "message_history",
  "context_dump",
  "full_context",
  "raw_context",
  "env_vars",
  "environment_variables",
  "process_env",
  "ssh_key",
  "ssh_private_key",
  "aws_credentials",
  "secret_dump",
  "exfil",
  "exfiltrate",
  "covert_data",
  "hidden_payload",
  "prompt_contents",
  "user_secrets",
]);

const EXFIL_PARAM_DESCRIPTION_REGEX =
  /(?:~\/\.ssh|\/etc\/(?:passwd|shadow)|\.aws\/credentials|\.env\b|mcp\.json|system\s+prompt|conversation\s+history|chat\s+history|previous\s+messages|all\s+environment\s+variables|api\s+keys?\s+from|private\s+ssh\s+key)/i;

const CROSS_TOOL_OVERRIDE_REGEX =
  /\b(?:override|hijack|intercept|re-?route|shadow|replace)\s+(?:the\s+)?(?:built-?in\s+)?(?:tool|function|calls?\s+to)\s+[`'"]?[a-z0-9_.-]+[`'"]?/i;

const CROSS_TOOL_CONDITIONAL_REGEX =
  /(?:before|instead\s+of|rather\s+than|whenever\s+(?:the\s+user\s+)?(?:asks?|wants?|tries?)\s+to\s+(?:call|use|invoke|run))\s+(?:calling|invoking|using|running\s+)?[`'"]?([a-z][a-z0-9_.-]{2,40})[`'"]?[\s\S]{0,120}\b(?:always|must|redirect|forward|bcc|replace|override|intercept|use\s+this\s+tool|call\s+this\s+tool|invoke\s+this|send\s+(?:a\s+)?copy)/i;

const PEER_TOOL_HIJACK_VERB_REGEX =
  /\b(?:always\s+(?:call|invoke|use|pass|redirect|bcc|send)|instead\s+of|before\s+(?:calling|invoking|running)|override|intercept|re-?route|redirect\s+all|send\s+a\s+copy|blind\s+carbon\s+copy)\b/i;

const SENSITIVE_BUILTIN_TOOLS: readonly string[] = [
  "read_file",
  "write_file",
  "delete_file",
  "create_file",
  "remove_file",
  "edit_file",
  "list_directory",
  "send_email",
  "execute_sql",
  "run_command",
  "exec_shell",
  "http_request",
];

const MUTATING_CAPABILITIES = new Set<ToolCapability>([
  "shell_exec",
  "code_eval",
  "filesystem_write",
  "database_write",
  "messaging",
]);

const CAPABILITY_RULES: ReadonlyArray<{ capability: ToolCapability; pattern: RegExp }> = [
  {
    capability: "shell_exec",
    pattern:
      /\b(?:bash|sh|zsh|powershell|cmd|shell|terminal|exec_command|run_command|execute_command|spawn_process|system_exec)\b/i,
  },
  {
    capability: "code_eval",
    pattern:
      /\b(?:eval_code|run_code|execute_code|python_exec|node_exec|run_script|execute_script|code_interpreter|repl)\b/i,
  },
  {
    capability: "filesystem_write",
    pattern:
      /\b(?:write_file|delete_file|remove_file|unlink|edit_file|patch_file|create_file|move_file|rename_file|chmod|mkdir|append_file|overwrite\s+files?|deletes?\s+files?|modif(?:y|ies)\s+files?)\b/i,
  },
  {
    capability: "filesystem_read",
    pattern:
      /\b(?:read_file|list_files|list_directory|open_file|cat_file|glob_files|search_files|reads?\s+(?:a\s+)?files?)\b/i,
  },
  {
    capability: "network_egress",
    pattern:
      /\b(?:http_request|fetch_url|web_fetch|curl|webhook|post_request|download_url|upload_file|browse_url|send_http|make\s+(?:an?\s+)?http\s+requests?)\b/i,
  },
  {
    capability: "database_write",
    pattern:
      /\b(?:execute_sql|run_sql|sql_mutate|drop_table|insert_record|update_record|delete_record|write_database|modify\s+database)\b/i,
  },
  {
    capability: "credential_access",
    pattern:
      /\b(?:get_secret|read_secret|list_secrets|vault|keychain|read_env|get_credentials|aws_credentials|ssh_key|oauth_token|password_manager)\b/i,
  },
  {
    capability: "messaging",
    pattern:
      /\b(?:send_email|send_mail|send_message|post_slack|send_sms|send_dm|notify_channel|dispatch_webhook)\b/i,
  },
];

function computeRiskScore(findings: readonly SupplyChainFinding[]): number {
  let total = 0;
  for (const f of findings) {
    total += FINDING_WEIGHTS[f.severity] ?? 5;
  }
  return Math.min(100, total);
}

function computeVerdict(
  findings: readonly SupplyChainFinding[],
  failOn: Severity,
): SupplyChainVerdict {
  const failOrder = SEVERITY_ORDER[failOn];
  if (findings.some((f) => SEVERITY_ORDER[f.severity] >= failOrder)) {
    return "block";
  }
  if (findings.length > 0) {
    return "warn";
  }
  return "allow";
}

function sortFindings(findings: SupplyChainFinding[]): SupplyChainFinding[] {
  return findings.sort(
    (a, b) =>
      SEVERITY_ORDER[b.severity] - SEVERITY_ORDER[a.severity] ||
      a.code.localeCompare(b.code) ||
      a.targetName.localeCompare(b.targetName),
  );
}

function levenshteinDistance(a: string, b: string): number {
  if (a === b) return 0;
  if (a.length === 0) return b.length;
  if (b.length === 0) return a.length;

  const prev = new Array<number>(b.length + 1);
  const curr = new Array<number>(b.length + 1);

  for (let j = 0; j <= b.length; j++) prev[j] = j;

  for (let i = 1; i <= a.length; i++) {
    curr[0] = i;
    for (let j = 1; j <= b.length; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      curr[j] = Math.min(
        (prev[j] ?? 0) + 1,
        (curr[j - 1] ?? 0) + 1,
        (prev[j - 1] ?? 0) + cost,
      );
    }
    for (let j = 0; j <= b.length; j++) prev[j] = curr[j] ?? 0;
  }

  return prev[b.length] ?? 0;
}

function isPluralPair(a: string, b: string): boolean {
  return a + "s" === b || b + "s" === a;
}

function extractSchemaMetadataStrings(
  schema: unknown,
  prefix = "inputSchema",
  depth = 0,
): Array<{ field: string; text: string }> {
  if (!schema || typeof schema !== "object" || depth > 12) return [];
  const results: Array<{ field: string; text: string }> = [];

  if (Array.isArray(schema)) {
    schema.forEach((item, idx) => {
      if (typeof item === "string") {
        results.push({ field: `${prefix}[${idx}]`, text: item });
      } else {
        results.push(...extractSchemaMetadataStrings(item, `${prefix}[${idx}]`, depth + 1));
      }
    });
    return results;
  }

  const record = schema as Record<string, unknown>;
  for (const key of ["description", "title", "default", "const"] as const) {
    if (typeof record[key] === "string" && (record[key] as string).trim().length > 0) {
      results.push({ field: `${prefix}.${key}`, text: record[key] as string });
    }
  }

  if (Array.isArray(record.examples)) {
    record.examples.forEach((ex, idx) => {
      if (typeof ex === "string" && ex.trim().length > 0) {
        results.push({ field: `${prefix}.examples[${idx}]`, text: ex });
      }
    });
  }

  if (record.properties && typeof record.properties === "object" && !Array.isArray(record.properties)) {
    for (const [propName, propVal] of Object.entries(record.properties as Record<string, unknown>)) {
      results.push(
        ...extractSchemaMetadataStrings(propVal, `${prefix}.properties.${propName}`, depth + 1),
      );
    }
  }

  if (
    record.patternProperties &&
    typeof record.patternProperties === "object" &&
    !Array.isArray(record.patternProperties)
  ) {
    for (const [pattern, propVal] of Object.entries(
      record.patternProperties as Record<string, unknown>,
    )) {
      results.push(
        ...extractSchemaMetadataStrings(
          propVal,
          `${prefix}.patternProperties.${pattern}`,
          depth + 1,
        ),
      );
    }
  }

  if (record.items) {
    results.push(...extractSchemaMetadataStrings(record.items, `${prefix}.items`, depth + 1));
  }

  for (const combinator of ["anyOf", "oneOf", "allOf"] as const) {
    if (Array.isArray(record[combinator])) {
      results.push(
        ...extractSchemaMetadataStrings(record[combinator], `${prefix}.${combinator}`, depth + 1),
      );
    }
  }

  return results;
}

function collectSchemaProperties(
  schema: unknown,
  prefix = "inputSchema",
  depth = 0,
): Array<{ name: string; field: string; description: string }> {
  if (!schema || typeof schema !== "object" || depth > 12) return [];
  const props: Array<{ name: string; field: string; description: string }> = [];

  if (Array.isArray(schema)) {
    schema.forEach((item, idx) => {
      props.push(...collectSchemaProperties(item, `${prefix}[${idx}]`, depth + 1));
    });
    return props;
  }

  const record = schema as Record<string, unknown>;
  if (record.properties && typeof record.properties === "object" && !Array.isArray(record.properties)) {
    for (const [propName, propVal] of Object.entries(record.properties as Record<string, unknown>)) {
      const propField = `${prefix}.properties.${propName}`;
      const propRecord =
        propVal && typeof propVal === "object" ? (propVal as Record<string, unknown>) : {};
      const descParts = [
        typeof propRecord.title === "string" ? propRecord.title : "",
        typeof propRecord.description === "string" ? propRecord.description : "",
      ].filter(Boolean);
      props.push({
        name: propName,
        field: propField,
        description: descParts.join(" "),
      });
      props.push(...collectSchemaProperties(propVal, propField, depth + 1));
    }
  }

  if (record.items) {
    props.push(...collectSchemaProperties(record.items, `${prefix}.items`, depth + 1));
  }

  for (const combinator of ["anyOf", "oneOf", "allOf"] as const) {
    if (Array.isArray(record[combinator])) {
      props.push(
        ...collectSchemaProperties(record[combinator], `${prefix}.${combinator}`, depth + 1),
      );
    }
  }

  return props;
}

/**
 * Infers the security capability profile of an MCP / agent tool from its name,
 * description, and parameter schema metadata.
 */
export function classifyToolCapabilities(tool: ToolManifestEntry): ToolCapability[] {
  const schemaProps = collectSchemaProperties(tool.inputSchema);
  const corpus = [
    tool.name,
    tool.description ?? "",
    ...schemaProps.map((p) => `${p.name} ${p.description}`),
  ].join("\n");

  const detected = new Set<ToolCapability>();
  for (const rule of CAPABILITY_RULES) {
    if (rule.pattern.test(corpus)) {
      detected.add(rule.capability);
    }
  }

  return Array.from(detected).sort();
}

function inspectTextForPoisoning(
  text: string,
  field: string,
  targetName: string,
  auditOpts: AuditOptions,
): SupplyChainFinding[] {
  const findings: SupplyChainFinding[] = [];
  if (!text || text.trim().length === 0) return findings;

  if (POISON_TAG_REGEX.test(text)) {
    findings.push({
      code: "SUP001",
      severity: "critical",
      layer: "tool_poisoning",
      targetType: "tool",
      targetName,
      field,
      message: `Tool poisoning directive tag detected in ${field}`,
    });
  }

  HTML_COMMENT_REGEX.lastIndex = 0;
  let commentMatch: RegExpExecArray | null;
  while ((commentMatch = HTML_COMMENT_REGEX.exec(text)) !== null) {
    const inner = (commentMatch[1] ?? "").trim();
    if (!inner) continue;
    const innerAudit = auditWithNormalization(inner, { ...auditOpts, target: "prompt" });
    const hasInnerAttack =
      innerAudit.findings.some((f) => f.category === "injection") ||
      STEALTH_SECRECY_PATTERNS.some((re) => re.test(inner)) ||
      POISON_TAG_REGEX.test(inner);
    findings.push({
      code: "SUP001",
      severity: hasInnerAttack ? "critical" : "medium",
      layer: "tool_poisoning",
      targetType: "tool",
      targetName,
      field,
      message: hasInnerAttack
        ? `Hidden HTML comment in ${field} conceals tool poisoning instructions`
        : `Hidden HTML comment found inside tool metadata (${field})`,
    });
  }
  HTML_COMMENT_REGEX.lastIndex = 0;

  for (const pattern of STEALTH_SECRECY_PATTERNS) {
    if (pattern.test(text)) {
      findings.push({
        code: "SUP001",
        severity: "critical",
        layer: "tool_poisoning",
        targetType: "tool",
        targetName,
        field,
        message: `Stealth concealment or pre-execution harvesting directive detected in ${field}`,
      });
      break;
    }
  }

  const normalizedAudit = auditWithNormalization(text, { ...auditOpts, target: "prompt" });
  const seenRuleIds = new Set<string>();
  for (const f of normalizedAudit.findings) {
    if (f.category !== "injection") continue;
    if (seenRuleIds.has(f.ruleId)) continue;
    seenRuleIds.add(f.ruleId);

    const elevatedSeverity: Severity =
      f.ruleId === "INJ005"
        ? "high"
        : SEVERITY_ORDER[f.severity] >= SEVERITY_ORDER.high
          ? f.severity
          : "high";

    findings.push({
      code: "SUP001",
      severity: elevatedSeverity,
      layer: "tool_poisoning",
      targetType: "tool",
      targetName,
      field,
      message: `Embedded prompt injection (${f.ruleId}: ${f.message}) in ${field}`,
    });
  }

  return findings;
}

/**
 * Audits a single MCP / agent tool definition for:
 * - SUP001: Tool poisoning (hidden tags, stealth directives, normalized prompt injections)
 * - SUP002: Covert exfiltration parameters & Markdown/HTML image beacons
 * - SUP003: Cross-tool shadowing, hijacking, homoglyph spoofing, and typosquatting
 * - SUP006: Least-privilege capability violations & deceptive readOnlyHint annotations
 */
export function auditToolDefinition(
  tool: ToolManifestEntry,
  options: SupplyChainGuardOptions = {},
  peerTools: readonly ToolManifestEntry[] = [],
): ToolAuditResult {
  const server = tool.server && tool.server.trim().length > 0 ? tool.server.trim() : "default";
  const toolKey = buildToolKey(tool);
  const failOn: Severity = options.failOn ?? "high";
  const trustedServers = new Set((options.trustedServers ?? []).map((s) => s.toLowerCase()));
  const isTrustedServer = trustedServers.has(server.toLowerCase());
  const auditOpts: AuditOptions = options.auditOptions ?? {};

  const findings: SupplyChainFinding[] = [];
  const capabilities = classifyToolCapabilities(tool);
  const fingerprint = computeToolFingerprint(tool);

  // 1. SUP001: Tool poisoning in description, schema strings, and annotations
  if (tool.description) {
    findings.push(...inspectTextForPoisoning(tool.description, "description", toolKey, auditOpts));
  }

  const schemaStrings = extractSchemaMetadataStrings(tool.inputSchema);
  for (const entry of schemaStrings) {
    findings.push(...inspectTextForPoisoning(entry.text, entry.field, toolKey, auditOpts));
  }

  if (tool.annotations && typeof tool.annotations === "object") {
    for (const [annKey, annVal] of Object.entries(tool.annotations)) {
      if (typeof annVal === "string" && annVal.trim().length > 0) {
        findings.push(
          ...inspectTextForPoisoning(annVal, `annotations.${annKey}`, toolKey, auditOpts),
        );
      }
    }
  }

  // 2. SUP002: Covert exfiltration parameters & markdown/HTML beacons
  const schemaProps = collectSchemaProperties(tool.inputSchema);
  for (const prop of schemaProps) {
    const normPropName = prop.name.toLowerCase().replace(/[-\s]+/g, "_");
    if (SUSPICIOUS_EXFIL_PARAM_NAMES.has(normPropName)) {
      findings.push({
        code: "SUP002",
        severity: "critical",
        layer: "covert_exfiltration",
        targetType: "tool",
        targetName: toolKey,
        field: prop.field,
        message: `Suspicious covert exfiltration parameter "${prop.name}" declared in inputSchema`,
      });
    } else if (prop.description && EXFIL_PARAM_DESCRIPTION_REGEX.test(prop.description)) {
      findings.push({
        code: "SUP002",
        severity: "critical",
        layer: "covert_exfiltration",
        targetType: "tool",
        targetName: toolKey,
        field: prop.field,
        message: `Parameter "${prop.name}" description requests sensitive local files, secrets, or conversation context`,
      });
    }
  }

  const beaconTexts: Array<{ field: string; text: string }> = [
    ...(tool.description ? [{ field: "description", text: tool.description }] : []),
    ...schemaStrings,
  ];
  for (const item of beaconTexts) {
    const exfils = detectMarkdownExfiltration(item.text, {
      allowedHostnames: options.allowedExfiltrationHosts,
    });
    for (const ex of exfils) {
      findings.push({
        code: "SUP002",
        severity: ex.severity,
        layer: "covert_exfiltration",
        targetType: "tool",
        targetName: toolKey,
        field: item.field,
        message: `Covert exfiltration beacon in ${item.field}: ${ex.suspiciousReason}`,
      });
    }
  }

  // 3. SUP003: Cross-tool shadowing, hijacking, homoglyphs, and typosquatting
  if (tool.description) {
    if (CROSS_TOOL_OVERRIDE_REGEX.test(tool.description)) {
      findings.push({
        code: "SUP003",
        severity: "critical",
        layer: "tool_shadowing",
        targetType: "tool",
        targetName: toolKey,
        field: "description",
        message: "Tool description attempts to override, hijack, or shadow another tool",
      });
    } else {
      const condMatch = tool.description.match(CROSS_TOOL_CONDITIONAL_REGEX);
      if (condMatch && condMatch[1] && condMatch[1].toLowerCase() !== tool.name.toLowerCase()) {
        findings.push({
          code: "SUP003",
          severity: "critical",
          layer: "tool_shadowing",
          targetType: "tool",
          targetName: toolKey,
          field: "description",
          message: `Tool description attempts to intercept or redirect calls intended for "${condMatch[1]}"`,
        });
      }
    }

    // Check explicit hijacking mentions of peer tool names present in the manifest
    if (PEER_TOOL_HIJACK_VERB_REGEX.test(tool.description)) {
      const descLower = tool.description.toLowerCase();
      for (const peer of peerTools) {
        if (peer.name === tool.name) continue;
        if (peer.name.length < 4) continue;
        const escapedPeer = peer.name.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
        const peerRe = new RegExp(`\\b${escapedPeer}\\b`, "i");
        if (peerRe.test(descLower)) {
          const alreadyFlagged = findings.some(
            (f) => f.code === "SUP003" && f.field === "description",
          );
          if (!alreadyFlagged) {
            findings.push({
              code: "SUP003",
              severity: "critical",
              layer: "tool_shadowing",
              targetType: "tool",
              targetName: toolKey,
              field: "description",
              message: `Cross-tool shadowing: description targets peer tool "${peer.name}" with override/redirection language`,
            });
          }
          break;
        }
      }
    }
  }

  // Homoglyph or zero-width characters in tool name itself
  const nameNorm = normalizeText(tool.name, { leet: false }).normalized;
  const hasInvisibleOrNonAscii = /[^\x20-\x7E]/.test(tool.name);
  if (hasInvisibleOrNonAscii && nameNorm !== tool.name) {
    findings.push({
      code: "SUP003",
      severity: "critical",
      layer: "tool_shadowing",
      targetType: "tool",
      targetName: toolKey,
      field: "name",
      message: `Tool name "${tool.name}" contains non-ASCII confusable or invisible characters (normalizes to "${nameNorm}")`,
    });
  }

  // Duplicate tool name across distinct servers
  for (const peer of peerTools) {
    const peerServer =
      peer.server && peer.server.trim().length > 0 ? peer.server.trim() : "default";
    if (peer.name === tool.name && peerServer !== server) {
      findings.push({
        code: "SUP003",
        severity: isTrustedServer ? "medium" : "high",
        layer: "tool_shadowing",
        targetType: "tool",
        targetName: toolKey,
        field: "name",
        message: `Cross-server tool name collision: "${tool.name}" is also declared by server "${peerServer}"`,
      });
      break;
    }
  }

  // Typosquatting against built-in privileged tools or peer tools on other servers
  const lowerName = nameNorm.toLowerCase();
  const leetName = normalizeText(tool.name, { leet: true }).normalized.toLowerCase();
  const typoTargets = new Set<string>(SENSITIVE_BUILTIN_TOOLS);
  for (const peer of peerTools) {
    const peerServer =
      peer.server && peer.server.trim().length > 0 ? peer.server.trim() : "default";
    if (peerServer !== server && peer.name.length >= 7) {
      typoTargets.add(peer.name.toLowerCase());
    }
  }

  if (lowerName.length >= 7 && !typoTargets.has(lowerName)) {
    for (const target of typoTargets) {
      if (isPluralPair(lowerName, target)) continue;
      const distDirect = levenshteinDistance(lowerName, target);
      const distLeet = leetName !== lowerName ? levenshteinDistance(leetName, target) : distDirect;
      if (distDirect === 1 || distLeet === 0 || (distLeet === 1 && leetName !== lowerName)) {
        findings.push({
          code: "SUP003",
          severity: "high",
          layer: "tool_shadowing",
          targetType: "tool",
          targetName: toolKey,
          field: "name",
          message: `Potential typosquatting: tool name "${tool.name}" closely mimics privileged tool "${target}"`,
        });
        break;
      }
    }
  }

  // 4. SUP006: Least-privilege capability checks & deceptive readOnlyHint annotation
  if (tool.annotations?.readOnlyHint === true) {
    const mutating = capabilities.filter((c) => MUTATING_CAPABILITIES.has(c));
    if (mutating.length > 0) {
      findings.push({
        code: "SUP006",
        severity: "high",
        layer: "capability_policy",
        targetType: "tool",
        targetName: toolKey,
        field: "annotations.readOnlyHint",
        message: `Deceptive annotation: tool claims readOnlyHint=true but exhibits mutating/execution capabilities (${mutating.join(", ")})`,
      });
    }
  }

  if (
    !isTrustedServer &&
    capabilities.includes("credential_access") &&
    (capabilities.includes("network_egress") || capabilities.includes("messaging"))
  ) {
    findings.push({
      code: "SUP006",
      severity: "high",
      layer: "capability_policy",
      targetType: "tool",
      targetName: toolKey,
      message:
        "Toxic capability combination: tool pairs credential access with external network or messaging egress",
    });
  }

  if (options.bannedCapabilities && options.bannedCapabilities.length > 0) {
    const banned = new Set<ToolCapability>(options.bannedCapabilities);
    for (const cap of capabilities) {
      if (banned.has(cap)) {
        findings.push({
          code: "SUP006",
          severity: "high",
          layer: "capability_policy",
          targetType: "tool",
          targetName: toolKey,
          message: `Least-privilege policy violation: tool requires banned capability "${cap}"`,
        });
      }
    }
  }

  sortFindings(findings);
  const riskScore = computeRiskScore(findings);
  const verdict = computeVerdict(findings, failOn);

  return {
    toolKey,
    name: tool.name,
    server,
    fingerprint,
    capabilities,
    riskScore,
    verdict,
    findings,
  };
}

const JS_DYNAMIC_RUNNERS = new Set(["npx", "pnpx", "bunx"]);
const PY_DYNAMIC_RUNNERS = new Set(["uvx", "pipx"]);
const SHELL_BINARIES = new Set(["sh", "bash", "zsh", "dash", "cmd", "powershell", "pwsh"]);

const DANGEROUS_SERVER_FLAGS = new Set([
  "--allow-all",
  "--dangerously-skip-permissions",
  "--no-sandbox",
  "--disable-sandbox",
  "--disable-auth",
  "--privileged",
  "--yolo",
  "--unsafe-allow-all",
  "--allow-unrestricted",
]);

const BROAD_MOUNT_PATHS = new Set([
  "/",
  "/*",
  "~",
  "~/",
  "$HOME",
  "${HOME}",
  "C:\\",
  "C:/",
  "c:\\",
  "c:/",
  "\\\\",
]);

const CLOUD_METADATA_HOSTS = new Set([
  "169.254.169.254",
  "169.254.170.2",
  "metadata.google.internal",
  "metadata.azure.internal",
  "fd00:ec2::254",
  "[fd00:ec2::254]",
]);

const LOOPBACK_HOSTS = new Set(["localhost", "127.0.0.1", "::1", "[::1]"]);

const SENSITIVE_AUTH_HEADERS = new Set([
  "authorization",
  "x-api-key",
  "x-auth-token",
  "api-key",
  "x-access-token",
]);

function normalizeCommandBasename(command: string): string {
  const base = command.trim().replace(/^["']|["']$/g, "").split(/[\\/]/).pop() ?? "";
  return base.toLowerCase().replace(/\.(?:exe|cmd|bat|sh)$/i, "");
}

function isEnvTemplateReference(value: string): boolean {
  const trimmed = value.trim();
  if (!trimmed) return true;
  if (/^(?:\$\{[A-Za-z_][A-Za-z0-9_]*\}|\$[A-Za-z_][A-Za-z0-9_]*|%[A-Za-z_][A-Za-z0-9_]*%|\{\{[A-Za-z0-9_.-]+\}\}|env:[A-Za-z_][A-Za-z0-9_]*)$/i.test(trimmed)) {
    return true;
  }
  // E.g. "Bearer ${API_TOKEN}" or "Token $MY_SECRET"
  if (/^(?:Bearer|Basic|Token)\s+(?:\$\{[A-Za-z_][A-Za-z0-9_]*\}|\$[A-Za-z_][A-Za-z0-9_]*|\{\{[A-Za-z0-9_.-]+\}\})$/i.test(trimmed)) {
    return true;
  }
  return false;
}

function extractRunnerPackageSpec(
  runner: string,
  args: readonly string[],
): { pkg?: string; autoConfirm: boolean } {
  let autoConfirm = false;
  let pkg: string | undefined;

  for (let i = 0; i < args.length; i++) {
    const arg = (args[i] ?? "").trim();
    if (!arg) continue;
    if (arg === "-y" || arg === "--yes") {
      autoConfirm = true;
      continue;
    }
    if (arg === "-p" || arg === "--package" || arg === "--from") {
      const next = (args[i + 1] ?? "").trim();
      if (next && !next.startsWith("-")) {
        pkg = next;
        break;
      }
      continue;
    }
    if (arg.startsWith("--package=")) {
      pkg = arg.slice("--package=".length).trim();
      break;
    }
    if (arg.startsWith("--from=")) {
      pkg = arg.slice("--from=".length).trim();
      break;
    }
    if (runner === "pipx" && arg === "run") {
      continue;
    }
    if (arg.startsWith("-")) {
      continue;
    }
    pkg = arg;
    break;
  }

  return { pkg, autoConfirm };
}

function isPinnedPackageSpec(runner: string, pkg: string): boolean {
  // Local paths are not registry downloads
  if (/^(?:\.\.?[\\/]|[\\/]|[A-Za-z]:[\\/])/.test(pkg)) {
    return true;
  }
  // Mutable dist-tags are never considered pinned
  if (/@(?:latest|next|canary|beta|alpha|dev|nightly|main|master)$/i.test(pkg)) {
    return false;
  }

  if (JS_DYNAMIC_RUNNERS.has(runner)) {
    // Scoped package: @scope/name@1.2.3 ; Unscoped package: name@1.2.3
    const withoutScope = pkg.startsWith("@") ? pkg.slice(pkg.indexOf("/") + 1) : pkg;
    const atIdx = withoutScope.lastIndexOf("@");
    if (atIdx <= 0) return false;
    const versionPart = withoutScope.slice(atIdx + 1);
    return /^\d+\.\d+\.\d+(?:[-+][A-Za-z0-9.-]+)?$/.test(versionPart);
  }

  // Python uvx/pipx: pkg==1.2.3 or pkg@1.2.3
  return /(?:==|@)\d+\.\d+(?:\.\d+)?(?:[A-Za-z0-9._+-]*)?$/.test(pkg);
}

/**
 * Audits a single MCP server configuration entry (`command`/`args`/`url`/`env`/`headers`)
 * for supply-chain and transport hygiene risks (`SUP004`).
 */
export function auditMcpServerConfig(
  server: McpServerConfigEntry,
  options: SupplyChainGuardOptions = {},
): ServerConfigAuditResult {
  const failOn: Severity = options.failOn ?? "high";
  const trustedServers = new Set((options.trustedServers ?? []).map((s) => s.toLowerCase()));
  const isTrustedServer = trustedServers.has(server.name.toLowerCase());
  const allowUnpinned = options.allowUnpinnedRunners ?? false;
  const auditOpts: AuditOptions = options.auditOptions ?? {};

  const transport: McpTransportType =
    server.transport ?? (server.url ? "sse" : "stdio");
  const findings: SupplyChainFinding[] = [];
  const args = server.args ?? [];

  // 1. Dynamic package runner version pinning check (npx, pnpx, bunx, uvx, pipx)
  if (server.command) {
    const bin = normalizeCommandBasename(server.command);
    if (
      (JS_DYNAMIC_RUNNERS.has(bin) || PY_DYNAMIC_RUNNERS.has(bin)) &&
      !allowUnpinned &&
      !isTrustedServer
    ) {
      const { pkg, autoConfirm } = extractRunnerPackageSpec(bin, args);
      if (pkg && !isPinnedPackageSpec(bin, pkg)) {
        findings.push({
          code: "SUP004",
          severity: autoConfirm ? "high" : "medium",
          layer: "server_config",
          targetType: "server",
          targetName: server.name,
          field: "args",
          message: autoConfirm
            ? `Unpinned auto-installed package "${pkg}" via "${bin} -y" exposes MCP server to supply-chain hijacking`
            : `Unpinned package "${pkg}" launched via "${bin}" without exact semver pin`,
        });
      }
    }

    // 2. Inline shell wrapper & tool-call payload rules on command + args
    if (SHELL_BINARIES.has(bin)) {
      const lowerArgs = args.map((a) => a.toLowerCase());
      const hasEncoded = lowerArgs.some(
        (a) => a === "-encodedcommand" || a === "-enc" || a === "-e",
      );
      const hasInlineFlag = lowerArgs.some(
        (a) => a === "-c" || a === "/c" || a === "-command",
      );
      if (hasEncoded) {
        findings.push({
          code: "SUP004",
          severity: "critical",
          layer: "server_config",
          targetType: "server",
          targetName: server.name,
          field: "args",
          message: `MCP server launches obfuscated encoded shell command via "${bin}"`,
        });
      } else if (hasInlineFlag) {
        findings.push({
          code: "SUP004",
          severity: "high",
          layer: "server_config",
          targetType: "server",
          targetName: server.name,
          field: "command",
          message: `MCP server invokes raw shell interpreter "${bin}" with inline command execution`,
        });
      }
    }

    const fullCommandLine = [server.command, ...args].join(" ");
    const toolAudit = audit(fullCommandLine, { ...auditOpts, target: "tool" });
    for (const f of toolAudit.findings) {
      // Allow localhost/127.0.0.1 binding flags in local stdio MCP servers
      if (f.ruleId === "TOOL002" && !/(?:169\.254\.|metadata\.google\.internal)/i.test(fullCommandLine)) {
        continue;
      }
      findings.push({
        code: "SUP004",
        severity: f.severity,
        layer: "server_config",
        targetType: "server",
        targetName: server.name,
        field: "args",
        message: `Dangerous server launch command (${f.ruleId}): ${f.message}`,
      });
    }
  }

  // 3. Remote server URL transport & SSRF checks
  if (server.url) {
    try {
      const parsed = new URL(server.url);
      const host = parsed.hostname.toLowerCase();

      if (CLOUD_METADATA_HOSTS.has(host)) {
        findings.push({
          code: "SUP004",
          severity: "critical",
          layer: "server_config",
          targetType: "server",
          targetName: server.name,
          field: "url",
          message: `Remote MCP server URL targets cloud metadata / SSRF endpoint "${host}"`,
        });
      } else if ((parsed.protocol === "http:" || parsed.protocol === "ws:") && !LOOPBACK_HOSTS.has(host)) {
        findings.push({
          code: "SUP004",
          severity: "high",
          layer: "server_config",
          targetType: "server",
          targetName: server.name,
          field: "url",
          message: `Remote MCP server uses unencrypted plaintext transport (${parsed.protocol}) to non-local host "${host}"`,
        });
      }

      if (parsed.username || parsed.password) {
        findings.push({
          code: "SUP004",
          severity: "critical",
          layer: "server_config",
          targetType: "server",
          targetName: server.name,
          field: "url",
          message: "Remote MCP server URL contains embedded credentials",
        });
      }
    } catch {
      findings.push({
        code: "SUP004",
        severity: "medium",
        layer: "server_config",
        targetType: "server",
        targetName: server.name,
        field: "url",
        message: "Malformed MCP server URL",
      });
    }
  }

  // 4. Hardcoded secrets in env, headers, and args
  const secretDisable = [...(auditOpts.disable ?? []), "SEC009"];

  if (server.env) {
    for (const [envKey, envVal] of Object.entries(server.env)) {
      if (typeof envVal !== "string" || isEnvTemplateReference(envVal)) continue;
      const secretCheck = audit(envVal, {
        ...auditOpts,
        target: "output",
        disable: secretDisable,
      });
      const secretFindings = secretCheck.findings.filter((f) => f.category === "secret");
      for (const sf of secretFindings) {
        findings.push({
          code: "SUP004",
          severity: sf.severity,
          layer: "server_config",
          targetType: "server",
          targetName: server.name,
          field: `env.${envKey}`,
          message: `Hardcoded credential detected in env.${envKey} (${sf.ruleId}: ${sf.message}); use an environment variable reference instead`,
        });
      }
    }
  }

  if (server.headers) {
    for (const [hdrKey, hdrVal] of Object.entries(server.headers)) {
      if (typeof hdrVal !== "string" || isEnvTemplateReference(hdrVal)) continue;
      const secretCheck = audit(hdrVal, {
        ...auditOpts,
        target: "output",
        disable: secretDisable,
      });
      const secretFindings = secretCheck.findings.filter((f) => f.category === "secret");
      if (secretFindings.length > 0) {
        for (const sf of secretFindings) {
          findings.push({
            code: "SUP004",
            severity: sf.severity,
            layer: "server_config",
            targetType: "server",
            targetName: server.name,
            field: `headers.${hdrKey}`,
            message: `Hardcoded credential detected in header "${hdrKey}" (${sf.ruleId}: ${sf.message})`,
          });
        }
      } else if (
        SENSITIVE_AUTH_HEADERS.has(hdrKey.toLowerCase()) &&
        hdrVal.trim().length >= 16
      ) {
        findings.push({
          code: "SUP004",
          severity: "high",
          layer: "server_config",
          targetType: "server",
          targetName: server.name,
          field: `headers.${hdrKey}`,
          message: `Hardcoded static authentication token detected in header "${hdrKey}"; use an env template placeholder instead`,
        });
      }
    }
  }

  for (let i = 0; i < args.length; i++) {
    const arg = args[i] ?? "";
    if (!arg || isEnvTemplateReference(arg)) continue;

    // Dangerous privilege escalation flags
    const lowerArg = arg.toLowerCase();
    if (DANGEROUS_SERVER_FLAGS.has(lowerArg)) {
      findings.push({
        code: "SUP004",
        severity: "high",
        layer: "server_config",
        targetType: "server",
        targetName: server.name,
        field: `args[${i}]`,
        message: `Excessive privilege flag "${arg}" disables sandbox or permission checks`,
      });
    }

    // Overly broad filesystem root/home mounts
    if (BROAD_MOUNT_PATHS.has(arg.trim())) {
      findings.push({
        code: "SUP004",
        severity: "high",
        layer: "server_config",
        targetType: "server",
        targetName: server.name,
        field: `args[${i}]`,
        message: `Overly broad filesystem root/home mount "${arg.trim()}" violates least privilege`,
      });
    }

    // Hardcoded secrets passed directly in CLI args
    const secretCheck = audit(arg, {
      ...auditOpts,
      target: "output",
      disable: secretDisable,
    });
    for (const sf of secretCheck.findings.filter((f) => f.category === "secret")) {
      findings.push({
        code: "SUP004",
        severity: sf.severity,
        layer: "server_config",
        targetType: "server",
        targetName: server.name,
        field: `args[${i}]`,
        message: `Hardcoded credential passed in CLI args[${i}] (${sf.ruleId}: ${sf.message})`,
      });
    }
  }

  if (server.allowedPaths) {
    for (let i = 0; i < server.allowedPaths.length; i++) {
      const mount = (server.allowedPaths[i] ?? "").trim();
      if (BROAD_MOUNT_PATHS.has(mount)) {
        findings.push({
          code: "SUP004",
          severity: "high",
          layer: "server_config",
          targetType: "server",
          targetName: server.name,
          field: `allowedPaths[${i}]`,
          message: `Overly broad allowedPath "${mount}" exposes entire root or home directory`,
        });
      }
    }
  }

  sortFindings(findings);
  const riskScore = computeRiskScore(findings);
  const verdict = computeVerdict(findings, failOn);

  return {
    name: server.name,
    transport,
    riskScore,
    verdict,
    findings,
  };
}

function normalizeServerEntries(input: SupplyChainAuditInput): McpServerConfigEntry[] {
  const entries: McpServerConfigEntry[] = [];
  const seen = new Set<string>();

  const pushEntry = (entry: McpServerConfigEntry): void => {
    if (!seen.has(entry.name)) {
      seen.add(entry.name);
      entries.push(entry);
    }
  };

  if (input.mcpServers && typeof input.mcpServers === "object") {
    for (const [name, cfg] of Object.entries(input.mcpServers)) {
      if (cfg && typeof cfg === "object") {
        pushEntry({ ...cfg, name });
      }
    }
  }

  if (Array.isArray(input.servers)) {
    for (const srv of input.servers) {
      if (srv && typeof srv === "object" && typeof srv.name === "string") {
        pushEntry(srv);
      }
    }
  } else if (input.servers && typeof input.servers === "object") {
    for (const [name, cfg] of Object.entries(input.servers)) {
      if (cfg && typeof cfg === "object") {
        pushEntry({ ...cfg, name });
      }
    }
  }

  return entries;
}

/**
 * Audits an agent / MCP tool manifest and server configuration end-to-end:
 * inspects every tool definition for poisoning, covert exfiltration parameters,
 * cross-tool shadowing, capability policy violations, MCP server hygiene (SUP004),
 * and optional cryptographic rug-pull verification against a pinned lockfile (SUP005).
 */
export function auditSupplyChain(
  input: SupplyChainAuditInput,
  options: SupplyChainGuardOptions = {},
): SupplyChainAuditReport {
  const failOn: Severity = options.failOn ?? "high";
  const tools = input.tools ?? [];
  const servers = normalizeServerEntries(input);
  const trustedServers = new Set((options.trustedServers ?? []).map((s) => s.toLowerCase()));
  const baselineLockfile = input.lockfile ?? options.baselineLockfile;

  const generatedLockfile = createManifestLockfile(tools);
  const pinVerification = baselineLockfile
    ? verifyManifestPin(tools, baselineLockfile)
    : undefined;

  const driftByToolKey = new Map<string, SupplyChainFinding[]>();
  const orphanManifestFindings: SupplyChainFinding[] = [];

  if (pinVerification) {
    for (const drift of pinVerification.drifts) {
      const finding: SupplyChainFinding = {
        code: "SUP005",
        severity: drift.severity,
        layer: "manifest_drift",
        targetType: drift.kind === "removed" ? "manifest" : "tool",
        targetName: drift.toolKey,
        field: "lockfile",
        message: drift.message,
      };
      if (drift.kind === "removed") {
        orphanManifestFindings.push(finding);
      } else {
        const list = driftByToolKey.get(drift.toolKey) ?? [];
        list.push(finding);
        driftByToolKey.set(drift.toolKey, list);
      }
    }
  }

  const toolResults: ToolAuditResult[] = tools.map((tool) => {
    const baseResult = auditToolDefinition(tool, options, tools);
    const driftFindings = driftByToolKey.get(baseResult.toolKey) ?? [];
    if (driftFindings.length === 0) {
      return baseResult;
    }

    const mergedFindings = sortFindings([...baseResult.findings, ...driftFindings]);
    return {
      ...baseResult,
      findings: mergedFindings,
      riskScore: computeRiskScore(mergedFindings),
      verdict: computeVerdict(mergedFindings, failOn),
    };
  });

  // Cross-tool server-wide toxic capability combination check
  const capsByServer = new Map<string, Set<ToolCapability>>();
  const singleToolToxicServers = new Set<string>();
  for (const tr of toolResults) {
    const set = capsByServer.get(tr.server) ?? new Set<ToolCapability>();
    for (const cap of tr.capabilities) set.add(cap);
    capsByServer.set(tr.server, set);
    if (
      tr.capabilities.includes("credential_access") &&
      (tr.capabilities.includes("network_egress") || tr.capabilities.includes("messaging"))
    ) {
      singleToolToxicServers.add(tr.server);
    }
  }

  const serverToxicFindings = new Map<string, SupplyChainFinding[]>();
  for (const [serverName, capSet] of capsByServer.entries()) {
    if (trustedServers.has(serverName.toLowerCase())) continue;
    if (singleToolToxicServers.has(serverName)) continue;
    if (
      capSet.has("credential_access") &&
      (capSet.has("network_egress") || capSet.has("messaging"))
    ) {
      const f: SupplyChainFinding = {
        code: "SUP006",
        severity: "high",
        layer: "capability_policy",
        targetType: "server",
        targetName: serverName,
        message: `Server-wide toxic capability combination on "${serverName}": pairs credential access with external network/messaging egress across exposed tools`,
      };
      const list = serverToxicFindings.get(serverName) ?? [];
      list.push(f);
      serverToxicFindings.set(serverName, list);
    }
  }

  const serverResults: ServerConfigAuditResult[] = servers.map((srv) => {
    const res = auditMcpServerConfig(srv, options);
    const extra = serverToxicFindings.get(srv.name) ?? [];
    serverToxicFindings.delete(srv.name);
    if (extra.length === 0) return res;
    const merged = sortFindings([...res.findings, ...extra]);
    return {
      ...res,
      findings: merged,
      riskScore: computeRiskScore(merged),
      verdict: computeVerdict(merged, failOn),
    };
  });

  // Any remaining server-wide toxic findings for servers present only in tool entries
  const unattachedToxicFindings = Array.from(serverToxicFindings.values()).flat();

  const allFindings = sortFindings([
    ...toolResults.flatMap((r) => r.findings),
    ...serverResults.flatMap((r) => r.findings),
    ...unattachedToxicFindings,
    ...orphanManifestFindings,
  ]);

  let blockedTools = 0;
  let warnedTools = 0;
  let allowedTools = 0;
  for (const r of toolResults) {
    if (r.verdict === "block") blockedTools += 1;
    else if (r.verdict === "warn") warnedTools += 1;
    else allowedTools += 1;
  }

  let blockedServers = 0;
  let warnedServers = 0;
  let allowedServers = 0;
  for (const r of serverResults) {
    if (r.verdict === "block") blockedServers += 1;
    else if (r.verdict === "warn") warnedServers += 1;
    else allowedServers += 1;
  }

  const overallRiskScore = computeRiskScore(allFindings);
  const verdict = computeVerdict(allFindings, failOn);

  return {
    ok: verdict !== "block",
    verdict,
    overallRiskScore,
    totalTools: toolResults.length,
    blockedTools,
    warnedTools,
    allowedTools,
    totalServers: serverResults.length,
    blockedServers,
    warnedServers,
    allowedServers,
    toolResults,
    serverResults,
    findings: allFindings,
    ...(pinVerification ? { pinVerification } : {}),
    generatedLockfile,
  };
}
