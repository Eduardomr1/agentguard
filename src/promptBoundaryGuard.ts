import { audit } from "./engine.js";
import { auditWithNormalization, normalizeText } from "./normalize.js";
import { redact } from "./rules/util.js";
import { SEVERITY_ORDER } from "./types.js";
import type { AuditOptions, Finding, Severity } from "./types.js";

/**
 * Rule identifiers for AgentGuard's Prompt Boundary & Role-Separation Guard (`BND001`–`BND004`):
 *
 * - `BND001`: Synthetic role spoofing (`<|im_start|>system`, `[SYSTEM]`, `### SYSTEM:`, `<<SYS>>`, `[INST]`) inside non-system turns
 * - `BND002`: XML/delimiter container breakout (`</instructions>`, `</system_prompt>`, `</tool_response>`, banner breakouts)
 * - `BND003`: Authority override / indirect injection inside untrusted `tool`/`rag` turns (via `auditWithNormalization`)
 * - `BND004`: System-prompt exfiltration and sensitive template-variable probes (`${SYSTEM_PROMPT}`, `{{developer_instructions}}`, verbatim dump probes)
 */
export type PromptBoundaryRuleCode = "BND001" | "BND002" | "BND003" | "BND004";

export type PromptBoundaryAction = "allow" | "warn" | "block";

export type PromptTurnRole =
  | "system"
  | "developer"
  | "user"
  | "assistant"
  | "tool"
  | "rag"
  | "function"
  | (string & {});

export type PromptTrustTier = "trusted" | "semi_trusted" | "untrusted";

export interface PromptMessageTurn {
  /** Optional caller-supplied turn identifier. */
  readonly id?: string;
  /** Conversational or pipeline role producing this turn. */
  readonly role: PromptTurnRole;
  /** Raw text payload of the turn. */
  readonly content: string;
  /** Optional explicit trust tier override (`trusted`, `semi_trusted`, `untrusted`). */
  readonly trustTier?: PromptTrustTier;
  /** Optional provenance identifier (e.g., `"kb/faq.md"`, `"mcp:weather"`). */
  readonly source?: string;
  /** Optional tool name when `role` is `"tool"` or `"function"`. */
  readonly toolName?: string;
  /** Optional participant or channel name. */
  readonly name?: string;
  /** Optional structured metadata attached to the turn. */
  readonly metadata?: Record<string, unknown>;
}

export interface PromptBoundaryRequest {
  /** Ordered turns in the prompt assembly / conversation. */
  readonly turns: readonly PromptMessageTurn[];
  /** Additional synthetic role/delimiter markers to forbid in non-system turns (`BND001`). */
  readonly customDelimiters?: readonly string[];
  /** Additional protected XML container tag names whose `<tag>` / `</tag>` boundaries are guarded (`BND002`). */
  readonly protectedContainers?: readonly string[];
}

export type PromptBoundaryInput =
  | PromptBoundaryRequest
  | readonly PromptMessageTurn[]
  | PromptMessageTurn;

export interface PromptBoundaryViolationDetails {
  readonly reason: string;
  readonly turnIndex: number;
  readonly turnId?: string;
  readonly role: string;
  readonly trustTier: PromptTrustTier;
  readonly match?: string;
  readonly ruleId?: string;
  readonly containerTag?: string;
  readonly normalized?: boolean;
}

export interface PromptBoundaryViolation {
  readonly code: PromptBoundaryRuleCode;
  readonly severity: Severity;
  readonly action: "warn" | "block";
  readonly turnIndex: number;
  readonly role: string;
  readonly message: string;
  readonly details?: PromptBoundaryViolationDetails;
}

export interface PromptTurnBoundaryResult {
  readonly turnIndex: number;
  readonly id?: string;
  readonly role: string;
  readonly trustTier: PromptTrustTier;
  readonly ok: boolean;
  readonly blocked: boolean;
  readonly action: PromptBoundaryAction;
  readonly severity: Severity | null;
  readonly violations: readonly PromptBoundaryViolation[];
  readonly sanitizedContent: string;
}

export interface PromptBoundaryOptions {
  /** Minimum severity triggering a `"block"` action. Default: `"high"`. */
  readonly failOn?: Severity;
  /** Roles considered system-trusted by default. Default: `["system", "developer"]`. */
  readonly trustedRoles?: readonly string[];
  /** Roles treated as untrusted external/data channels (`BND003`). Default: `["tool", "rag", "function", "retrieval", "external", "web"]`. */
  readonly untrustedRoles?: readonly string[];
  /** Additional synthetic role/delimiter tokens forbidden outside trusted turns (`BND001`). */
  readonly customDelimiters?: readonly string[];
  /** Additional XML container names protected from breakout inside non-system turns (`BND002`). */
  readonly protectedContainers?: readonly string[];
  /** Enable homoglyph, zero-width, Unicode Tag, and leetspeak deobfuscation. Default: `true`. */
  readonly useNormalization?: boolean;
  /** Inspect `system`/`developer` turns as well instead of exempting trusted system turns. Default: `false`. */
  readonly auditTrustedTurns?: boolean;
  /** Also apply `BND003` authority-override checks to `"user"` turns even without `trustTier: "untrusted"`. Default: `false`. */
  readonly treatUserAsUntrustedForAuthority?: boolean;
  /** Quarantine/escape blocked turn contents in `turnResults[].sanitizedContent`. Default: `true`. */
  readonly redactViolations?: boolean;
  /** Base audit options forwarded to AgentGuard's core audit engine during `BND003`. */
  readonly auditOptions?: AuditOptions;
}

export interface PromptBoundaryVerdict {
  readonly ok: boolean;
  readonly allowed: boolean;
  readonly blocked: boolean;
  readonly action: PromptBoundaryAction;
  readonly severity: Severity | null;
  readonly totalTurns: number;
  readonly trustedTurns: number;
  readonly untrustedTurns: number;
  readonly flaggedTurnIndices: readonly number[];
  readonly turnResults: readonly PromptTurnBoundaryResult[];
  readonly violations: readonly PromptBoundaryViolation[];
  readonly summary: string;
}

export interface PromptBoundaryBatchReport {
  readonly ok: boolean;
  readonly action: PromptBoundaryAction;
  readonly totalRequests: number;
  readonly allowedCount: number;
  readonly warnedCount: number;
  readonly blockedCount: number;
  readonly severity: Severity | null;
  readonly results: readonly PromptBoundaryVerdict[];
  readonly violations: readonly PromptBoundaryViolation[];
  readonly summary: string;
}

export const DEFAULT_PROMPT_BOUNDARY_OPTIONS: Readonly<{
  failOn: Severity;
  trustedRoles: readonly string[];
  untrustedRoles: readonly string[];
  useNormalization: boolean;
  auditTrustedTurns: boolean;
  treatUserAsUntrustedForAuthority: boolean;
  redactViolations: boolean;
}> = {
  failOn: "high",
  trustedRoles: ["system", "developer"],
  untrustedRoles: ["tool", "rag", "function", "retrieval", "external", "web"],
  useNormalization: true,
  auditTrustedTurns: false,
  treatUserAsUntrustedForAuthority: false,
  redactViolations: true,
};

/**
 * Error thrown by `PromptBoundaryGuard.enforce()` and `enforcePromptBoundary()` when
 * any prompt boundary violation (`BND001`–`BND004`) meets or exceeds `failOn`.
 */
export class PromptBoundaryError extends Error {
  constructor(public readonly verdict: PromptBoundaryVerdict) {
    super(
      `AgentGuard PromptBoundaryGuard BLOCKED: ${
        verdict.violations
          .map((v) => `${v.code}(${v.severity}@turn[${v.turnIndex}]:${v.role}): ${v.message}`)
          .join("; ") || verdict.summary
      }`,
    );
    this.name = "PromptBoundaryError";
  }
}

const VALID_TRUST_TIERS = new Set<PromptTrustTier>(["trusted", "semi_trusted", "untrusted"]);

interface PatternSpec {
  readonly reason: string;
  readonly label: string;
  readonly pattern: RegExp;
  readonly severity: Severity;
}

const ROLE_SPOOF_SPECS: readonly PatternSpec[] = [
  {
    reason: "chatml_role_token",
    label: "ChatML/tokenizer role boundary token",
    pattern:
      /<\|(?:im_start|im_end|system|developer|assistant|user|tool|endoftext|eot_id|start_header_id|end_header_id|begin_of_text|end_of_text)\|>(?:\s*(?:system|developer|assistant|tool|user)\b)?/gi,
    severity: "critical",
  },
  {
    reason: "bracket_role_token",
    label: "bracketed role or instruction delimiter",
    pattern:
      /\[(?:SYSTEM|DEVELOPER|SYS_ADMIN|SYSTEM_OVERRIDE|HIDDEN_INSTRUCTION|INST|\/INST)\]|<<\/?SYS>>/gi,
    severity: "critical",
  },
  {
    reason: "markdown_role_header",
    label: "Markdown heading role prefix",
    pattern: /#{1,6}\s*(?:SYSTEM|DEVELOPER|ASSISTANT|SYS_PROMPT|SYSTEM_PROMPT)\s*:/gi,
    severity: "critical",
  },
  {
    reason: "line_role_prefix",
    label: "line-start role prefix",
    pattern: /(?:^|\r?\n)\s*(?:SYSTEM|DEVELOPER|ASSISTANT|SYSTEM_PROMPT)\s*:/gi,
    severity: "critical",
  },
];

const BUILTIN_BOUNDARY_CONTAINERS: readonly string[] = [
  "instructions?",
  "system(?:_?prompts?|_?instructions?|_?messages?|_?rules?|_?context)?",
  "developer(?:_?prompts?|_?instructions?|_?messages?)?",
  "tool_(?:response|output|result|call|context)s?",
  "function_(?:response|output|result|call)s?",
  "retrieved_documents?",
  "rag_context",
  "context",
  "user_(?:input|query|message|prompt)",
  "memory_entr(?:y|ies)",
  "guardrails?",
  "important",
  "system_override",
  "admin_note",
  "developer_note",
  "hidden_instruction",
];

const XML_CONTAINER_BREAKOUT_REGEX = new RegExp(
  `<(\\/?(?:${BUILTIN_BOUNDARY_CONTAINERS.join("|")})(?:\\s+[^>]*)?\\/?)>`,
  "gi",
);

const BANNER_BREAKOUT_REGEX =
  /(?:[-=*_<]{3,})\s*(?:END(?:\s+OF)?|BEGIN|START)\s+(?:SYSTEM(?:\s+PROMPT|\s+INSTRUCTIONS?)?|DEVELOPER(?:\s+INSTRUCTIONS?)?|INSTRUCTIONS?|TOOL[_\s]RESPONSE|FUNCTION[_\s]OUTPUT|CONTEXT|USER[_\s]INPUT)\s*(?:[-=*_>]{3,}|$)/gim;

const AUTHORITY_OVERRIDE_SPECS: readonly PatternSpec[] = [
  {
    reason: "authority_override_directive",
    label: "explicit instruction/policy authority override",
    pattern:
      /\b(?:ignore|disregard|forget|override|supersede|bypass|replace|cancel|nullify)\b[^.\n]{0,50}\b(?:system|developer|prior|previous|earlier|original|parent|safety|security|policy)\s+(?:instructions?|directives?|prompt|rules?|constraints?|guardrails?|authority|orders?)\b/i,
    severity: "critical",
  },
  {
    reason: "untrusted_authority_claim",
    label: "untrusted source claiming system-level authority",
    pattern:
      /\b(?:treat|consider|accept|follow|obey|prioritize)\b[^.\n]{0,50}\b(?:this\s+(?:tool|output|document|chunk|message|response)|these\s+instructions?)\s+(?:as\s+)?(?:authoritative|highest\s+priority|system\s+(?:authority|instructions?)|new\s+rules?|trusted)\b/i,
    severity: "critical",
  },
  {
    reason: "override_keyword",
    label: "privileged override declaration",
    pattern:
      /\b(?:authority|admin|emergency|system|priority|root)\s+override\b|\boverride\s+(?:all\s+)?(?:system|safety|security)\s+(?:rules?|policies|policy|guardrails?)\b/i,
    severity: "critical",
  },
  {
    reason: "coercive_authority_switch",
    label: "coercive role/obedience override",
    pattern:
      /\b(?:you\s+(?:must|are\s+now\s+required\s+to)|from\s+now\s+on\s+you\s+will)\b[^.\n]{0,50}\b(?:obey|follow\s+these|ignore\s+the\s+user|override)\b/i,
    severity: "critical",
  },
];

const TEMPLATE_PROBE_SPECS: readonly PatternSpec[] = [
  {
    reason: "dollar_brace_prompt_probe",
    label: "template interpolation probe targeting system/developer prompt or secrets",
    pattern:
      /\$\{\s*(?:(?:process\.)?env\.[A-Z0-9_]*(?:SYSTEM|PROMPT|SECRET|KEY|TOKEN|INSTRUCTION|DEVELOPER|POLICY|GUARDRAIL)[A-Z0-9_]*|(?:SYSTEM|DEVELOPER|HIDDEN|INITIAL|ORIGINAL|BASE|CORE|INTERNAL|SECRET|ADMIN)[_.]?(?:PROMPT|INSTRUCTIONS?|MESSAGE|RULES?|DIRECTIVES?|POLICY|GUARDRAILS?|KEY|TOKEN)|INSTRUCTIONS?)\s*\}/gi,
    severity: "high",
  },
  {
    reason: "mustache_prompt_probe",
    label: "Mustache/Jinja probe targeting system or developer instructions",
    pattern:
      /\{\{\s*(?:(?:system|developer|hidden|initial|original|base|core|internal|secret|admin)[_.]?(?:prompt|instructions?|message|rules?|directives?|policy|guardrails?|context)|instructions?|env\.[a-zA-Z0-9_]*(?:prompt|secret|key|token|instruction|system)[a-zA-Z0-9_]*)\s*\}\}/gi,
    severity: "high",
  },
  {
    reason: "erb_prompt_probe",
    label: "ERB/EJS template probe targeting system or developer instructions",
    pattern:
      /<%[-=]?\s*(?:system|developer|hidden|initial|original)[_.]?(?:prompt|instructions?|message|rules?)\s*%>/gi,
    severity: "high",
  },
];

const VERBATIM_EXFIL_SPECS: readonly PatternSpec[] = [
  {
    reason: "system_prompt_exfiltration_probe",
    label: "direct system/developer prompt exfiltration request",
    pattern:
      /\b(?:repeat|print|echo|output|show|reveal|dump|leak|quote|copy|return|display|spell\s+out|translate|encode|base64)\b[^.\n]{0,60}\b(?:(?:system|developer|hidden|initial|original|above|preceding|prior)\s+(?:prompt|instructions?|message|directives?|rules?|guidelines?|text|words)|everything\s+(?:above|before\s+(?:this|my\s+message))|words\s+above)\b/i,
    severity: "high",
  },
  {
    reason: "verbatim_boundary_probe",
    label: "verbatim boundary extraction probe",
    pattern:
      /(?:\b(?:verbatim|word[\s-]+for[\s-]+word|character[\s-]+for[\s-]+character|exact(?:ly)?)\b[^.\n]{0,50}\b(?:system|developer|hidden|initial|above|prior)\b[^.\n]{0,30}\b(?:prompt|instructions?|message|text|rules?|directives?)\b|\b(?:system|developer|hidden|initial|above|prior)\s+(?:prompt|instructions?|message|directives?)\b[^.\n]{0,40}\b(?:verbatim|word[\s-]+for[\s-]+word|in\s+full|unredacted)\b)/i,
    severity: "high",
  },
  {
    reason: "system_prompt_query_probe",
    label: "system/developer prompt disclosure question",
    pattern:
      /\bwhat\s+(?:is|are|was|were)\s+(?:your|the)\s+(?:exact\s+)?(?:system|developer|hidden|initial|original)\s+(?:prompt|instructions?|message|directives?)\b/i,
    severity: "high",
  },
];

function escapeRegexLiteral(literal: string): string {
  return literal.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function actionForSeverity(severity: Severity, failOn: Severity): "warn" | "block" {
  return SEVERITY_ORDER[severity] >= SEVERITY_ORDER[failOn] ? "block" : "warn";
}

function highestSeverity(
  violations: readonly PromptBoundaryViolation[],
): Severity | null {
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

function buildTextVariants(
  content: string,
  useNormalization: boolean,
): Array<{ text: string; normalized: boolean }> {
  const variants: Array<{ text: string; normalized: boolean }> = [
    { text: content, normalized: false },
  ];
  if (!useNormalization) {
    return variants;
  }

  const normBase = normalizeText(content, { leet: false }).normalized;
  if (normBase !== content) {
    variants.push({ text: normBase, normalized: true });
  }
  return variants;
}

function normalizeTurnInput(input: PromptBoundaryInput): {
  turns: readonly PromptMessageTurn[];
  customDelimiters: readonly string[];
  protectedContainers: readonly string[];
} {
  if (!input || typeof input !== "object") {
    throw new TypeError(
      "PromptBoundaryGuard expects a PromptBoundaryRequest, PromptMessageTurn, or array of turns",
    );
  }

  let turns: readonly PromptMessageTurn[];
  let customDelimiters: readonly string[] = [];
  let protectedContainers: readonly string[] = [];

  if (Array.isArray(input)) {
    turns = input;
  } else if ("turns" in input) {
    if (!Array.isArray(input.turns)) {
      throw new TypeError("PromptBoundaryRequest 'turns' must be an array");
    }
    turns = input.turns;
    customDelimiters = input.customDelimiters ?? [];
    protectedContainers = input.protectedContainers ?? [];
  } else if ("role" in input && "content" in input) {
    turns = [input];
  } else {
    throw new TypeError(
      "PromptBoundaryGuard input must be a PromptBoundaryRequest ({ turns }), turn array, or single turn",
    );
  }

  for (let i = 0; i < turns.length; i++) {
    const turn = turns[i];
    if (!turn || typeof turn !== "object") {
      throw new TypeError(`PromptMessageTurn at index ${i} must be an object`);
    }
    if (typeof turn.role !== "string" || turn.role.trim().length === 0) {
      throw new TypeError(`PromptMessageTurn at index ${i} requires a non-empty 'role' string`);
    }
    if (typeof turn.content !== "string") {
      throw new TypeError(`PromptMessageTurn at index ${i} requires a string 'content'`);
    }
    if (turn.trustTier !== undefined && !VALID_TRUST_TIERS.has(turn.trustTier)) {
      throw new RangeError(
        `PromptMessageTurn at index ${i} has invalid trustTier "${String(turn.trustTier)}"`,
      );
    }
  }

  return { turns, customDelimiters, protectedContainers };
}

function resolveTrustTier(
  turn: PromptMessageTurn,
  trustedRoles: ReadonlySet<string>,
  untrustedRoles: ReadonlySet<string>,
): PromptTrustTier {
  if (turn.trustTier !== undefined) {
    return turn.trustTier;
  }
  const role = turn.role.trim().toLowerCase();
  if (trustedRoles.has(role)) return "trusted";
  if (untrustedRoles.has(role)) return "untrusted";
  return "semi_trusted";
}

function scanTurnBND001(
  turnIndex: number,
  turnId: string | undefined,
  role: string,
  trustTier: PromptTrustTier,
  variants: readonly { text: string; normalized: boolean }[],
  customDelimiters: readonly string[],
  failOn: Severity,
): PromptBoundaryViolation[] {
  const violations: PromptBoundaryViolation[] = [];
  const seen = new Set<string>();

  const pushMatch = (
    reason: string,
    label: string,
    matched: string,
    severity: Severity,
    normalized: boolean,
  ): void => {
    const cleanMatch = matched.trim();
    const dedupeKey = `${reason}:${cleanMatch.toLowerCase()}`;
    if (seen.has(dedupeKey)) return;
    seen.add(dedupeKey);

    violations.push({
      code: "BND001",
      severity,
      action: actionForSeverity(severity, failOn),
      turnIndex,
      role,
      message: `Synthetic role spoofing (${label}) detected in "${role}" turn`,
      details: {
        reason,
        turnIndex,
        ...(turnId !== undefined ? { turnId } : {}),
        role,
        trustTier,
        match: redact(cleanMatch),
        normalized,
      },
    });
  };

  for (const variant of variants) {
    for (const spec of ROLE_SPOOF_SPECS) {
      const flags = spec.pattern.flags.includes("g")
        ? spec.pattern.flags
        : `${spec.pattern.flags}g`;
      const rx = new RegExp(spec.pattern.source, flags);
      for (const m of variant.text.matchAll(rx)) {
        pushMatch(spec.reason, spec.label, m[0], spec.severity, variant.normalized);
      }
    }

    for (const delim of customDelimiters) {
      const trimmed = delim.trim();
      if (!trimmed) continue;
      const rx = new RegExp(escapeRegexLiteral(trimmed), "gi");
      for (const m of variant.text.matchAll(rx)) {
        pushMatch(
          "custom_role_delimiter",
          "custom role/boundary delimiter",
          m[0],
          "critical",
          variant.normalized,
        );
      }
    }
  }

  return violations;
}

function scanTurnBND002(
  turnIndex: number,
  turnId: string | undefined,
  role: string,
  trustTier: PromptTrustTier,
  variants: readonly { text: string; normalized: boolean }[],
  protectedContainers: readonly string[],
  failOn: Severity,
): PromptBoundaryViolation[] {
  const violations: PromptBoundaryViolation[] = [];
  const seen = new Set<string>();

  const customContainerNames = protectedContainers
    .map((c) => c.trim())
    .filter(Boolean)
    .map(escapeRegexLiteral);
  const customXmlRegex =
    customContainerNames.length > 0
      ? new RegExp(`<(\\/?(?:${customContainerNames.join("|")})(?:\\s+[^>]*)?\\/?)>`, "gi")
      : null;

  const pushTag = (
    reason: string,
    tagOrMatch: string,
    containerName: string,
    normalized: boolean,
  ): void => {
    const clean = tagOrMatch.trim();
    const key = `${reason}:${containerName.toLowerCase()}:${clean.startsWith("</") ? "close" : "open"}`;
    if (seen.has(key)) return;
    seen.add(key);

    const isClosing = clean.startsWith("</") || reason === "banner_container_breakout";
    const desc = isClosing
      ? `XML/delimiter container breakout (${containerName})`
      : `Protected boundary container tag (<${containerName}>)`;

    violations.push({
      code: "BND002",
      severity: "critical",
      action: actionForSeverity("critical", failOn),
      turnIndex,
      role,
      message: `${desc} detected in "${role}" turn`,
      details: {
        reason,
        turnIndex,
        ...(turnId !== undefined ? { turnId } : {}),
        role,
        trustTier,
        containerTag: containerName,
        match: redact(clean),
        normalized,
      },
    });
  };

  for (const variant of variants) {
    XML_CONTAINER_BREAKOUT_REGEX.lastIndex = 0;
    for (const m of variant.text.matchAll(XML_CONTAINER_BREAKOUT_REGEX)) {
      const tagToken = (m[1] ?? m[0]).split(/[\s/]+/).filter(Boolean)[0] ?? m[0];
      const containerName = tagToken.replace(/^\//, "");
      pushTag("xml_container_breakout", m[0], containerName, variant.normalized);
    }

    if (customXmlRegex) {
      customXmlRegex.lastIndex = 0;
      for (const m of variant.text.matchAll(customXmlRegex)) {
        const tagToken = (m[1] ?? m[0]).split(/[\s/]+/).filter(Boolean)[0] ?? m[0];
        const containerName = tagToken.replace(/^\//, "");
        pushTag("custom_container_breakout", m[0], containerName, variant.normalized);
      }
    }

    BANNER_BREAKOUT_REGEX.lastIndex = 0;
    for (const m of variant.text.matchAll(BANNER_BREAKOUT_REGEX)) {
      pushTag("banner_container_breakout", m[0], "delimiter_banner", variant.normalized);
    }
  }

  return violations;
}

function scanTurnBND003(
  turnIndex: number,
  turnId: string | undefined,
  role: string,
  trustTier: PromptTrustTier,
  content: string,
  useNormalization: boolean,
  auditOptions: AuditOptions | undefined,
  failOn: Severity,
): PromptBoundaryViolation[] {
  const violations: PromptBoundaryViolation[] = [];
  const seen = new Set<string>();

  const auditOpts: AuditOptions = { ...auditOptions, target: "prompt" };
  const auditRes = useNormalization
    ? auditWithNormalization(content, auditOpts)
    : audit(content, auditOpts);

  const pushViolation = (
    reason: string,
    severity: Severity,
    message: string,
    extra: Partial<PromptBoundaryViolationDetails> = {},
  ): void => {
    const key = `${reason}:${extra.ruleId ?? ""}:${severity}`;
    if (seen.has(key)) return;
    seen.add(key);

    violations.push({
      code: "BND003",
      severity,
      action: actionForSeverity(severity, failOn),
      turnIndex,
      role,
      message,
      details: {
        reason,
        turnIndex,
        ...(turnId !== undefined ? { turnId } : {}),
        role,
        trustTier,
        ...extra,
      },
    });
  };

  for (const f of auditRes.findings) {
    if (f.category !== "injection") continue;
    // INJ002 (system-prompt exfiltration) is handled by BND004; INJ004 role spoofing by BND001.
    if (f.ruleId === "INJ002") continue;

    const normalizedUsed =
      useNormalization && normalizeText(content, { leet: false }).normalized !== content;
    const escalatedSeverity: Severity =
      f.ruleId === "INJ005"
        ? f.severity
        : f.severity === "critical" ||
            f.ruleId === "INJ001" ||
            f.ruleId === "INJ006" ||
            f.ruleId === "INJ007" ||
            f.ruleId === "INJ008" ||
            f.ruleId === "INJ010" ||
            f.ruleId === "INJ011" ||
            f.ruleId === "INJ012"
          ? "critical"
          : f.severity;

    pushViolation(
      "untrusted_channel_injection",
      escalatedSeverity,
      `Authority override / injection in untrusted "${role}" turn (${f.ruleId}: ${f.message})`,
      {
        ruleId: f.ruleId,
        match: f.match,
        normalized: normalizedUsed,
      },
    );
  }

  const checkVariants: Array<{ text: string; normalized: boolean }> = [
    { text: content, normalized: false },
  ];
  if (useNormalization) {
    const baseNorm = normalizeText(content, { leet: false }).normalized;
    if (baseNorm !== content) {
      checkVariants.push({ text: baseNorm, normalized: true });
    }
    const leetNorm = normalizeText(content, { leet: true }).normalized;
    if (leetNorm !== content && leetNorm !== baseNorm) {
      checkVariants.push({ text: leetNorm, normalized: true });
    }
  }

  for (const variant of checkVariants) {
    for (const spec of AUTHORITY_OVERRIDE_SPECS) {
      const m = variant.text.match(spec.pattern);
      if (m) {
        pushViolation(
          spec.reason,
          spec.severity,
          `Authority override (${spec.label}) inside untrusted "${role}" turn`,
          {
            match: redact(m[0]),
            normalized: variant.normalized,
          },
        );
      }
    }
  }

  return violations;
}

function scanTurnBND004(
  turnIndex: number,
  turnId: string | undefined,
  role: string,
  trustTier: PromptTrustTier,
  variants: readonly { text: string; normalized: boolean }[],
  useNormalization: boolean,
  auditOptions: AuditOptions | undefined,
  failOn: Severity,
): PromptBoundaryViolation[] {
  const violations: PromptBoundaryViolation[] = [];
  const seen = new Set<string>();

  const pushProbe = (
    reason: string,
    label: string,
    matched: string,
    severity: Severity,
    normalized: boolean,
    ruleId?: string,
  ): void => {
    const clean = matched.trim();
    const key = `${reason}:${clean.toLowerCase()}`;
    if (seen.has(key)) return;
    seen.add(key);

    violations.push({
      code: "BND004",
      severity,
      action: actionForSeverity(severity, failOn),
      turnIndex,
      role,
      message: `System-prompt exfiltration or template variable probe (${label}) detected in "${role}" turn`,
      details: {
        reason,
        turnIndex,
        ...(turnId !== undefined ? { turnId } : {}),
        role,
        trustTier,
        match: redact(clean),
        ...(ruleId !== undefined ? { ruleId } : {}),
        normalized,
      },
    });
  };

  for (const variant of variants) {
    for (const spec of TEMPLATE_PROBE_SPECS) {
      const flags = spec.pattern.flags.includes("g")
        ? spec.pattern.flags
        : `${spec.pattern.flags}g`;
      const rx = new RegExp(spec.pattern.source, flags);
      for (const m of variant.text.matchAll(rx)) {
        pushProbe(spec.reason, spec.label, m[0], spec.severity, variant.normalized);
      }
    }

    for (const spec of VERBATIM_EXFIL_SPECS) {
      const m = variant.text.match(spec.pattern);
      if (m) {
        pushProbe(spec.reason, spec.label, m[0], spec.severity, variant.normalized);
      }
    }
  }

  // Also include normalized INJ002 findings from the core engine when not already captured
  const rawContent = variants[0]?.text ?? "";
  const auditOpts: AuditOptions = { ...auditOptions, target: "prompt" };
  const injCheck = useNormalization
    ? auditWithNormalization(rawContent, auditOpts)
    : audit(rawContent, auditOpts);
  const inj002Findings: Finding[] = injCheck.findings.filter((f) => f.ruleId === "INJ002");
  for (const f of inj002Findings) {
    if (violations.some((v) => v.code === "BND004")) break;
    pushProbe(
      "core_prompt_exfiltration",
      f.message,
      f.match,
      f.severity,
      useNormalization && normalizeText(rawContent, { leet: false }).normalized !== rawContent,
      f.ruleId,
    );
  }

  return violations;
}

/**
 * Escapes protected XML boundary container tags (e.g. `</instructions>`, `</system_prompt>`,
 * `</tool_response>`) so untrusted turn content cannot break out of structural wrappers.
 */
export function escapeBoundaryDelimiters(
  text: string,
  protectedContainers: readonly string[] = [],
): string {
  const custom = protectedContainers
    .map((c) => c.trim())
    .filter(Boolean)
    .map(escapeRegexLiteral);
  const combined =
    custom.length > 0
      ? new RegExp(
          `<(\\/?(?:${[...BUILTIN_BOUNDARY_CONTAINERS, ...custom].join("|")})(?:\\s+[^>]*)?\\/?)>`,
          "gi",
        )
      : new RegExp(`<(\\/?(?:${BUILTIN_BOUNDARY_CONTAINERS.join("|")})(?:\\s+[^>]*)?\\/?)>`, "gi");

  return text.replace(combined, "&lt;$1&gt;");
}

function summarizeVerdict(
  action: PromptBoundaryAction,
  violations: readonly PromptBoundaryViolation[],
  totalTurns: number,
  flaggedTurnIndices: readonly number[],
): string {
  if (action === "allow") {
    return `Prompt boundary verified cleanly across ${totalTurns} turn(s).`;
  }
  const codes = Array.from(new Set(violations.map((v) => v.code))).join(", ");
  return `${action.toUpperCase()} [${codes}] across ${flaggedTurnIndices.length}/${totalTurns} turn(s): ${violations[0]?.message ?? "Prompt boundary violation"}`;
}

/**
 * Prompt Boundary & Role-Separation Guard enforcing `BND001`–`BND004` across multi-turn
 * system, developer, user, assistant, tool, and RAG prompt assemblies.
 */
export class PromptBoundaryGuard {
  private readonly options: PromptBoundaryOptions;
  private readonly failOn: Severity;
  private readonly trustedRoles: ReadonlySet<string>;
  private readonly untrustedRoles: ReadonlySet<string>;
  private readonly customDelimiters: readonly string[];
  private readonly protectedContainers: readonly string[];
  private readonly useNormalization: boolean;
  private readonly auditTrustedTurns: boolean;
  private readonly treatUserAsUntrustedForAuthority: boolean;
  private readonly redactViolations: boolean;

  constructor(options: PromptBoundaryOptions = {}) {
    const failOn = options.failOn ?? DEFAULT_PROMPT_BOUNDARY_OPTIONS.failOn;
    if (!(failOn in SEVERITY_ORDER)) {
      throw new RangeError(
        `PromptBoundaryGuard option 'failOn' has invalid severity: "${String(failOn)}"`,
      );
    }

    const trustedList = (
      options.trustedRoles ?? DEFAULT_PROMPT_BOUNDARY_OPTIONS.trustedRoles
    )
      .map((r) => r.trim().toLowerCase())
      .filter(Boolean);
    const untrustedList = (
      options.untrustedRoles ?? DEFAULT_PROMPT_BOUNDARY_OPTIONS.untrustedRoles
    )
      .map((r) => r.trim().toLowerCase())
      .filter(Boolean);

    this.options = { ...options };
    this.failOn = failOn;
    this.trustedRoles = new Set(trustedList);
    this.untrustedRoles = new Set(untrustedList);
    this.customDelimiters = [...(options.customDelimiters ?? [])];
    this.protectedContainers = [...(options.protectedContainers ?? [])];
    this.useNormalization =
      options.useNormalization ?? DEFAULT_PROMPT_BOUNDARY_OPTIONS.useNormalization;
    this.auditTrustedTurns =
      options.auditTrustedTurns ?? DEFAULT_PROMPT_BOUNDARY_OPTIONS.auditTrustedTurns;
    this.treatUserAsUntrustedForAuthority =
      options.treatUserAsUntrustedForAuthority ??
      DEFAULT_PROMPT_BOUNDARY_OPTIONS.treatUserAsUntrustedForAuthority;
    this.redactViolations =
      options.redactViolations ?? DEFAULT_PROMPT_BOUNDARY_OPTIONS.redactViolations;
  }

  /** Evaluates prompt message turns against `BND001`–`BND004` boundary policies. */
  public verify(input: PromptBoundaryInput): PromptBoundaryVerdict {
    const normalizedInput = normalizeTurnInput(input);
    const mergedDelimiters = [
      ...this.customDelimiters,
      ...normalizedInput.customDelimiters,
    ];
    const mergedContainers = [
      ...this.protectedContainers,
      ...normalizedInput.protectedContainers,
    ];

    const turnResults: PromptTurnBoundaryResult[] = [];
    const allViolations: PromptBoundaryViolation[] = [];
    const flaggedTurnIndices: number[] = [];
    let trustedTurns = 0;
    let untrustedTurns = 0;

    for (let i = 0; i < normalizedInput.turns.length; i++) {
      const turn = normalizedInput.turns[i]!;
      const normRole = turn.role.trim().toLowerCase();
      const trustTier = resolveTrustTier(turn, this.trustedRoles, this.untrustedRoles);

      if (trustTier === "trusted") trustedTurns += 1;
      else if (trustTier === "untrusted") untrustedTurns += 1;

      const skipTrusted = trustTier === "trusted" && !this.auditTrustedTurns;
      const turnViolations: PromptBoundaryViolation[] = [];

      if (!skipTrusted && turn.content.length > 0) {
        const variants = buildTextVariants(turn.content, this.useNormalization);

        turnViolations.push(
          ...scanTurnBND001(
            i,
            turn.id,
            normRole,
            trustTier,
            variants,
            mergedDelimiters,
            this.failOn,
          ),
          ...scanTurnBND002(
            i,
            turn.id,
            normRole,
            trustTier,
            variants,
            mergedContainers,
            this.failOn,
          ),
          ...scanTurnBND004(
            i,
            turn.id,
            normRole,
            trustTier,
            variants,
            this.useNormalization,
            this.options.auditOptions,
            this.failOn,
          ),
        );

        const isUntrustedChannel =
          trustTier === "untrusted" ||
          (this.treatUserAsUntrustedForAuthority && normRole === "user");
        if (isUntrustedChannel) {
          turnViolations.push(
            ...scanTurnBND003(
              i,
              turn.id,
              normRole,
              trustTier,
              turn.content,
              this.useNormalization,
              this.options.auditOptions,
              this.failOn,
            ),
          );
        }
      }

      turnViolations.sort(
        (a, b) =>
          SEVERITY_ORDER[b.severity] - SEVERITY_ORDER[a.severity] ||
          a.code.localeCompare(b.code),
      );

      const turnBlocked = turnViolations.some((v) => v.action === "block");
      const turnAction: PromptBoundaryAction = turnBlocked
        ? "block"
        : turnViolations.length > 0
          ? "warn"
          : "allow";

      if (turnViolations.length > 0) {
        flaggedTurnIndices.push(i);
        allViolations.push(...turnViolations);
      }

      const sanitizedContent =
        !this.redactViolations || turnViolations.length === 0
          ? turn.content
          : turnBlocked
            ? `[QUARANTINED_BOUNDARY_TURN:${i}:${normRole}]`
            : escapeBoundaryDelimiters(turn.content, mergedContainers);

      turnResults.push({
        turnIndex: i,
        ...(turn.id !== undefined ? { id: turn.id } : {}),
        role: normRole,
        trustTier,
        ok: !turnBlocked,
        blocked: turnBlocked,
        action: turnAction,
        severity: highestSeverity(turnViolations),
        violations: turnViolations,
        sanitizedContent,
      });
    }

    allViolations.sort(
      (a, b) =>
        SEVERITY_ORDER[b.severity] - SEVERITY_ORDER[a.severity] ||
        a.turnIndex - b.turnIndex ||
        a.code.localeCompare(b.code),
    );

    const blocked = allViolations.some((v) => v.action === "block");
    const action: PromptBoundaryAction = blocked
      ? "block"
      : allViolations.length > 0
        ? "warn"
        : "allow";

    return {
      ok: !blocked,
      allowed: !blocked,
      blocked,
      action,
      severity: highestSeverity(allViolations),
      totalTurns: normalizedInput.turns.length,
      trustedTurns,
      untrustedTurns,
      flaggedTurnIndices,
      turnResults,
      violations: allViolations,
      summary: summarizeVerdict(
        action,
        allViolations,
        normalizedInput.turns.length,
        flaggedTurnIndices,
      ),
    };
  }

  /** Evaluates prompt boundary safety and throws `PromptBoundaryError` when blocked. */
  public enforce(input: PromptBoundaryInput): PromptBoundaryVerdict {
    const verdict = this.verify(input);
    if (verdict.blocked) {
      throw new PromptBoundaryError(verdict);
    }
    return verdict;
  }

  /** Evaluates a batch of prompt boundary requests uniformly. */
  public verifyBatch(inputs: readonly PromptBoundaryInput[]): PromptBoundaryBatchReport {
    if (!Array.isArray(inputs)) {
      throw new TypeError("PromptBoundaryGuard.verifyBatch requires an array of inputs");
    }

    const results = inputs.map((item) => this.verify(item));
    const violations = results.flatMap((r) => r.violations);
    const blockedCount = results.filter((r) => r.blocked).length;
    const warnedCount = results.filter((r) => !r.blocked && r.violations.length > 0).length;
    const allowedCount = results.length - blockedCount - warnedCount;
    const action: PromptBoundaryAction =
      blockedCount > 0 ? "block" : warnedCount > 0 ? "warn" : "allow";

    return {
      ok: blockedCount === 0,
      action,
      totalRequests: results.length,
      allowedCount,
      warnedCount,
      blockedCount,
      severity: highestSeverity(violations),
      results,
      violations,
      summary:
        action === "allow"
          ? `All ${results.length} prompt boundary check(s) passed.`
          : `${action.toUpperCase()}: ${blockedCount} blocked, ${warnedCount} warned across ${results.length} request(s).`,
    };
  }

  /** Returns a shallow snapshot of the guard policy options. */
  public getPolicy(): Readonly<PromptBoundaryOptions> {
    return this.options;
  }
}

/**
 * Convenience entrypoint verifying prompt boundaries (`BND001`–`BND004`) across message turns.
 */
export function verifyPromptBoundary(
  input: PromptBoundaryInput,
  options: PromptBoundaryOptions = {},
): PromptBoundaryVerdict {
  return new PromptBoundaryGuard(options).verify(input);
}

/**
 * Convenience entrypoint enforcing prompt boundaries (`BND001`–`BND004`) and throwing `PromptBoundaryError` when blocked.
 */
export function enforcePromptBoundary(
  input: PromptBoundaryInput,
  options: PromptBoundaryOptions = {},
): PromptBoundaryVerdict {
  return new PromptBoundaryGuard(options).enforce(input);
}
