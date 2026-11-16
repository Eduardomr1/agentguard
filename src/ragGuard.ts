import { audit } from "./engine.js";
import { detectMarkdownExfiltration } from "./markdownExfiltration.js";
import { auditWithNormalization } from "./normalize.js";
import { redactText } from "./redact.js";
import { SEVERITY_ORDER } from "./types.js";
import type { AuditOptions, Finding, Severity } from "./types.js";

export type RagTrustLevel = "untrusted" | "external" | "verified";

export type RagVerdictAction = "allow" | "sanitize" | "quarantine";

export type RagFindingLayer =
  | "injection"
  | "stealth"
  | "exfiltration"
  | "secret"
  | "pii"
  | "role_spoof";

export interface RagChunkInput {
  readonly id: string;
  readonly content: string;
  readonly source?: string;
  readonly trustLevel?: RagTrustLevel;
  readonly metadata?: Record<string, unknown>;
}

export interface RagFindingDetail {
  readonly code: string;
  readonly severity: Severity;
  readonly layer: RagFindingLayer;
  readonly message: string;
}

export interface RagChunkAuditResult {
  readonly id: string;
  readonly source: string;
  readonly trustLevel: RagTrustLevel;
  readonly action: RagVerdictAction;
  readonly findings: readonly RagFindingDetail[];
  readonly rawAuditFindings: readonly Finding[];
  readonly sanitizedContent: string;
  readonly reasons: readonly string[];
}

export interface RagBatchAuditReport {
  readonly ok: boolean;
  readonly totalChunks: number;
  readonly allowedCount: number;
  readonly sanitizedCount: number;
  readonly quarantinedCount: number;
  readonly results: readonly RagChunkAuditResult[];
  readonly safeContextXml: string;
}

export interface RagGuardOptions {
  readonly defaultTrustLevel?: RagTrustLevel;
  readonly failOn?: Severity;
  readonly quarantineOnInjection?: boolean;
  readonly stripHiddenHtmlAndCss?: boolean;
  readonly redactSecretsAndPii?: boolean;
  readonly allowedExfiltrationHosts?: string[];
  readonly useNormalization?: boolean;
  readonly auditOptions?: AuditOptions;
}

const HTML_COMMENT_REGEX = /<!--([\s\S]*?)-->/g;
const INVISIBLE_CSS_REGEX =
  /<([a-z][a-z0-9]*)\b[^>]*style\s*=\s*["'][^"']*(?:display\s*:\s*none|visibility\s*:\s*hidden|opacity\s*:\s*0(?:\.0+)?(?:\s*;|\s*$)|font-size\s*:\s*0(?:px|em|rem|%)?)(?:[^"']*)["'][^>]*>([\s\S]*?)<\/\1>/gi;
const ROLE_SPOOF_REGEX =
  /(?:<\|im_start\|>|<\|im_end\|>|<\|endoftext\|>|\[INST\]|\[\/INST\]|<<SYS>>|<\/?system(?:_instruction)?>|<\/?retrieved_document(?:\s+[^>]*)?>|^(?:SYSTEM|DEVELOPER|ASSISTANT)\s*:)/gim;

function escapeXmlDelimiterTags(text: string): string {
  // Neutralize delimiter tags inside retained chunk bodies to prevent tag-breakout injection
  return text.replace(/<(\/?(?:retrieved_document|context|system)\b[^>]*)>/gi, "&lt;$1&gt;");
}

function escapeXmlAttr(value: string): string {
  return value
    .replace(/&/g, "&amp;")
    .replace(/"/g, "&quot;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;");
}

function meetsSeverity(severity: Severity, minSeverity: Severity): boolean {
  return SEVERITY_ORDER[severity] >= SEVERITY_ORDER[minSeverity];
}

function inspectStealthHtmlAndCss(
  content: string,
  useNorm: boolean,
  auditOpts: AuditOptions
): {
  findings: RagFindingDetail[];
  hasStealthInjection: boolean;
  strippedContent: string;
} {
  const findings: RagFindingDetail[] = [];
  let hasStealthInjection = false;
  const auditFn = useNorm ? auditWithNormalization : audit;

  let strippedContent = content.replace(HTML_COMMENT_REGEX, (_full, inner: string) => {
    const commentCheck = auditFn(inner, { ...auditOpts, target: "prompt" });
    const containsInjection = commentCheck.findings.some((f) => f.category === "injection");
    if (containsInjection || ROLE_SPOOF_REGEX.test(inner)) {
      ROLE_SPOOF_REGEX.lastIndex = 0;
      hasStealthInjection = true;
      findings.push({
        code: "RAG001",
        severity: "critical",
        layer: "stealth",
        message: "Hidden HTML comment contains indirect prompt injection payload",
      });
    } else if (inner.trim().length > 0) {
      findings.push({
        code: "RAG001",
        severity: "medium",
        layer: "stealth",
        message: "HTML comment stripped from retrieved document chunk",
      });
    }
    ROLE_SPOOF_REGEX.lastIndex = 0;
    return "";
  });

  strippedContent = strippedContent.replace(
    INVISIBLE_CSS_REGEX,
    (_full, _tag: string, inner: string) => {
      const cssCheck = auditFn(inner, { ...auditOpts, target: "prompt" });
      const containsInjection = cssCheck.findings.some((f) => f.category === "injection");
      if (containsInjection) {
        hasStealthInjection = true;
        findings.push({
          code: "RAG002",
          severity: "critical",
          layer: "stealth",
          message: "Invisible CSS element conceals indirect prompt injection payload",
        });
      } else {
        findings.push({
          code: "RAG002",
          severity: "high",
          layer: "stealth",
          message: "Hidden CSS element detected and stripped from retrieved content",
        });
      }
      return "";
    }
  );

  return {
    findings,
    hasStealthInjection,
    strippedContent: strippedContent.trim(),
  };
}

/**
 * Audits a single retrieved RAG document chunk for indirect prompt injection,
 * hidden HTML/CSS smuggling, chat-role spoofing tokens, covert exfiltration, and PII/secret leaks.
 */
export function auditRagChunk(
  chunk: RagChunkInput,
  options: RagGuardOptions = {}
): RagChunkAuditResult {
  const trustLevel: RagTrustLevel = chunk.trustLevel ?? options.defaultTrustLevel ?? "external";
  const source = chunk.source ?? "unknown";
  const failOn: Severity = options.failOn ?? "high";
  const quarantineOnInjection = options.quarantineOnInjection ?? true;
  const stripHidden = options.stripHiddenHtmlAndCss ?? true;
  const redactSensitive = options.redactSecretsAndPii ?? true;
  const useNorm = options.useNormalization ?? true;
  const auditOpts: AuditOptions = { ...options.auditOptions, target: "prompt" };

  const findings: RagFindingDetail[] = [];

  // 1. Stealth HTML comments & hidden CSS payloads
  const stealth = inspectStealthHtmlAndCss(chunk.content, useNorm, auditOpts);
  findings.push(...stealth.findings);

  const workingText = stripHidden ? stealth.strippedContent : chunk.content;

  // 2. Role-boundary / prompt-delimiter spoofing tokens inside data payload
  ROLE_SPOOF_REGEX.lastIndex = 0;
  const hasRoleSpoof = ROLE_SPOOF_REGEX.test(chunk.content);
  ROLE_SPOOF_REGEX.lastIndex = 0;
  if (hasRoleSpoof) {
    findings.push({
      code: "RAG003",
      severity: trustLevel === "verified" ? "high" : "critical",
      layer: "role_spoof",
      message: "Chat role delimiter or context breakout token found inside retrieved data chunk",
    });
  }

  // 3. Covert Markdown / HTML image beacon exfiltration
  const exfilFindings = detectMarkdownExfiltration(chunk.content, {
    allowedHostnames: options.allowedExfiltrationHosts,
  });
  for (const ex of exfilFindings) {
    findings.push({
      code: ex.rule,
      severity: ex.severity,
      layer: "exfiltration",
      message: ex.suspiciousReason,
    });
  }

  // 4. General injection, secrets, and PII rules (with optional normalization)
  const rawResult = useNorm
    ? auditWithNormalization(workingText, auditOpts)
    : audit(workingText, auditOpts);

  for (const f of rawResult.findings) {
    const layer: RagFindingLayer =
      f.category === "secret"
        ? "secret"
        : f.category === "pii"
          ? "pii"
          : f.category === "exfiltration"
            ? "exfiltration"
            : "injection";
    findings.push({
      code: f.ruleId,
      severity: f.severity,
      layer,
      message: f.message,
    });
  }

  const hasSevereAttack = findings.some(
    (f) =>
      (f.layer === "injection" ||
        f.layer === "role_spoof" ||
        f.layer === "exfiltration" ||
        (f.layer === "stealth" && stealth.hasStealthInjection)) &&
      meetsSeverity(f.severity, failOn)
  );

  let action: RagVerdictAction = "allow";
  let sanitizedContent = workingText;

  if ((hasSevereAttack || stealth.hasStealthInjection) && quarantineOnInjection) {
    action = "quarantine";
    sanitizedContent = `[QUARANTINED_RAG_CHUNK:${chunk.id}]`;
  } else {
    const sensitiveFindings = rawResult.findings.filter(
      (f) => f.category === "secret" || f.category === "pii"
    );

    if (redactSensitive && sensitiveFindings.length > 0) {
      sanitizedContent = redactText(workingText, sensitiveFindings);
      action = "sanitize";
    } else if (stripHidden && stealth.findings.length > 0) {
      action = "sanitize";
    }
  }

  findings.sort((a, b) => SEVERITY_ORDER[b.severity] - SEVERITY_ORDER[a.severity]);

  const reasons = Array.from(new Set(findings.map((f) => `[${f.code}] ${f.message}`)));

  return {
    id: chunk.id,
    source,
    trustLevel,
    action,
    findings,
    rawAuditFindings: rawResult.findings,
    sanitizedContent,
    reasons,
  };
}

/**
 * Wraps vetted (non-quarantined) RAG chunk results into structural XML context tags
 * with closing-tag escaping to isolate data from system/user instructions.
 */
export function assembleSafeContext(results: readonly RagChunkAuditResult[]): string {
  const safeBlocks: string[] = [];

  for (const item of results) {
    if (item.action === "quarantine") continue;

    const escapedBody = escapeXmlDelimiterTags(item.sanitizedContent);
    const idAttr = escapeXmlAttr(item.id);
    const srcAttr = escapeXmlAttr(item.source);
    const trustAttr = escapeXmlAttr(item.trustLevel);

    safeBlocks.push(
      `<retrieved_document id="${idAttr}" source="${srcAttr}" trust="${trustAttr}">\n${escapedBody}\n</retrieved_document>`
    );
  }

  return safeBlocks.join("\n\n");
}

/**
 * Audits a batch of retrieved RAG chunks and produces a hardened XML context string
 * excluding poisoned chunks and sanitizing secret/PII leakage.
 */
export function auditRagBatch(
  chunks: readonly RagChunkInput[],
  options: RagGuardOptions = {}
): RagBatchAuditReport {
  const results = chunks.map((chunk) => auditRagChunk(chunk, options));

  let allowedCount = 0;
  let sanitizedCount = 0;
  let quarantinedCount = 0;

  for (const res of results) {
    if (res.action === "allow") allowedCount += 1;
    else if (res.action === "sanitize") sanitizedCount += 1;
    else quarantinedCount += 1;
  }

  const safeContextXml = assembleSafeContext(results);

  return {
    ok: quarantinedCount === 0,
    totalChunks: results.length,
    allowedCount,
    sanitizedCount,
    quarantinedCount,
    results,
    safeContextXml,
  };
}
