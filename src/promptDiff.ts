import crypto from "node:crypto";
import { audit } from "./engine.js";
import { SEVERITY_ORDER } from "./types.js";
import type { AuditOptions, AuditResult, Finding, Severity } from "./types.js";

export interface AuditDiffSummary {
  readonly baselineCount: number;
  readonly targetCount: number;
  readonly newCount: number;
  readonly resolvedCount: number;
  readonly unchangedCount: number;
  readonly baselineScore: number;
  readonly targetScore: number;
  readonly scoreDelta: number;
  readonly regressionDetected: boolean;
}

export interface AuditDiffResult {
  readonly ok: boolean;
  readonly failOn: Severity;
  readonly newFindings: readonly Finding[];
  readonly resolvedFindings: readonly Finding[];
  readonly unchangedFindings: readonly Finding[];
  readonly severityCountsNew: Readonly<Record<Severity, number>>;
  readonly severityCountsResolved: Readonly<Record<Severity, number>>;
  readonly summary: AuditDiffSummary;
}

const SEVERITY_PENALTY: Record<Severity, number> = {
  low: 5,
  medium: 12,
  high: 25,
  critical: 40,
};

/** Compute a 0-100 security score for an audit result. */
export function scoreAuditResult(result: AuditResult): number {
  let penalty = 0;
  for (const f of result.findings) {
    penalty += SEVERITY_PENALTY[f.severity];
  }
  return Math.max(0, 100 - penalty);
}

/**
 * Produce a stable occurrence-indexed fingerprint for a finding so identical
 * rules/matches can be compared across baseline and target revisions even when offsets shift.
 */
export function fingerprintAuditFinding(finding: Finding, occurrenceIndex: number): string {
  return crypto
    .createHash("sha256")
    .update(`${finding.ruleId}|${finding.category}|${finding.match}|${occurrenceIndex}`, "utf8")
    .digest("hex")
    .slice(0, 24);
}

function indexFindings(findings: readonly Finding[]): Map<string, Finding> {
  const occurrences = new Map<string, number>();
  const indexed = new Map<string, Finding>();
  for (const f of findings) {
    const baseKey = `${f.ruleId}|${f.category}|${f.match}`;
    const idx = occurrences.get(baseKey) ?? 0;
    occurrences.set(baseKey, idx + 1);
    indexed.set(fingerprintAuditFinding(f, idx), f);
  }
  return indexed;
}

function countBySeverity(findings: readonly Finding[]): Record<Severity, number> {
  const counts: Record<Severity, number> = { low: 0, medium: 0, high: 0, critical: 0 };
  for (const f of findings) counts[f.severity]++;
  return counts;
}

/**
 * Compare a baseline `AuditResult` against a target `AuditResult` to isolate newly introduced
 * security regressions from pre-existing baseline findings.
 */
export function diffAuditResults(
  baseline: AuditResult,
  target: AuditResult,
  failOn: Severity = "high",
): AuditDiffResult {
  const baseMap = indexFindings(baseline.findings);
  const targetMap = indexFindings(target.findings);

  const newFindings: Finding[] = [];
  const unchangedFindings: Finding[] = [];
  const resolvedFindings: Finding[] = [];

  for (const [fp, finding] of targetMap.entries()) {
    if (baseMap.has(fp)) {
      unchangedFindings.push(finding);
    } else {
      newFindings.push(finding);
    }
  }

  for (const [fp, finding] of baseMap.entries()) {
    if (!targetMap.has(fp)) {
      resolvedFindings.push(finding);
    }
  }

  const baselineScore = scoreAuditResult(baseline);
  const targetScore = scoreAuditResult(target);
  const regressionDetected = newFindings.some(
    (f) => SEVERITY_ORDER[f.severity] >= SEVERITY_ORDER[failOn],
  );

  return {
    ok: !regressionDetected,
    failOn,
    newFindings,
    resolvedFindings,
    unchangedFindings,
    severityCountsNew: countBySeverity(newFindings),
    severityCountsResolved: countBySeverity(resolvedFindings),
    summary: {
      baselineCount: baseline.findings.length,
      targetCount: target.findings.length,
      newCount: newFindings.length,
      resolvedCount: resolvedFindings.length,
      unchangedCount: unchangedFindings.length,
      baselineScore,
      targetScore,
      scoreDelta: targetScore - baselineScore,
      regressionDetected,
    },
  };
}

/**
 * Audit and diff two raw text snapshots (e.g. prompt revisions or template PRs).
 */
export function diffTexts(
  baselineText: string,
  targetText: string,
  options: AuditOptions & { failOn?: Severity } = {},
): AuditDiffResult {
  const { failOn = "high", ...auditOpts } = options;
  const baseline = audit(baselineText, auditOpts);
  const target = audit(targetText, auditOpts);
  return diffAuditResults(baseline, target, failOn);
}

/**
 * Format an `AuditDiffResult` as a concise terminal summary.
 */
export function formatAuditDiffTerminal(diff: AuditDiffResult): string {
  const { summary } = diff;
  const deltaSign = summary.scoreDelta > 0 ? `+${summary.scoreDelta}` : `${summary.scoreDelta}`;
  const lines = [
    "=== AgentGuard Audit Diff ===",
    `Status: ${diff.ok ? "PASS (no new regressions)" : `FAIL (new findings >= ${diff.failOn})`}`,
    `Score: ${summary.baselineScore} -> ${summary.targetScore} (${deltaSign})`,
    `Findings: baseline=${summary.baselineCount}, target=${summary.targetCount} | new=${summary.newCount}, resolved=${summary.resolvedCount}, unchanged=${summary.unchangedCount}`,
  ];
  for (const f of diff.newFindings) {
    lines.push(`+ [${f.severity.toUpperCase()}] ${f.ruleId} ${f.message} (${f.match})`);
  }
  for (const f of diff.resolvedFindings) {
    lines.push(`- [${f.severity.toUpperCase()}] ${f.ruleId} ${f.message} (${f.match})`);
  }
  return lines.join("\n");
}

/**
 * Format an `AuditDiffResult` as a Markdown pull-request regression summary.
 */
export function formatAuditDiffMarkdown(diff: AuditDiffResult): string {
  const { summary } = diff;
  const deltaSign = summary.scoreDelta > 0 ? `+${summary.scoreDelta}` : `${summary.scoreDelta}`;
  const lines = [
    "## AgentGuard Security Diff",
    "",
    `- **Verdict:** ${diff.ok ? "PASS" : `FAIL (new findings >= ${diff.failOn})`}`,
    `- **Security Score:** ${summary.baselineScore} -> ${summary.targetScore} (${deltaSign})`,
    `- **New:** ${summary.newCount} | **Resolved:** ${summary.resolvedCount} | **Unchanged:** ${summary.unchangedCount}`,
    "",
  ];

  if (diff.newFindings.length > 0) {
    lines.push("### New Findings", "");
    lines.push("| Severity | Rule | Message | Snippet |");
    lines.push("|---|---|---|---|");
    for (const f of diff.newFindings) {
      lines.push(`| ${f.severity} | ${f.ruleId} | ${f.message} | \`${f.match}\` |`);
    }
    lines.push("");
  }

  if (diff.resolvedFindings.length > 0) {
    lines.push("### Resolved Findings", "");
    for (const f of diff.resolvedFindings) {
      lines.push(`- \`${f.ruleId}\` (${f.severity}): ${f.message}`);
    }
    lines.push("");
  }

  return lines.join("\n");
}
