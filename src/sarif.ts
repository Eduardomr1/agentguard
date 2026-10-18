import crypto from "node:crypto";
import { defaultRules } from "./engine.js";
import type { AuditResult, Finding, Rule, Severity } from "./types.js";

const LEVEL: Record<Severity, string> = {
  low: "note",
  medium: "warning",
  high: "error",
  critical: "error",
};

const SECURITY_SEVERITY: Record<Severity, string> = {
  low: "3.0",
  medium: "5.5",
  high: "8.0",
  critical: "9.5",
};

export interface SarifInputEntry {
  readonly uri: string;
  readonly result: AuditResult;
}

export interface ToSarifOptions {
  readonly rules?: readonly Rule[];
  readonly toolVersion?: string;
}

function fingerprintFinding(uri: string, finding: Finding): string {
  return crypto
    .createHash("sha256")
    .update(`${finding.ruleId}:${uri}:${finding.start}:${finding.end}:${finding.match}`, "utf8")
    .digest("hex")
    .slice(0, 32);
}

function buildRuleMetadata(
  findings: readonly Finding[],
  ruleCatalog: readonly Rule[],
) {
  const catalogById = new Map<string, Rule>(ruleCatalog.map((r) => [r.id, r]));
  const seen = new Map<string, Finding>();
  for (const f of findings) {
    if (!seen.has(f.ruleId)) seen.set(f.ruleId, f);
  }

  return Array.from(seen.entries()).map(([id, sample]) => {
    const rule = catalogById.get(id);
    const sev = rule?.severity ?? sample.severity;
    const category = rule?.category ?? sample.category;
    const description = rule?.description ?? sample.message;
    return {
      id,
      name: id,
      shortDescription: { text: description },
      defaultConfiguration: { level: LEVEL[sev] },
      properties: {
        category,
        severity: sev,
        "security-severity": SECURITY_SEVERITY[sev],
        tags: ["security", "llm", category],
      },
    };
  });
}

function mapFindingsToResults(uri: string, findings: readonly Finding[]) {
  return findings.map((f) => ({
    ruleId: f.ruleId,
    level: LEVEL[f.severity],
    message: { text: `${f.message} (${f.match})` },
    partialFingerprints: {
      primaryLocationLineHash: fingerprintFinding(uri, f),
    },
    locations: [
      {
        physicalLocation: {
          artifactLocation: { uri },
          region: { charOffset: f.start, charLength: Math.max(0, f.end - f.start) },
        },
      },
    ],
  }));
}

/**
 * Convert multiple named audit results into a single consolidated SARIF 2.1.0 log.
 */
export function toSarifReport(
  entries: readonly SarifInputEntry[],
  options: ToSarifOptions = {},
) {
  const catalog = options.rules ?? defaultRules;
  const allFindings = entries.flatMap((e) => e.result.findings);
  const rules = buildRuleMetadata(allFindings, catalog);
  const results = entries.flatMap((e) => mapFindingsToResults(e.uri, e.result.findings));

  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "AgentGuard",
            ...(options.toolVersion ? { version: options.toolVersion } : {}),
            rules,
          },
        },
        results,
      },
    ],
  };
}

/** Convert an audit result to a SARIF 2.1.0 log (for GitHub code scanning etc.). */
export function toSarif(
  result: AuditResult,
  uri = "input.txt",
  options: ToSarifOptions = {},
) {
  return toSarifReport([{ uri, result }], options);
}
