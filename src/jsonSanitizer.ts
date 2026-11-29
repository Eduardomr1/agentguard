import { audit, defaultRules } from "./engine.js";
import { detectMarkdownExfiltration } from "./markdownExfiltration.js";
import { auditWithNormalization } from "./normalize.js";
import { applyPolicy } from "./policy.js";
import { maskValue, redactText } from "./redact.js";
import type { RedactionStyle } from "./redact.js";
import { redact } from "./rules/util.js";
import { SEVERITY_ORDER } from "./types.js";
import type {
  AuditOptions,
  Category,
  Finding,
  PolicyConfig,
  Rule,
  Severity,
  Target,
} from "./types.js";

export type JsonFindingLocation = "value" | "key";

export type JsonInjectionAction = "quarantine" | "redact" | "preserve";

export interface JsonFinding {
  readonly path: string;
  readonly location: JsonFindingLocation;
  readonly ruleId: string;
  readonly category: Category;
  readonly severity: Severity;
  readonly message: string;
  /** Redacted snippet of the match (never the raw secret). */
  readonly match: string;
  readonly start: number;
  readonly end: number;
}

export interface JsonAuditOptions {
  /** Override rule target ("prompt" | "output" | "tool"). When omitted, checks prompt + secret/PII + injection + exfiltration rules. */
  readonly target?: Target;
  readonly rules?: Rule[];
  readonly disable?: string[];
  readonly policy?: PolicyConfig;
  /** Minimum severity that marks `ok` / `passed` as false. Default: "low". */
  readonly failOn?: Severity;
  /** Enable homoglyph, zero-width, and leetspeak deobfuscation. Default: true. */
  readonly normalize?: boolean;
  /** Inspect object property keys in addition to string values. Default: true. */
  readonly inspectKeys?: boolean;
  /** Detect unprefixed secrets assigned to sensitive credential keys (e.g. apiKey, password). Default: true. */
  readonly detectContextualSecrets?: boolean;
  /** Maximum recursion depth before halting traversal safely. Default: 64. */
  readonly maxDepth?: number;
}

export interface JsonSanitizeOptions extends JsonAuditOptions {
  /** Redaction masking style for secret/PII spans. Default: "tag". */
  readonly style?: RedactionStyle;
  /** Finding categories redacted at span level. Default: ["secret", "pii"]. */
  readonly redactCategories?: Category[];
  /** Minimum severity threshold for applying redaction/sanitization. */
  readonly minSeverity?: Severity;
  /** Strategy for sanitizing indirect prompt injections and exfiltration payloads. Default: "quarantine". */
  readonly injectionAction?: JsonInjectionAction;
  /** Replacement marker emitted when a circular reference is encountered. Default: "[Circular]". */
  readonly circularPlaceholder?: string;
  /** Optional custom formatter for span redaction. */
  readonly customReplacement?: (finding: Finding, rawMatch: string, path: string) => string;
}

export interface JsonAuditResult {
  readonly ok: boolean;
  readonly passed: boolean;
  readonly failOn: Severity;
  readonly findings: readonly JsonFinding[];
  readonly findingCount: number;
  readonly pathsWithFindings: readonly string[];
  readonly inspectedStringCount: number;
  readonly inspectedNodeCount: number;
  readonly maxDepthReached: number;
  readonly hasCircularReferences: boolean;
  readonly circularPaths: readonly string[];
  readonly truncatedPaths: readonly string[];
  readonly severityCounts: Readonly<Record<Severity, number>>;
}

export interface JsonSanitizeResult<T = unknown> {
  readonly value: T;
  readonly ok: boolean;
  readonly sanitizedCount: number;
  readonly redactedCount: number;
  readonly quarantinedCount: number;
  readonly findings: readonly JsonFinding[];
  readonly modifiedPaths: readonly string[];
  readonly circularPaths: readonly string[];
  readonly hasCircularReferences: boolean;
  readonly audit: JsonAuditResult;
}

const VALID_JSONPATH_IDENT = /^[A-Za-z_$][A-Za-z0-9_$]*$/;

const SENSITIVE_KEY_NAME_REGEX =
  /^(?:api[_-]?key|secret(?:[_-]?key)?|access[_-]?token|refresh[_-]?token|auth(?:orization)?[_-]?token|bearer[_-]?token|client[_-]?secret|private[_-]?key|signing[_-]?key|encryption[_-]?key|service[_-]?role[_-]?key|passw(?:or)?d|passphrase|secret|token|credential(?:s)?)$/i;

const PLACEHOLDER_SECRET_REGEX =
  /^(?:\$\{[^}]+\}|<[^>]+>|\[REDACTED:[A-Z0-9_-]+\]|\[QUARANTINED:[^\]]+\]|(?:your|example|sample|dummy|fake|placeholder)[_-]+(?:api[_-]?key|secret|token|passw(?:or)?d|key|value|credential)s?(?:[_-]*here)?|(?:placeholder|changeme|replace[_-]?me|insert[_-]?here|redacted|none|null|undefined)[_-]*|\*+|x+|0+)$/i;

const DEFAULT_MAX_DEPTH = 64;

/**
 * Formats a canonical JSONPath child segment onto a base path (e.g., `$.user.credentials.apiKey` or `$.items[0]`).
 */
export function formatJsonPath(basePath: string, keyOrIndex: string | number): string {
  if (typeof keyOrIndex === "number") {
    return `${basePath}[${keyOrIndex}]`;
  }
  if (VALID_JSONPATH_IDENT.test(keyOrIndex)) {
    return `${basePath}.${keyOrIndex}`;
  }
  const escaped = keyOrIndex
    .replace(/\\/g, "\\\\")
    .replace(/"/g, '\\"');
  return `${basePath}["${escaped}"]`;
}

function normalizeKeyForMatch(key: string): string {
  return key
    .replace(/([a-z0-9])([A-Z])/g, "$1_$2")
    .replace(/[-\s]+/g, "_")
    .toLowerCase();
}

function hasMixedCharacterClasses(value: string): boolean {
  let classes = 0;
  if (/[a-z]/.test(value)) classes += 1;
  if (/[A-Z]/.test(value)) classes += 1;
  if (/[0-9]/.test(value)) classes += 1;
  if (/[^A-Za-z0-9]/.test(value)) classes += 1;
  return classes >= 2;
}

function detectContextualKeySecret(
  key: string,
  value: string,
  existingFindings: readonly Finding[],
  disabled: ReadonlySet<string>,
  policy?: PolicyConfig,
): Finding | null {
  if (disabled.has("SEC008")) return null;
  if (
    existingFindings.some(
      (f) => f.category === "secret" && SEVERITY_ORDER[f.severity] >= SEVERITY_ORDER.high,
    )
  ) {
    return null;
  }

  const normalizedKey = normalizeKeyForMatch(key);
  if (!SENSITIVE_KEY_NAME_REGEX.test(normalizedKey)) return null;

  const trimmed = value.trim();
  if (trimmed.length < 12 || /\s/.test(trimmed)) return null;
  if (PLACEHOLDER_SECRET_REGEX.test(trimmed)) return null;
  if (!hasMixedCharacterClasses(trimmed)) return null;

  const candidate: Finding = {
    ruleId: "SEC008",
    category: "secret",
    severity: "high",
    message: `Credential value stored under sensitive JSON key "${key}"`,
    match: redact(value),
    start: 0,
    end: value.length,
  };

  if (!policy) return candidate;
  const filtered = applyPolicy(value, [candidate], policy);
  return filtered[0] ?? null;
}

function inspectStringValue(
  text: string,
  options: JsonAuditOptions,
  disabled: ReadonlySet<string>,
  keyName?: string,
): Finding[] {
  if (text.length === 0) return [];

  const useNorm = options.normalize ?? true;
  const auditTarget: Target = options.target ?? "prompt";
  const baseAuditOpts: AuditOptions = {
    target: auditTarget,
    rules: options.rules,
    disable: options.disable,
    policy: options.policy,
  };

  const primary = useNorm
    ? auditWithNormalization(text, baseAuditOpts)
    : audit(text, baseAuditOpts);

  const collected: Finding[] = [...primary.findings];
  const seen = new Set<string>(
    collected.map((f) => `${f.ruleId}:${f.start}:${f.end}`),
  );

  const pushUnique = (finding: Finding): void => {
    const key = `${finding.ruleId}:${finding.start}:${finding.end}`;
    if (!seen.has(key)) {
      seen.add(key);
      collected.push(finding);
    }
  };

  // When target is not explicitly locked to "prompt" or "tool", also inspect output-only exfiltration vectors
  // (INJ009, EXF001, CAN001) without enabling noisy toolCallRules on benign localhost URLs.
  if (options.target === undefined) {
    const extraOutputRules = (options.rules ?? defaultRules).filter(
      (r) =>
        !r.targets.includes("prompt") &&
        (r.category === "injection" || r.category === "exfiltration") &&
        !disabled.has(r.id),
    );
    if (extraOutputRules.length > 0) {
      const extraResult = audit(text, {
        target: "output",
        rules: extraOutputRules,
        disable: options.disable,
        policy: options.policy,
      });
      for (const f of extraResult.findings) {
        pushUnique(f);
      }
    }

    if (!disabled.has("EXF001")) {
      const mdExfil = detectMarkdownExfiltration(text);
      for (const ex of mdExfil) {
        const idx = text.indexOf(ex.url);
        const start = idx !== -1 ? idx : 0;
        const end = idx !== -1 ? idx + ex.url.length : text.length;
        const finding: Finding = {
          ruleId: "EXF001",
          category: "exfiltration",
          severity: ex.severity,
          message: ex.suspiciousReason,
          match: redact(text.slice(start, end)),
          start,
          end,
        };
        const afterPolicy = options.policy
          ? applyPolicy(text, [finding], options.policy)
          : [finding];
        for (const f of afterPolicy) {
          pushUnique(f);
        }
      }
    }
  }

  if (keyName !== undefined && (options.detectContextualSecrets ?? true)) {
    const contextual = detectContextualKeySecret(
      keyName,
      text,
      collected,
      disabled,
      options.policy,
    );
    if (contextual) {
      pushUnique(contextual);
    }
  }

  collected.sort(
    (a, b) =>
      SEVERITY_ORDER[b.severity] - SEVERITY_ORDER[a.severity] ||
      a.start - b.start ||
      a.end - b.end,
  );

  return collected;
}

function sanitizeStringNode(
  text: string,
  findings: readonly Finding[],
  path: string,
  options: JsonSanitizeOptions,
): {
  sanitized: string;
  changed: boolean;
  redactedCount: number;
  quarantinedCount: number;
} {
  if (findings.length === 0) {
    return { sanitized: text, changed: false, redactedCount: 0, quarantinedCount: 0 };
  }

  const minOrder = options.minSeverity ? SEVERITY_ORDER[options.minSeverity] : 0;
  const eligible = findings.filter((f) => SEVERITY_ORDER[f.severity] >= minOrder);
  if (eligible.length === 0) {
    return { sanitized: text, changed: false, redactedCount: 0, quarantinedCount: 0 };
  }

  const injectionAction: JsonInjectionAction = options.injectionAction ?? "quarantine";
  const style: RedactionStyle = options.style ?? "tag";
  const redactCategories = new Set<Category>(options.redactCategories ?? ["secret", "pii"]);

  const injectionFindings = eligible.filter(
    (f) => f.category === "injection" || f.category === "exfiltration",
  );

  if (injectionFindings.length > 0 && injectionAction === "quarantine") {
    const ruleIds = Array.from(new Set(injectionFindings.map((f) => f.ruleId)));
    return {
      sanitized: `[QUARANTINED:${ruleIds.join(",")}]`,
      changed: true,
      redactedCount: 0,
      quarantinedCount: 1,
    };
  }

  const effectiveCategories = new Set<Category>(redactCategories);
  if (injectionFindings.length > 0 && injectionAction === "redact") {
    effectiveCategories.add("injection");
    effectiveCategories.add("exfiltration");
  }

  const applicable = eligible.filter((f) => effectiveCategories.has(f.category));
  if (applicable.length === 0) {
    return { sanitized: text, changed: false, redactedCount: 0, quarantinedCount: 0 };
  }

  const redacted = redactText(text, applicable, {
    style,
    categories: Array.from(effectiveCategories),
    minSeverity: options.minSeverity,
    customReplacement: options.customReplacement
      ? (f, raw) => options.customReplacement!(f, raw, path)
      : undefined,
  });

  if (redacted === text) {
    return { sanitized: text, changed: false, redactedCount: 0, quarantinedCount: 0 };
  }

  return {
    sanitized: redacted,
    changed: true,
    redactedCount: applicable.length,
    quarantinedCount: 0,
  };
}

function setSafeProperty(
  target: Record<string, unknown>,
  key: string,
  value: unknown,
): void {
  Object.defineProperty(target, key, {
    value,
    enumerable: true,
    writable: true,
    configurable: true,
  });
}

function isPlainOrRecordObject(value: unknown): value is Record<string, unknown> {
  if (typeof value !== "object" || value === null) return false;
  if (Array.isArray(value)) return false;
  if (value instanceof Date || value instanceof RegExp) return false;
  return true;
}

interface WalkStats {
  findings: JsonFinding[];
  pathsWithFindings: Set<string>;
  modifiedPaths: Set<string>;
  circularPaths: string[];
  truncatedPaths: string[];
  inspectedStringCount: number;
  inspectedNodeCount: number;
  maxDepthReached: number;
  redactedCount: number;
  quarantinedCount: number;
}

function walkAndSanitizeInternal(
  node: unknown,
  path: string,
  depth: number,
  keyName: string | undefined,
  ancestors: Set<object>,
  stats: WalkStats,
  options: JsonSanitizeOptions,
  disabled: ReadonlySet<string>,
  produceClone: boolean,
): unknown {
  stats.inspectedNodeCount += 1;
  if (depth > stats.maxDepthReached) {
    stats.maxDepthReached = depth;
  }

  // Preserve primitive non-string types (number, boolean, null, undefined, bigint) verbatim
  if (node === null || node === undefined || typeof node !== "object") {
    if (typeof node === "string") {
      stats.inspectedStringCount += 1;
      const rawFindings = inspectStringValue(node, options, disabled, keyName);
      for (const f of rawFindings) {
        stats.pathsWithFindings.add(path);
        stats.findings.push({
          path,
          location: "value",
          ruleId: f.ruleId,
          category: f.category,
          severity: f.severity,
          message: f.message,
          match: f.match,
          start: f.start,
          end: f.end,
        });
      }

      if (!produceClone) return node;

      const res = sanitizeStringNode(node, rawFindings, path, options);
      if (res.changed) {
        stats.modifiedPaths.add(path);
        stats.redactedCount += res.redactedCount;
        stats.quarantinedCount += res.quarantinedCount;
      }
      return res.sanitized;
    }

    return node;
  }

  if (node instanceof Date) {
    return produceClone ? new Date(node.getTime()) : node;
  }

  if (node instanceof RegExp) {
    return produceClone ? new RegExp(node.source, node.flags) : node;
  }

  if (ancestors.has(node)) {
    stats.circularPaths.push(path);
    return produceClone ? (options.circularPlaceholder ?? "[Circular]") : node;
  }

  const maxDepth = options.maxDepth ?? DEFAULT_MAX_DEPTH;
  if (depth >= maxDepth) {
    stats.truncatedPaths.push(path);
    return produceClone ? "[MaxDepthExceeded]" : node;
  }

  ancestors.add(node);

  try {
    if (Array.isArray(node)) {
      const outArr = produceClone ? new Array<unknown>(node.length) : null;
      for (let i = 0; i < node.length; i++) {
        const childPath = formatJsonPath(path, i);
        const walked = walkAndSanitizeInternal(
          node[i],
          childPath,
          depth + 1,
          undefined,
          ancestors,
          stats,
          options,
          disabled,
          produceClone,
        );
        if (outArr) {
          outArr[i] = walked;
        }
      }
      return outArr ?? node;
    }

    if (isPlainOrRecordObject(node)) {
      const outObj: Record<string, unknown> | null = produceClone ? {} : null;
      const inspectKeys = options.inspectKeys ?? true;

      for (const key of Object.keys(node)) {
        const childPath = formatJsonPath(path, key);
        let outputKey = key;

        if (inspectKeys && key.length > 0) {
          stats.inspectedStringCount += 1;
          const keyFindings = inspectStringValue(key, options, disabled);
          if (keyFindings.length > 0) {
            for (const f of keyFindings) {
              stats.pathsWithFindings.add(childPath);
              stats.findings.push({
                path: childPath,
                location: "key",
                ruleId: f.ruleId,
                category: f.category,
                severity: f.severity,
                message: f.message,
                match: f.match,
                start: f.start,
                end: f.end,
              });
            }
            if (produceClone) {
              const keySan = sanitizeStringNode(key, keyFindings, childPath, options);
              if (keySan.changed) {
                outputKey = keySan.sanitized;
                stats.modifiedPaths.add(childPath);
                stats.redactedCount += keySan.redactedCount;
                stats.quarantinedCount += keySan.quarantinedCount;
              }
            }
          }
        }

        const walkedVal = walkAndSanitizeInternal(
          node[key],
          childPath,
          depth + 1,
          key,
          ancestors,
          stats,
          options,
          disabled,
          produceClone,
        );

        if (outObj) {
          setSafeProperty(outObj, outputKey, walkedVal);
        }
      }

      return outObj ?? node;
    }

    return node;
  } finally {
    ancestors.delete(node);
  }
}

function buildAuditResult(
  stats: WalkStats,
  failOn: Severity,
): JsonAuditResult {
  const sortedFindings = [...stats.findings].sort(
    (a, b) =>
      SEVERITY_ORDER[b.severity] - SEVERITY_ORDER[a.severity] ||
      a.path.localeCompare(b.path) ||
      a.start - b.start,
  );

  const severityCounts: Record<Severity, number> = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
  };
  for (const f of sortedFindings) {
    severityCounts[f.severity] += 1;
  }

  const threshold = SEVERITY_ORDER[failOn];
  const passed = !sortedFindings.some((f) => SEVERITY_ORDER[f.severity] >= threshold);

  return {
    ok: passed,
    passed,
    failOn,
    findings: sortedFindings,
    findingCount: sortedFindings.length,
    pathsWithFindings: Array.from(stats.pathsWithFindings),
    inspectedStringCount: stats.inspectedStringCount,
    inspectedNodeCount: stats.inspectedNodeCount,
    maxDepthReached: stats.maxDepthReached,
    hasCircularReferences: stats.circularPaths.length > 0,
    circularPaths: stats.circularPaths,
    truncatedPaths: stats.truncatedPaths,
    severityCounts,
  };
}

function createEmptyStats(): WalkStats {
  return {
    findings: [],
    pathsWithFindings: new Set<string>(),
    modifiedPaths: new Set<string>(),
    circularPaths: [],
    truncatedPaths: [],
    inspectedStringCount: 0,
    inspectedNodeCount: 0,
    maxDepthReached: 0,
    redactedCount: 0,
    quarantinedCount: 0,
  };
}

/**
 * Recursively inspects any JSON value (objects, arrays, primitives, or cyclic graphs) for
 * secrets, PII, and indirect prompt injections without mutating the input, returning exact JSONPath locations.
 */
export function auditJsonStructure(
  value: unknown,
  options: JsonAuditOptions = {},
): JsonAuditResult {
  const failOn: Severity = options.failOn ?? "low";
  const disabled = new Set<string>(options.disable ?? []);
  const stats = createEmptyStats();

  walkAndSanitizeInternal(
    value,
    "$",
    0,
    undefined,
    new Set<object>(),
    stats,
    options,
    disabled,
    false,
  );

  return buildAuditResult(stats, failOn);
}

/**
 * Recursively clones and sanitizes a JSON value (objects, arrays, primitives, or cyclic graphs):
 * masks secret/PII spans, quarantines or redacts indirect prompt injections, preserves primitive
 * non-string types (`number`, `boolean`, `null`), handles circular references safely, and emits
 * exact JSONPath locations for every finding.
 */
export function sanitizeJsonValue<T = unknown>(
  value: T,
  options: JsonSanitizeOptions = {},
): JsonSanitizeResult<T> {
  const failOn: Severity = options.failOn ?? "low";
  const disabled = new Set<string>(options.disable ?? []);
  const stats = createEmptyStats();

  const sanitizedValue = walkAndSanitizeInternal(
    value,
    "$",
    0,
    undefined,
    new Set<object>(),
    stats,
    options,
    disabled,
    true,
  ) as T;

  const auditResult = buildAuditResult(stats, failOn);
  const modifiedPaths = Array.from(stats.modifiedPaths);

  return {
    value: sanitizedValue,
    ok: auditResult.ok,
    sanitizedCount: modifiedPaths.length,
    redactedCount: stats.redactedCount,
    quarantinedCount: stats.quarantinedCount,
    findings: auditResult.findings,
    modifiedPaths,
    circularPaths: auditResult.circularPaths,
    hasCircularReferences: auditResult.hasCircularReferences,
    audit: auditResult,
  };
}
