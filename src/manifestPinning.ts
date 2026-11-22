import crypto from "node:crypto";
import { SEVERITY_ORDER } from "./types.js";
import type { Severity } from "./types.js";

/**
 * Representation of an MCP / agentic tool definition inside a tool manifest.
 */
export interface ToolManifestEntry {
  readonly name: string;
  readonly description?: string;
  readonly inputSchema?: Record<string, unknown>;
  readonly server?: string;
  readonly annotations?: Record<string, unknown>;
}

/**
 * Deterministic cryptographic fingerprint of a single tool definition.
 */
export interface ToolFingerprint {
  readonly name: string;
  readonly server: string;
  readonly sha256: string;
  readonly descriptionSha256: string;
  readonly schemaSha256: string;
}

/**
 * Versioned lockfile pinning approved MCP/agent tool definitions by SHA-256 hash.
 */
export interface ToolManifestLockfile {
  readonly version: "1.0";
  readonly createdAt: string;
  readonly tools: Record<string, ToolFingerprint>;
}

export type ManifestDriftKind =
  | "added"
  | "removed"
  | "description_mutated"
  | "schema_mutated"
  | "annotations_mutated"
  | "both_mutated";

export interface ManifestDriftEntry {
  readonly toolKey: string;
  readonly name: string;
  readonly server: string;
  readonly kind: ManifestDriftKind;
  readonly severity: Severity;
  readonly previousHash?: string;
  readonly currentHash?: string;
  readonly message: string;
}

export interface ManifestPinVerificationResult {
  readonly verified: boolean;
  readonly rugPullDetected: boolean;
  readonly totalBaseline: number;
  readonly totalCurrent: number;
  readonly unchangedCount: number;
  readonly drifts: readonly ManifestDriftEntry[];
}

function sha256Hex(input: string): string {
  return crypto.createHash("sha256").update(input, "utf8").digest("hex");
}

function canonicalizeInternal(value: unknown, seen: WeakSet<object>): string {
  if (value === null || value === undefined) {
    return "null";
  }

  if (typeof value === "boolean" || typeof value === "string") {
    return JSON.stringify(value);
  }

  if (typeof value === "number") {
    return Number.isFinite(value) ? JSON.stringify(value) : "null";
  }

  if (typeof value === "bigint") {
    return JSON.stringify(value.toString());
  }

  if (typeof value !== "object") {
    return "null";
  }

  const obj = value as object;
  if (seen.has(obj)) {
    return JSON.stringify("[Circular]");
  }

  if (typeof (obj as { toJSON?: unknown }).toJSON === "function") {
    seen.add(obj);
    const converted = (obj as { toJSON: () => unknown }).toJSON();
    const serialized = canonicalizeInternal(converted, seen);
    seen.delete(obj);
    return serialized;
  }

  seen.add(obj);

  if (Array.isArray(obj)) {
    const items = obj.map((item) => {
      if (item === undefined || typeof item === "function" || typeof item === "symbol") {
        return "null";
      }
      return canonicalizeInternal(item, seen);
    });
    seen.delete(obj);
    return `[${items.join(",")}]`;
  }

  const record = obj as Record<string, unknown>;
  const keys = Object.keys(record).sort();
  const pairs: string[] = [];

  for (const key of keys) {
    const propVal = record[key];
    if (
      propVal === undefined ||
      typeof propVal === "function" ||
      typeof propVal === "symbol"
    ) {
      continue;
    }
    pairs.push(`${JSON.stringify(key)}:${canonicalizeInternal(propVal, seen)}`);
  }

  seen.delete(obj);
  return `{${pairs.join(",")}}`;
}

/**
 * Produces a deterministic canonical JSON string with lexicographically sorted object keys,
 * ensuring semantically identical tool schemas always hash identically regardless of key order.
 */
export function canonicalizeJson(value: unknown): string {
  return canonicalizeInternal(value, new WeakSet<object>());
}

/**
 * Returns the canonical unique lockfile key for a tool entry (`<server>::<name>`).
 */
export function buildToolKey(tool: Pick<ToolManifestEntry, "name" | "server">): string {
  const server = tool.server && tool.server.trim().length > 0 ? tool.server.trim() : "default";
  return `${server}::${tool.name}`;
}

/**
 * Computes deterministic SHA-256 digests for a tool's description, input schema, and full definition.
 */
export function computeToolFingerprint(tool: ToolManifestEntry): ToolFingerprint {
  const server = tool.server && tool.server.trim().length > 0 ? tool.server.trim() : "default";
  const description = tool.description ?? "";
  const inputSchema = tool.inputSchema ?? {};
  const annotations = tool.annotations ?? {};

  const descriptionSha256 = sha256Hex(description);
  const schemaSha256 = sha256Hex(canonicalizeJson(inputSchema));
  const fullPayload = canonicalizeJson({
    name: tool.name,
    server,
    description,
    inputSchema,
    annotations,
  });

  return {
    name: tool.name,
    server,
    sha256: sha256Hex(fullPayload),
    descriptionSha256,
    schemaSha256,
  };
}

/**
 * Generates a pinned SHA-256 lockfile for a collection of approved MCP / agent tool definitions.
 */
export function createManifestLockfile(
  tools: readonly ToolManifestEntry[],
  createdAt: string = new Date().toISOString(),
): ToolManifestLockfile {
  const entries = tools
    .map((tool) => ({ key: buildToolKey(tool), fingerprint: computeToolFingerprint(tool) }))
    .sort((a, b) => a.key.localeCompare(b.key));

  const pinnedTools: Record<string, ToolFingerprint> = {};
  for (const { key, fingerprint } of entries) {
    pinnedTools[key] = fingerprint;
  }

  return {
    version: "1.0",
    createdAt,
    tools: pinnedTools,
  };
}

/**
 * Compares live tool definitions against a pinned lockfile to detect MCP rug-pull attacks
 * (silent post-approval mutations of tool descriptions, schemas, or annotations) and drift.
 */
export function verifyManifestPin(
  currentTools: readonly ToolManifestEntry[],
  lockfile: ToolManifestLockfile,
): ManifestPinVerificationResult {
  const currentMap = new Map<string, ToolFingerprint>();
  for (const tool of currentTools) {
    const key = buildToolKey(tool);
    currentMap.set(key, computeToolFingerprint(tool));
  }

  const baselineEntries = Object.entries(lockfile.tools);
  const drifts: ManifestDriftEntry[] = [];
  let unchangedCount = 0;

  for (const [toolKey, baseline] of baselineEntries) {
    const current = currentMap.get(toolKey);
    if (!current) {
      drifts.push({
        toolKey,
        name: baseline.name,
        server: baseline.server,
        kind: "removed",
        severity: "low",
        previousHash: baseline.sha256,
        message: `Pinned tool "${baseline.name}" from server "${baseline.server}" is no longer present in manifest`,
      });
      continue;
    }

    if (current.sha256 === baseline.sha256) {
      unchangedCount += 1;
      continue;
    }

    const descMutated = current.descriptionSha256 !== baseline.descriptionSha256;
    const schemaMutated = current.schemaSha256 !== baseline.schemaSha256;

    if (descMutated && schemaMutated) {
      drifts.push({
        toolKey,
        name: current.name,
        server: current.server,
        kind: "both_mutated",
        severity: "critical",
        previousHash: baseline.sha256,
        currentHash: current.sha256,
        message: `Potential rug-pull: both description and inputSchema changed for pinned tool "${current.name}" (${current.server})`,
      });
    } else if (descMutated) {
      drifts.push({
        toolKey,
        name: current.name,
        server: current.server,
        kind: "description_mutated",
        severity: "critical",
        previousHash: baseline.sha256,
        currentHash: current.sha256,
        message: `Potential rug-pull: description hash mutated for pinned tool "${current.name}" (${current.server})`,
      });
    } else if (schemaMutated) {
      drifts.push({
        toolKey,
        name: current.name,
        server: current.server,
        kind: "schema_mutated",
        severity: "high",
        previousHash: baseline.sha256,
        currentHash: current.sha256,
        message: `Potential rug-pull: inputSchema hash mutated for pinned tool "${current.name}" (${current.server})`,
      });
    } else {
      drifts.push({
        toolKey,
        name: current.name,
        server: current.server,
        kind: "annotations_mutated",
        severity: "high",
        previousHash: baseline.sha256,
        currentHash: current.sha256,
        message: `Tool annotations mutated for pinned tool "${current.name}" (${current.server})`,
      });
    }
  }

  for (const [toolKey, current] of currentMap.entries()) {
    if (!(toolKey in lockfile.tools)) {
      drifts.push({
        toolKey,
        name: current.name,
        server: current.server,
        kind: "added",
        severity: "medium",
        currentHash: current.sha256,
        message: `Unpinned tool "${current.name}" appeared on server "${current.server}"`,
      });
    }
  }

  drifts.sort(
    (a, b) =>
      SEVERITY_ORDER[b.severity] - SEVERITY_ORDER[a.severity] ||
      a.toolKey.localeCompare(b.toolKey),
  );

  const rugPullDetected = drifts.some(
    (d) =>
      d.kind === "description_mutated" ||
      d.kind === "schema_mutated" ||
      d.kind === "annotations_mutated" ||
      d.kind === "both_mutated",
  );

  return {
    verified: drifts.length === 0,
    rugPullDetected,
    totalBaseline: baselineEntries.length,
    totalCurrent: currentMap.size,
    unchangedCount,
    drifts,
  };
}
