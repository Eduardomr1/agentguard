import { canonicalizeJson } from "./manifestPinning.js";
import { SEVERITY_ORDER } from "./types.js";
import type { Severity } from "./types.js";

/**
 * Rule identifiers for OWASP LLM10 Unbounded Consumption / Runaway Tool Loop controls.
 */
export type LoopRuleCode = "LOOP001" | "LOOP002" | "LOOP003" | "LOOP004" | "LOOP005";

export type LoopAction = "allow" | "warn" | "halt";

export type IdenticalCallScope = "global" | "consecutive";

export type CycleMatchMode = "canonical" | "tool_name";

export interface ExecutionStepInput {
  /** Tool or function name invoked in this step. */
  readonly toolName: string;
  /** Arguments passed to the tool (object, JSON string, primitive, or undefined). */
  readonly arguments?: unknown;
  /** Call / recursion depth (0-based; defaults to 0). */
  readonly depth?: number;
  /** Total tokens consumed by this step (or computed from promptTokens + completionTokens). */
  readonly tokens?: number;
  /** Optional prompt/input token count for this step. */
  readonly promptTokens?: number;
  /** Optional completion/output token count for this step. */
  readonly completionTokens?: number;
  /** Estimated USD cost incurred by this step. */
  readonly costUsd?: number;
  /** Execution timestamp in epoch milliseconds. */
  readonly timestampMs?: number;
  /** Optional caller or subagent identifier for attribution. */
  readonly agentId?: string;
  /** Optional call/span identifier. */
  readonly callId?: string;
}

export interface RecordedExecutionStep {
  readonly stepIndex: number;
  readonly toolName: string;
  readonly canonicalArgs: string;
  readonly signature: string;
  readonly depth: number;
  readonly tokens: number;
  readonly costUsd: number;
  readonly timestampMs?: number;
  readonly agentId?: string;
  readonly callId?: string;
}

export interface LoopGuardOptions {
  /** Maximum allowed recursion / call depth (inclusive). Default: 8. */
  readonly maxDepth?: number;
  /** Maximum total tool invocations permitted. Default: 25. */
  readonly maxToolCalls?: number;
  /** Maximum cumulative tokens permitted. Default: 100_000. */
  readonly maxTokens?: number;
  /** Maximum cumulative cost in USD permitted. Default: 1.0. */
  readonly maxCostUsd?: number;
  /** Identical tool calls (same tool + canonical args) before halting. Default: 3. */
  readonly maxIdenticalCalls?: number;
  /** Whether duplicate tracking is global across the trace or consecutive-only. Default: "global". */
  readonly identicalCallScope?: IdenticalCallScope;
  /** Minimum repetitions of a 2-step or 3-step cycle before halting. Default: 2. */
  readonly maxCycleRepeats?: number;
  /** Whether ping-pong cycles match full canonical tool+args or toolName only. Default: "canonical". */
  readonly cycleMatchMode?: CycleMatchMode;
  /** Sliding-window duration in milliseconds for rate burst detection (0 disables). Default: 10_000. */
  readonly burstWindowMs?: number;
  /** Maximum tool calls permitted within burstWindowMs. Default: 10. */
  readonly maxCallsInWindow?: number;
  /** Ratio (0 < r <= 1) of limit usage emitting a "warn" verdict, or false to disable. Default: 0.8. */
  readonly warnThresholdRatio?: number | false;
  /** Keep the guard in a halted circuit-breaker state once triggered until reset(). Default: true. */
  readonly stickyHalt?: boolean;
  /** Optional wall-clock provider for live recordStep calls lacking timestampMs. Default: Date.now. */
  readonly now?: () => number;
}

export interface LoopViolationDetails {
  readonly metric:
    | "depth"
    | "tool_calls"
    | "tokens"
    | "cost_usd"
    | "identical_calls"
    | "cycle"
    | "rate_burst";
  readonly observed: number;
  readonly limit: number;
  readonly ratio?: number;
  readonly cycleLength?: number;
  readonly signature?: string;
}

export interface LoopViolation {
  readonly code: LoopRuleCode;
  readonly severity: Severity;
  readonly action: "warn" | "halt";
  readonly message: string;
  readonly stepIndex?: number;
  readonly toolName?: string;
  readonly details?: LoopViolationDetails;
}

export interface LoopBudgetTelemetry {
  readonly toolCallsUsed: number;
  readonly maxToolCalls: number;
  readonly toolCallsRemaining: number;
  readonly tokensUsed: number;
  readonly maxTokens: number;
  readonly tokensRemaining: number;
  readonly costUsdUsed: number;
  readonly maxCostUsd: number;
  readonly costUsdRemaining: number;
  readonly maxDepthObserved: number;
  readonly maxDepth: number;
  readonly depthRemaining: number;
  readonly windowCallsUsed: number;
  readonly maxCallsInWindow: number;
  readonly windowCallsRemaining: number;
  readonly maxIdenticalCallStreak: number;
  readonly maxIdenticalCalls: number;
}

export interface LoopGuardVerdict {
  readonly action: LoopAction;
  readonly halted: boolean;
  readonly severity: Severity | null;
  readonly violations: readonly LoopViolation[];
  readonly budget: LoopBudgetTelemetry;
  readonly stepIndex?: number;
  readonly summary: string;
}

export interface ExecutionTraceReport extends LoopGuardVerdict {
  readonly totalSteps: number;
  readonly firstWarnStepIndex: number | null;
  readonly firstHaltStepIndex: number | null;
  readonly duplicateSignatures: Readonly<Record<string, number>>;
}

export const DEFAULT_LOOP_GUARD_OPTIONS: Readonly<
  Required<Omit<LoopGuardOptions, "now">>
> = {
  maxDepth: 8,
  maxToolCalls: 25,
  maxTokens: 100_000,
  maxCostUsd: 1.0,
  maxIdenticalCalls: 3,
  identicalCallScope: "global",
  maxCycleRepeats: 2,
  cycleMatchMode: "canonical",
  burstWindowMs: 10_000,
  maxCallsInWindow: 10,
  warnThresholdRatio: 0.8,
  stickyHalt: true,
};

interface NormalizedOptions {
  readonly maxDepth: number;
  readonly maxToolCalls: number;
  readonly maxTokens: number;
  readonly maxCostUsd: number;
  readonly maxIdenticalCalls: number;
  readonly identicalCallScope: IdenticalCallScope;
  readonly maxCycleRepeats: number;
  readonly cycleMatchMode: CycleMatchMode;
  readonly burstWindowMs: number;
  readonly maxCallsInWindow: number;
  readonly warnThresholdRatio: number | false;
  readonly stickyHalt: boolean;
  readonly now: () => number;
}

interface GuardState {
  toolCallsUsed: number;
  tokensUsed: number;
  costUsdUsed: number;
  maxDepthObserved: number;
  currentDepth: number;
  maxIdenticalCallStreak: number;
  lastSignature: string | null;
  consecutiveIdenticalCount: number;
  signatureCounts: Map<string, number>;
  cycleKeys: string[];
  windowTimestamps: number[];
  maxTimestampSeen: number;
  halted: boolean;
  haltViolations: LoopViolation[];
}

const COST_EPSILON = 1e-9;

function roundUsd(value: number): number {
  return Math.round(value * 1e8) / 1e8;
}

function sanitizeNonNegative(value: number | undefined): number {
  if (typeof value !== "number" || !Number.isFinite(value) || value < 0) {
    return 0;
  }
  return value;
}

function validateNonNegativeOrInf(value: number, name: string): number {
  if (typeof value !== "number" || Number.isNaN(value) || value < 0) {
    throw new RangeError(`LoopGuard option '${name}' must be a non-negative number or Infinity`);
  }
  return value;
}

function validateMinOrInf(value: number, min: number, name: string): number {
  if (typeof value !== "number" || Number.isNaN(value) || value < min) {
    throw new RangeError(`LoopGuard option '${name}' must be >= ${min} or Infinity`);
  }
  return value;
}

function normalizeOptions(options: LoopGuardOptions = {}): NormalizedOptions {
  const warnRatio = options.warnThresholdRatio ?? DEFAULT_LOOP_GUARD_OPTIONS.warnThresholdRatio;
  if (
    warnRatio !== false &&
    (typeof warnRatio !== "number" || !Number.isFinite(warnRatio) || warnRatio <= 0 || warnRatio > 1)
  ) {
    throw new RangeError(
      "LoopGuard option 'warnThresholdRatio' must be a number in (0, 1] or false",
    );
  }

  return {
    maxDepth: validateNonNegativeOrInf(
      options.maxDepth ?? DEFAULT_LOOP_GUARD_OPTIONS.maxDepth,
      "maxDepth",
    ),
    maxToolCalls: validateNonNegativeOrInf(
      options.maxToolCalls ?? DEFAULT_LOOP_GUARD_OPTIONS.maxToolCalls,
      "maxToolCalls",
    ),
    maxTokens: validateNonNegativeOrInf(
      options.maxTokens ?? DEFAULT_LOOP_GUARD_OPTIONS.maxTokens,
      "maxTokens",
    ),
    maxCostUsd: validateNonNegativeOrInf(
      options.maxCostUsd ?? DEFAULT_LOOP_GUARD_OPTIONS.maxCostUsd,
      "maxCostUsd",
    ),
    maxIdenticalCalls: validateMinOrInf(
      options.maxIdenticalCalls ?? DEFAULT_LOOP_GUARD_OPTIONS.maxIdenticalCalls,
      1,
      "maxIdenticalCalls",
    ),
    identicalCallScope:
      options.identicalCallScope ?? DEFAULT_LOOP_GUARD_OPTIONS.identicalCallScope,
    maxCycleRepeats: validateMinOrInf(
      options.maxCycleRepeats ?? DEFAULT_LOOP_GUARD_OPTIONS.maxCycleRepeats,
      2,
      "maxCycleRepeats",
    ),
    cycleMatchMode: options.cycleMatchMode ?? DEFAULT_LOOP_GUARD_OPTIONS.cycleMatchMode,
    burstWindowMs: validateNonNegativeOrInf(
      options.burstWindowMs ?? DEFAULT_LOOP_GUARD_OPTIONS.burstWindowMs,
      "burstWindowMs",
    ),
    maxCallsInWindow: validateMinOrInf(
      options.maxCallsInWindow ?? DEFAULT_LOOP_GUARD_OPTIONS.maxCallsInWindow,
      1,
      "maxCallsInWindow",
    ),
    warnThresholdRatio: warnRatio,
    stickyHalt: options.stickyHalt ?? DEFAULT_LOOP_GUARD_OPTIONS.stickyHalt,
    now: options.now ?? Date.now,
  };
}

function createInitialState(): GuardState {
  return {
    toolCallsUsed: 0,
    tokensUsed: 0,
    costUsdUsed: 0,
    maxDepthObserved: 0,
    currentDepth: 0,
    maxIdenticalCallStreak: 0,
    lastSignature: null,
    consecutiveIdenticalCount: 0,
    signatureCounts: new Map<string, number>(),
    cycleKeys: [],
    windowTimestamps: [],
    maxTimestampSeen: -Infinity,
    halted: false,
    haltViolations: [],
  };
}

function cloneState(state: GuardState): GuardState {
  return {
    toolCallsUsed: state.toolCallsUsed,
    tokensUsed: state.tokensUsed,
    costUsdUsed: state.costUsdUsed,
    maxDepthObserved: state.maxDepthObserved,
    currentDepth: state.currentDepth,
    maxIdenticalCallStreak: state.maxIdenticalCallStreak,
    lastSignature: state.lastSignature,
    consecutiveIdenticalCount: state.consecutiveIdenticalCount,
    signatureCounts: new Map(state.signatureCounts),
    cycleKeys: [...state.cycleKeys],
    windowTimestamps: [...state.windowTimestamps],
    maxTimestampSeen: state.maxTimestampSeen,
    halted: state.halted,
    haltViolations: [...state.haltViolations],
  };
}

/**
 * Canonicalizes tool arguments into a deterministic sorted-keys JSON string so
 * semantically identical objects and serialized JSON payloads match reliably.
 */
export function canonicalizeToolArguments(args: unknown): string {
  if (args === undefined) {
    return "{}";
  }

  if (typeof args === "string") {
    const trimmed = args.trim();
    if (trimmed.startsWith("{") || trimmed.startsWith("[")) {
      try {
        return canonicalizeJson(JSON.parse(trimmed));
      } catch {
        // Not valid JSON object/array string; fall back to raw string canonicalization.
      }
    }
    return canonicalizeJson(args);
  }

  return canonicalizeJson(args);
}

function highestSeverity(violations: readonly LoopViolation[]): Severity | null {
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

function computeRemaining(limit: number, used: number, isUsd = false): number {
  if (!Number.isFinite(limit)) return Infinity;
  const raw = Math.max(0, limit - used);
  return isUsd ? roundUsd(raw) : raw;
}

function buildTelemetry(
  state: GuardState,
  opts: NormalizedOptions,
  windowCallsUsed: number,
  depthForRemaining: number,
): LoopBudgetTelemetry {
  return {
    toolCallsUsed: state.toolCallsUsed,
    maxToolCalls: opts.maxToolCalls,
    toolCallsRemaining: computeRemaining(opts.maxToolCalls, state.toolCallsUsed),
    tokensUsed: state.tokensUsed,
    maxTokens: opts.maxTokens,
    tokensRemaining: computeRemaining(opts.maxTokens, state.tokensUsed),
    costUsdUsed: state.costUsdUsed,
    maxCostUsd: opts.maxCostUsd,
    costUsdRemaining: computeRemaining(opts.maxCostUsd, state.costUsdUsed, true),
    maxDepthObserved: state.maxDepthObserved,
    maxDepth: opts.maxDepth,
    depthRemaining: computeRemaining(opts.maxDepth, depthForRemaining),
    windowCallsUsed,
    maxCallsInWindow: opts.maxCallsInWindow,
    windowCallsRemaining: computeRemaining(opts.maxCallsInWindow, windowCallsUsed),
    maxIdenticalCallStreak: state.maxIdenticalCallStreak,
    maxIdenticalCalls: opts.maxIdenticalCalls,
  };
}

function checkBudgetDimension(params: {
  used: number;
  limit: number;
  metric: "tool_calls" | "tokens" | "cost_usd";
  label: string;
  warnRatio: number | false;
  stepIndex: number;
  toolName: string;
  epsilon?: number;
  formatValue?: (n: number) => string;
}): LoopViolation | null {
  const {
    used,
    limit,
    metric,
    label,
    warnRatio,
    stepIndex,
    toolName,
    epsilon = 0,
    formatValue = (n: number) => String(n),
  } = params;

  if (!Number.isFinite(limit)) return null;

  if (used > limit + epsilon) {
    const ratio = limit > 0 ? used / limit : Infinity;
    const severity: Severity = ratio >= 1.5 ? "critical" : "high";
    return {
      code: "LOOP002",
      severity,
      action: "halt",
      stepIndex,
      toolName,
      message: `${label} (${formatValue(used)}) exceeded limit (${formatValue(limit)})`,
      details: {
        metric,
        observed: used,
        limit,
        ratio: Number.isFinite(ratio) ? Math.round(ratio * 1000) / 1000 : undefined,
      },
    };
  }

  if (warnRatio !== false && limit > 0 && used > 0 && (used + epsilon) / limit >= warnRatio) {
    const ratio = used / limit;
    return {
      code: "LOOP002",
      severity: "medium",
      action: "warn",
      stepIndex,
      toolName,
      message: `${label} (${formatValue(used)}) reached ${Math.round(ratio * 100)}% of limit (${formatValue(limit)})`,
      details: {
        metric,
        observed: used,
        limit,
        ratio: Math.round(ratio * 1000) / 1000,
      },
    };
  }

  return null;
}

function detectCycleViolation(
  cycleKeys: readonly string[],
  maxRepeats: number,
  warnRatio: number | false,
  stepIndex: number,
  toolName: string,
): LoopViolation | null {
  if (!Number.isFinite(maxRepeats)) return null;

  const n = cycleKeys.length;
  for (const period of [2, 3] as const) {
    const needed = period * maxRepeats;
    if (n >= needed) {
      const pattern = cycleKeys.slice(n - period, n);
      if (new Set(pattern).size > 1 && matchesTrailingCycle(cycleKeys, pattern, maxRepeats)) {
        return {
          code: "LOOP004",
          severity: "high",
          action: "halt",
          stepIndex,
          toolName,
          message: `Detected ${period}-step oscillating call cycle repeated ${maxRepeats} times`,
          details: {
            metric: "cycle",
            observed: maxRepeats,
            limit: maxRepeats,
            cycleLength: period,
          },
        };
      }
    }
  }

  if (warnRatio === false) return null;

  if (maxRepeats >= 3) {
    const warnRepeats = maxRepeats - 1;
    for (const period of [2, 3] as const) {
      if (n >= period * warnRepeats) {
        const pattern = cycleKeys.slice(n - period, n);
        if (new Set(pattern).size > 1 && matchesTrailingCycle(cycleKeys, pattern, warnRepeats)) {
          return {
            code: "LOOP004",
            severity: "medium",
            action: "warn",
            stepIndex,
            toolName,
            message: `Emerging ${period}-step oscillating call cycle (${warnRepeats}/${maxRepeats} repeats)`,
            details: {
              metric: "cycle",
              observed: warnRepeats,
              limit: maxRepeats,
              cycleLength: period,
            },
          };
        }
      }
    }
  } else if (n >= 5) {
    // Warn on partial 3-step cycle [A, B, C, A, B] right before the 6th step closes the loop.
    const a1 = cycleKeys[n - 5]!;
    const b1 = cycleKeys[n - 4]!;
    const c1 = cycleKeys[n - 3]!;
    const a2 = cycleKeys[n - 2]!;
    const b2 = cycleKeys[n - 1]!;
    if (a1 === a2 && b1 === b2 && new Set([a1, b1, c1]).size > 1) {
      return {
        code: "LOOP004",
        severity: "medium",
        action: "warn",
        stepIndex,
        toolName,
        message: "Emerging 3-step oscillating call cycle detected (awaiting cycle completion)",
        details: {
          metric: "cycle",
          observed: 1.67,
          limit: maxRepeats,
          cycleLength: 3,
        },
      };
    }
  }

  return null;
}

function matchesTrailingCycle(
  items: readonly string[],
  pattern: readonly string[],
  repeats: number,
): boolean {
  const period = pattern.length;
  const n = items.length;
  for (let rep = 1; rep < repeats; rep++) {
    const start = n - (rep + 1) * period;
    for (let i = 0; i < period; i++) {
      if (items[start + i] !== pattern[i]) {
        return false;
      }
    }
  }
  return true;
}

function formatBudgetLimit(limit: number, isUsd = false): string {
  if (!Number.isFinite(limit)) return "unlimited";
  return isUsd ? `$${limit.toFixed(2)}` : String(limit);
}

function summarizeVerdict(
  action: LoopAction,
  violations: readonly LoopViolation[],
  budget: LoopBudgetTelemetry,
): string {
  if (action === "allow") {
    return `Allowed (${budget.toolCallsUsed}/${formatBudgetLimit(budget.maxToolCalls)} calls, ${budget.tokensUsed}/${formatBudgetLimit(budget.maxTokens)} tokens, $${budget.costUsdUsed.toFixed(4)}/${formatBudgetLimit(budget.maxCostUsd, true)}).`;
  }
  const codes = [...new Set(violations.map((v) => v.code))].join(", ");
  const headline = violations[0]?.message ?? "Loop guard threshold triggered";
  return `${action.toUpperCase()} [${codes}]: ${headline}`;
}

function evaluateStepAgainstState(
  state: GuardState,
  step: ExecutionStepInput,
  opts: NormalizedOptions,
  defaultTimestampToNow: boolean,
): { recorded: RecordedExecutionStep; verdict: LoopGuardVerdict } {
  if (!step || typeof step.toolName !== "string" || step.toolName.trim().length === 0) {
    throw new TypeError("ExecutionStepInput requires a non-empty string 'toolName'");
  }

  const toolName = step.toolName.trim();
  const canonicalArgs = canonicalizeToolArguments(step.arguments);
  const signature = `${toolName}::${canonicalArgs}`;
  const depth = sanitizeNonNegative(step.depth);
  const tokens = sanitizeNonNegative(
    step.tokens ??
      sanitizeNonNegative(step.promptTokens) + sanitizeNonNegative(step.completionTokens),
  );
  const costUsd = roundUsd(sanitizeNonNegative(step.costUsd));
  const timestampMs =
    typeof step.timestampMs === "number" && Number.isFinite(step.timestampMs)
      ? step.timestampMs
      : defaultTimestampToNow
        ? opts.now()
        : undefined;

  const stepIndex = state.toolCallsUsed;
  state.toolCallsUsed += 1;
  state.tokensUsed += tokens;
  state.costUsdUsed = roundUsd(state.costUsdUsed + costUsd);
  state.currentDepth = depth;
  if (depth > state.maxDepthObserved) {
    state.maxDepthObserved = depth;
  }

  // Always track global signature counts for telemetry, and consecutive streak if configured
  const globalCount = (state.signatureCounts.get(signature) ?? 0) + 1;
  state.signatureCounts.set(signature, globalCount);

  if (state.lastSignature === signature) {
    state.consecutiveIdenticalCount += 1;
  } else {
    state.lastSignature = signature;
    state.consecutiveIdenticalCount = 1;
  }

  const identicalCount =
    opts.identicalCallScope === "consecutive"
      ? state.consecutiveIdenticalCount
      : globalCount;
  if (identicalCount > state.maxIdenticalCallStreak) {
    state.maxIdenticalCallStreak = identicalCount;
  }

  // Track cycle sequence keys (bounded by the longest cycle window we ever inspect)
  const cycleKey = opts.cycleMatchMode === "tool_name" ? toolName : signature;
  state.cycleKeys.push(cycleKey);
  const maxCycleHistory = Number.isFinite(opts.maxCycleRepeats)
    ? Math.max(6, opts.maxCycleRepeats * 3 + 2)
    : 12;
  if (state.cycleKeys.length > maxCycleHistory) {
    state.cycleKeys.shift();
  }

  // Track sliding-window timestamps when available
  let windowCallsUsed = 0;
  if (timestampMs !== undefined && opts.burstWindowMs > 0) {
    state.windowTimestamps.push(timestampMs);
    if (timestampMs > state.maxTimestampSeen) {
      state.maxTimestampSeen = timestampMs;
    }
    const pruneCutoff = state.maxTimestampSeen - opts.burstWindowMs;
    if (state.windowTimestamps.length > 64) {
      state.windowTimestamps = state.windowTimestamps.filter((t) => t > pruneCutoff);
    }
    const windowStart = timestampMs - opts.burstWindowMs;
    windowCallsUsed = state.windowTimestamps.filter(
      (t) => t > windowStart && t <= timestampMs,
    ).length;
  }

  const violations: LoopViolation[] = [];

  // LOOP001: Recursion / call depth check
  if (Number.isFinite(opts.maxDepth)) {
    if (depth > opts.maxDepth) {
      const severity: Severity =
        opts.maxDepth > 0 && depth >= opts.maxDepth * 1.5 ? "critical" : "high";
      violations.push({
        code: "LOOP001",
        severity,
        action: "halt",
        stepIndex,
        toolName,
        message: `Recursion depth (${depth}) exceeded maxDepth (${opts.maxDepth})`,
        details: {
          metric: "depth",
          observed: depth,
          limit: opts.maxDepth,
          ratio: opts.maxDepth > 0 ? Math.round((depth / opts.maxDepth) * 1000) / 1000 : undefined,
        },
      });
    } else if (
      opts.warnThresholdRatio !== false &&
      opts.maxDepth > 0 &&
      depth > 0 &&
      depth / opts.maxDepth >= opts.warnThresholdRatio
    ) {
      violations.push({
        code: "LOOP001",
        severity: "medium",
        action: "warn",
        stepIndex,
        toolName,
        message: `Recursion depth (${depth}) is approaching maxDepth (${opts.maxDepth})`,
        details: {
          metric: "depth",
          observed: depth,
          limit: opts.maxDepth,
          ratio: Math.round((depth / opts.maxDepth) * 1000) / 1000,
        },
      });
    }
  }

  // LOOP002: Total tool calls, cumulative tokens, and cumulative USD cost
  const callViolation = checkBudgetDimension({
    used: state.toolCallsUsed,
    limit: opts.maxToolCalls,
    metric: "tool_calls",
    label: "Total tool calls",
    warnRatio: opts.warnThresholdRatio,
    stepIndex,
    toolName,
  });
  if (callViolation) violations.push(callViolation);

  const tokenViolation = checkBudgetDimension({
    used: state.tokensUsed,
    limit: opts.maxTokens,
    metric: "tokens",
    label: "Cumulative tokens",
    warnRatio: opts.warnThresholdRatio,
    stepIndex,
    toolName,
  });
  if (tokenViolation) violations.push(tokenViolation);

  const costViolation = checkBudgetDimension({
    used: state.costUsdUsed,
    limit: opts.maxCostUsd,
    metric: "cost_usd",
    label: "Cumulative cost USD",
    warnRatio: opts.warnThresholdRatio,
    stepIndex,
    toolName,
    epsilon: COST_EPSILON,
    formatValue: (n) => `$${n.toFixed(4)}`,
  });
  if (costViolation) violations.push(costViolation);

  // LOOP003: Duplicate identical tool calls
  if (Number.isFinite(opts.maxIdenticalCalls)) {
    if (identicalCount >= opts.maxIdenticalCalls) {
      violations.push({
        code: "LOOP003",
        severity: identicalCount > opts.maxIdenticalCalls ? "critical" : "high",
        action: "halt",
        stepIndex,
        toolName,
        message: `Identical tool call "${toolName}" repeated ${identicalCount} times (limit: ${opts.maxIdenticalCalls})`,
        details: {
          metric: "identical_calls",
          observed: identicalCount,
          limit: opts.maxIdenticalCalls,
          signature,
        },
      });
    } else if (opts.warnThresholdRatio !== false && opts.maxIdenticalCalls >= 3) {
      const warnCount = Math.max(
        2,
        Math.min(
          opts.maxIdenticalCalls - 1,
          Math.ceil(opts.maxIdenticalCalls * opts.warnThresholdRatio),
        ),
      );
      if (identicalCount >= warnCount) {
        violations.push({
          code: "LOOP003",
          severity: "medium",
          action: "warn",
          stepIndex,
          toolName,
          message: `Duplicate identical tool call "${toolName}" repeated ${identicalCount} times (halt at ${opts.maxIdenticalCalls})`,
          details: {
            metric: "identical_calls",
            observed: identicalCount,
            limit: opts.maxIdenticalCalls,
            signature,
          },
        });
      }
    }
  }

  // LOOP004: 2-step or 3-step ping-pong / oscillating cycles
  const cycleViolation = detectCycleViolation(
    state.cycleKeys,
    opts.maxCycleRepeats,
    opts.warnThresholdRatio,
    stepIndex,
    toolName,
  );
  if (cycleViolation) violations.push(cycleViolation);

  // LOOP005: Sliding-window rate burst checks
  if (timestampMs !== undefined && opts.burstWindowMs > 0 && Number.isFinite(opts.maxCallsInWindow)) {
    if (windowCallsUsed > opts.maxCallsInWindow) {
      violations.push({
        code: "LOOP005",
        severity: windowCallsUsed >= opts.maxCallsInWindow * 1.5 ? "critical" : "high",
        action: "halt",
        stepIndex,
        toolName,
        message: `Rate burst detected: ${windowCallsUsed} tool calls within ${opts.burstWindowMs}ms (limit: ${opts.maxCallsInWindow})`,
        details: {
          metric: "rate_burst",
          observed: windowCallsUsed,
          limit: opts.maxCallsInWindow,
          ratio: Math.round((windowCallsUsed / opts.maxCallsInWindow) * 1000) / 1000,
        },
      });
    } else if (
      opts.warnThresholdRatio !== false &&
      windowCallsUsed >= 2 &&
      windowCallsUsed / opts.maxCallsInWindow >= opts.warnThresholdRatio
    ) {
      violations.push({
        code: "LOOP005",
        severity: "medium",
        action: "warn",
        stepIndex,
        toolName,
        message: `Tool call rate approaching burst cap (${windowCallsUsed}/${opts.maxCallsInWindow} in ${opts.burstWindowMs}ms)`,
        details: {
          metric: "rate_burst",
          observed: windowCallsUsed,
          limit: opts.maxCallsInWindow,
          ratio: Math.round((windowCallsUsed / opts.maxCallsInWindow) * 1000) / 1000,
        },
      });
    }
  }

  const stepHalts = violations.filter((v) => v.action === "halt");
  if (stepHalts.length > 0 && opts.stickyHalt) {
    state.halted = true;
    state.haltViolations = [...stepHalts];
  }

  let effectiveViolations = violations;
  if (stepHalts.length === 0 && opts.stickyHalt && state.halted) {
    // Circuit breaker remains tripped until reset(): carry forward active halt reasons.
    effectiveViolations = [...state.haltViolations, ...violations];
  }

  const halted =
    stepHalts.length > 0 || (opts.stickyHalt && state.halted);
  const action: LoopAction = halted
    ? "halt"
    : effectiveViolations.length > 0
      ? "warn"
      : "allow";

  const budget = buildTelemetry(state, opts, windowCallsUsed, depth);
  const recorded: RecordedExecutionStep = {
    stepIndex,
    toolName,
    canonicalArgs,
    signature,
    depth,
    tokens,
    costUsd,
    ...(timestampMs !== undefined ? { timestampMs } : {}),
    ...(step.agentId !== undefined ? { agentId: step.agentId } : {}),
    ...(step.callId !== undefined ? { callId: step.callId } : {}),
  };

  const verdict: LoopGuardVerdict = {
    action,
    halted,
    severity: highestSeverity(effectiveViolations),
    violations: effectiveViolations,
    budget,
    stepIndex,
    summary: summarizeVerdict(action, effectiveViolations, budget),
  };

  return { recorded, verdict };
}

/**
 * Error thrown by `ExecutionLoopGuard.enforceStep()` when a runaway loop,
 * recursion overflow, rate burst, or budget cap triggers a `halt` verdict.
 */
export class LoopGuardError extends Error {
  constructor(public readonly verdict: LoopGuardVerdict) {
    super(
      `AgentGuard ExecutionLoopGuard HALTED: ${
        verdict.violations
          .map((v) => `${v.code}(${v.severity}): ${v.message}`)
          .join("; ") || verdict.summary
      }`,
    );
    this.name = "LoopGuardError";
  }
}

/**
 * Stateful execution loop, recursion depth, cycle, burst, and token/cost budget guard
 * mitigating OWASP LLM10 (Unbounded Consumption / Runaway Agent Loops).
 */
export class ExecutionLoopGuard {
  private readonly opts: NormalizedOptions;
  private state: GuardState;
  private history: RecordedExecutionStep[] = [];
  private lastVerdict: LoopGuardVerdict | null = null;

  constructor(options: LoopGuardOptions = {}) {
    this.opts = normalizeOptions(options);
    this.state = createInitialState();
  }

  /**
   * Evaluates and records an execution step, updating cumulative budgets and loop detectors.
   */
  public recordStep(step: ExecutionStepInput): LoopGuardVerdict {
    const { recorded, verdict } = evaluateStepAgainstState(this.state, step, this.opts, true);
    this.history.push(recorded);
    this.lastVerdict = verdict;
    return verdict;
  }

  /**
   * Non-mutating dry-run check showing the verdict if `step` were executed next.
   */
  public checkStep(step: ExecutionStepInput): LoopGuardVerdict {
    const snapshot = cloneState(this.state);
    return evaluateStepAgainstState(snapshot, step, this.opts, true).verdict;
  }

  /**
   * Records a step and throws `LoopGuardError` if the resulting verdict is `"halt"`.
   */
  public enforceStep(step: ExecutionStepInput): LoopGuardVerdict {
    const verdict = this.recordStep(step);
    if (verdict.action === "halt") {
      throw new LoopGuardError(verdict);
    }
    return verdict;
  }

  public isHalted(): boolean {
    return this.state.halted;
  }

  public getHistory(): readonly RecordedExecutionStep[] {
    return this.history;
  }

  public getStatus(): LoopGuardVerdict {
    if (this.lastVerdict) {
      return this.lastVerdict;
    }
    const budget = buildTelemetry(this.state, this.opts, 0, 0);
    return {
      action: "allow",
      halted: false,
      severity: null,
      violations: [],
      budget,
      summary: summarizeVerdict("allow", [], budget),
    };
  }

  public reset(): void {
    this.state = createInitialState();
    this.history = [];
    this.lastVerdict = null;
  }
}

function violationDedupKey(v: LoopViolation): string {
  const metric = v.details?.metric ?? "";
  const extra =
    v.code === "LOOP003"
      ? v.details?.signature ?? v.toolName ?? ""
      : v.code === "LOOP004"
        ? String(v.details?.cycleLength ?? "")
        : "";
  return `${v.code}::${metric}::${extra}`;
}

/**
 * Statelessly analyzes an execution trace of tool invocation steps for OWASP LLM10
 * recursion depth overflow, token/cost/call budget exhaustion, identical duplicates,
 * 2-step/3-step ping-pong cycles, and sliding-window rate bursts.
 */
export function analyzeExecutionTrace(
  steps: readonly ExecutionStepInput[],
  options: LoopGuardOptions = {},
): ExecutionTraceReport {
  const opts = normalizeOptions({ ...options, stickyHalt: false });
  const state = createInitialState();

  if (steps.length === 0) {
    const budget = buildTelemetry(state, opts, 0, 0);
    return {
      action: "allow",
      halted: false,
      severity: null,
      violations: [],
      budget,
      summary: "Execution trace clean (0 steps; within all budgets).",
      totalSteps: 0,
      firstWarnStepIndex: null,
      firstHaltStepIndex: null,
      duplicateSignatures: {},
    };
  }

  const dedupedViolations = new Map<string, LoopViolation>();
  let firstWarnStepIndex: number | null = null;
  let firstHaltStepIndex: number | null = null;
  let maxWindowCallsSeen = 0;

  for (const step of steps) {
    const { verdict } = evaluateStepAgainstState(state, step, opts, false);

    if (verdict.budget.windowCallsUsed > maxWindowCallsSeen) {
      maxWindowCallsSeen = verdict.budget.windowCallsUsed;
    }

    if (verdict.action === "warn" && firstWarnStepIndex === null) {
      firstWarnStepIndex = verdict.stepIndex ?? null;
    }
    if (verdict.action === "halt" && firstHaltStepIndex === null) {
      firstHaltStepIndex = verdict.stepIndex ?? null;
    }

    for (const v of verdict.violations) {
      const key = violationDedupKey(v);
      const prev = dedupedViolations.get(key);
      if (!prev) {
        dedupedViolations.set(key, v);
      } else {
        const prevRank = prev.action === "halt" ? 2 : 1;
        const nextRank = v.action === "halt" ? 2 : 1;
        if (
          nextRank > prevRank ||
          (nextRank === prevRank &&
            SEVERITY_ORDER[v.severity] >= SEVERITY_ORDER[prev.severity])
        ) {
          dedupedViolations.set(key, v);
        }
      }
    }
  }

  const violations = Array.from(dedupedViolations.values()).sort(
    (a, b) =>
      SEVERITY_ORDER[b.severity] - SEVERITY_ORDER[a.severity] ||
      a.code.localeCompare(b.code),
  );

  const halted = violations.some((v) => v.action === "halt");
  const action: LoopAction = halted
    ? "halt"
    : violations.length > 0
      ? "warn"
      : "allow";

  const budget = buildTelemetry(
    state,
    opts,
    maxWindowCallsSeen,
    state.maxDepthObserved,
  );

  const duplicateSignatures: Record<string, number> = {};
  for (const [sig, count] of state.signatureCounts.entries()) {
    if (count > 1) {
      duplicateSignatures[sig] = count;
    }
  }

  return {
    action,
    halted,
    severity: highestSeverity(violations),
    violations,
    budget,
    summary:
      action === "allow"
        ? `Execution trace clean (${steps.length} steps; ${budget.toolCallsUsed}/${formatBudgetLimit(budget.maxToolCalls)} calls, ${budget.tokensUsed}/${formatBudgetLimit(budget.maxTokens)} tokens, $${budget.costUsdUsed.toFixed(4)}/${formatBudgetLimit(budget.maxCostUsd, true)}).`
        : summarizeVerdict(action, violations, budget),
    totalSteps: steps.length,
    firstWarnStepIndex,
    firstHaltStepIndex,
    duplicateSignatures,
  };
}
