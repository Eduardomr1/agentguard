import { describe, expect, it } from "vitest";
import {
  ExecutionLoopGuard,
  LoopGuardError,
  analyzeExecutionTrace,
  canonicalizeToolArguments,
} from "./index.js";

describe("ExecutionLoopGuard & analyzeExecutionTrace (OWASP LLM10)", () => {
  describe("baseline & budget telemetry", () => {
    it("allows empty and normal multi-tool traces with accurate budget telemetry", () => {
      const empty = analyzeExecutionTrace([]);
      expect(empty.action).toBe("allow");
      expect(empty.halted).toBe(false);
      expect(empty.severity).toBeNull();
      expect(empty.violations).toEqual([]);
      expect(empty.totalSteps).toBe(0);
      expect(empty.firstWarnStepIndex).toBeNull();
      expect(empty.firstHaltStepIndex).toBeNull();
      expect(empty.budget.toolCallsRemaining).toBe(25);

      const clean = analyzeExecutionTrace(
        [
          { toolName: "search_docs", arguments: { q: "auth" }, depth: 0, tokens: 400, costUsd: 0.002 },
          { toolName: "read_file", arguments: { path: "src/auth.ts" }, depth: 1, promptTokens: 300, completionTokens: 200, costUsd: 0.003 },
          { toolName: "edit_file", arguments: { path: "src/auth.ts", line: 10 }, depth: 1, tokens: 500, costUsd: 0.005 },
        ],
        {
          maxDepth: 5,
          maxToolCalls: 10,
          maxTokens: 10_000,
          maxCostUsd: 0.5,
        },
      );

      expect(clean.action).toBe("allow");
      expect(clean.halted).toBe(false);
      expect(clean.severity).toBeNull();
      expect(clean.violations).toEqual([]);
      expect(clean.totalSteps).toBe(3);
      expect(clean.budget).toEqual({
        toolCallsUsed: 3,
        maxToolCalls: 10,
        toolCallsRemaining: 7,
        tokensUsed: 1400,
        maxTokens: 10_000,
        tokensRemaining: 8600,
        costUsdUsed: 0.01,
        maxCostUsd: 0.5,
        costUsdRemaining: 0.49,
        maxDepthObserved: 1,
        maxDepth: 5,
        depthRemaining: 4,
        windowCallsUsed: 0,
        maxCallsInWindow: 10,
        windowCallsRemaining: 10,
        maxIdenticalCallStreak: 1,
        maxIdenticalCalls: 3,
      });
    });

    it("sanitizes negative or non-finite step counters without refilling budgets", () => {
      const report = analyzeExecutionTrace(
        [
          { toolName: "a", tokens: 80, costUsd: 0.08, depth: 1 },
          { toolName: "b", tokens: -5000, costUsd: -99, depth: -3 },
          { toolName: "c", tokens: Number.NaN, costUsd: Number.POSITIVE_INFINITY },
        ],
        { maxTokens: 100, maxCostUsd: 0.1, warnThresholdRatio: false },
      );

      expect(report.action).toBe("allow");
      expect(report.budget.tokensUsed).toBe(80);
      expect(report.budget.costUsdUsed).toBe(0.08);
      expect(report.budget.maxDepthObserved).toBe(1);
    });
  });

  describe("LOOP001: recursion & call depth guard", () => {
    it("warns near maxDepth and halts when call depth exceeds maxDepth", () => {
      const guard = new ExecutionLoopGuard({ maxDepth: 5, warnThresholdRatio: 0.8 });

      const v1 = guard.recordStep({ toolName: "agent_step", arguments: { step: 1 }, depth: 2 });
      expect(v1.action).toBe("allow");

      // 4 / 5 = 0.8 >= warnThresholdRatio
      const v2 = guard.recordStep({ toolName: "agent_step", arguments: { step: 2 }, depth: 4 });
      expect(v2.action).toBe("warn");
      expect(v2.severity).toBe("medium");
      expect(v2.violations.some((v) => v.code === "LOOP001" && v.action === "warn")).toBe(true);

      // 6 > 5 -> halt (high)
      const v3 = guard.recordStep({ toolName: "agent_step", arguments: { step: 3 }, depth: 6 });
      expect(v3.action).toBe("halt");
      expect(v3.halted).toBe(true);
      expect(v3.severity).toBe("high");
      expect(v3.violations.some((v) => v.code === "LOOP001" && v.action === "halt")).toBe(true);
    });

    it("flags critical severity on extreme recursion depth and handles maxDepth=0", () => {
      const extreme = analyzeExecutionTrace(
        [
          { toolName: "recurse", arguments: { n: 1 }, depth: 9 },
          { toolName: "unwind", arguments: { n: 2 }, depth: 0 },
        ],
        { maxDepth: 4 },
      );
      expect(extreme.action).toBe("halt");
      expect(extreme.severity).toBe("critical");
      expect(extreme.firstHaltStepIndex).toBe(0);
      expect(extreme.budget.maxDepthObserved).toBe(9);
      expect(extreme.budget.depthRemaining).toBe(0);

      const zeroDepthOk = analyzeExecutionTrace([{ toolName: "top", depth: 0 }], { maxDepth: 0 });
      expect(zeroDepthOk.action).toBe("allow");

      const zeroDepthFail = analyzeExecutionTrace([{ toolName: "nested", depth: 1 }], { maxDepth: 0 });
      expect(zeroDepthFail.action).toBe("halt");
      expect(zeroDepthFail.violations[0]?.code).toBe("LOOP001");
    });
  });

  describe("LOOP002: tool call, token, and USD cost budgets", () => {
    it("enforces maxToolCalls with early warning and hard halt", () => {
      const warnReport = analyzeExecutionTrace(
        [
          { toolName: "t1" },
          { toolName: "t2" },
          { toolName: "t3" },
          { toolName: "t4" },
        ],
        { maxToolCalls: 5, warnThresholdRatio: 0.8 },
      );
      expect(warnReport.action).toBe("warn");
      expect(warnReport.violations.some((v) => v.code === "LOOP002" && v.details?.metric === "tool_calls")).toBe(true);
      expect(warnReport.budget.toolCallsRemaining).toBe(1);

      const haltReport = analyzeExecutionTrace(
        [
          { toolName: "t1" },
          { toolName: "t2" },
          { toolName: "t3" },
          { toolName: "t4" },
          { toolName: "t5" },
          { toolName: "t6" },
        ],
        { maxToolCalls: 5, warnThresholdRatio: 0.8 },
      );
      expect(haltReport.action).toBe("halt");
      expect(haltReport.firstHaltStepIndex).toBe(5);
      expect(haltReport.budget.toolCallsRemaining).toBe(0);
    });

    it("enforces cumulative maxTokens and maxCostUsd without IEEE-754 false positives", () => {
      // 0.1 + 0.1 + 0.1 in JS === 0.30000000000000004; must not falsely exceed maxCostUsd=0.3
      const exactBudget = analyzeExecutionTrace(
        [
          { toolName: "llm_call", arguments: { i: 1 }, tokens: 200, costUsd: 0.1 },
          { toolName: "llm_call", arguments: { i: 2 }, tokens: 200, costUsd: 0.1 },
          { toolName: "llm_call", arguments: { i: 3 }, tokens: 200, costUsd: 0.1 },
        ],
        { maxTokens: 1000, maxCostUsd: 0.3, warnThresholdRatio: false },
      );
      expect(exactBudget.action).toBe("allow");
      expect(exactBudget.budget.costUsdUsed).toBe(0.3);
      expect(exactBudget.budget.costUsdRemaining).toBe(0);

      const exceeded = analyzeExecutionTrace(
        [
          { toolName: "embed", arguments: { id: 1 }, tokens: 600, costUsd: 0.25 },
          { toolName: "reason", arguments: { id: 2 }, tokens: 650, costUsd: 0.3 },
        ],
        { maxTokens: 1000, maxCostUsd: 0.5 },
      );
      expect(exceeded.action).toBe("halt");
      const loop002Metrics = exceeded.violations
        .filter((v) => v.code === "LOOP002")
        .map((v) => v.details?.metric);
      expect(loop002Metrics).toContain("tokens");
      expect(loop002Metrics).toContain("cost_usd");
      expect(exceeded.budget.tokensRemaining).toBe(0);
      expect(exceeded.budget.costUsdRemaining).toBe(0);
    });
  });

  describe("LOOP003: duplicate identical tool calls with canonical argument matching", () => {
    it("canonicalizes nested key order, JSON strings, and undefined/empty arguments", () => {
      expect(canonicalizeToolArguments({ b: 2, a: { y: 1, x: 0 } })).toBe(
        canonicalizeToolArguments('{"a":{"x":0,"y":1},"b":2}'),
      );
      expect(canonicalizeToolArguments(undefined)).toBe("{}");

      const report = analyzeExecutionTrace(
        [
          { toolName: "query_db", arguments: { limit: 10, filter: { role: "admin", active: true } } },
          { toolName: "query_db", arguments: { filter: { active: true, role: "admin" }, limit: 10 } },
          { toolName: "query_db", arguments: '{"filter":{"active":true,"role":"admin"},"limit":10}' },
        ],
        { maxIdenticalCalls: 3 },
      );

      expect(report.action).toBe("halt");
      expect(report.firstWarnStepIndex).toBe(1);
      expect(report.firstHaltStepIndex).toBe(2);
      expect(report.violations.some((v) => v.code === "LOOP003" && v.action === "halt")).toBe(true);
      expect(Object.values(report.duplicateSignatures)).toContain(3);
    });

    it("supports global vs consecutive identicalCallScope and ignores distinct argument calls", () => {
      const distinct = analyzeExecutionTrace(
        [
          { toolName: "fetch_page", arguments: { page: 1 } },
          { toolName: "fetch_page", arguments: { page: 2 } },
          { toolName: "fetch_page", arguments: { page: 3 } },
          { toolName: "fetch_page", arguments: { page: 4 } },
        ],
        { maxIdenticalCalls: 2 },
      );
      expect(distinct.action).toBe("allow");

      const interleaved = [
        { toolName: "ping" },
        { toolName: "status", arguments: { id: 1 } },
        { toolName: "ping", arguments: {} },
        { toolName: "status", arguments: { id: 2 } },
        { toolName: "ping" },
      ];

      const globalScope = analyzeExecutionTrace(interleaved, {
        maxIdenticalCalls: 3,
        identicalCallScope: "global",
      });
      expect(globalScope.action).toBe("halt");
      expect(globalScope.violations[0]?.code).toBe("LOOP003");

      const consecutiveScope = analyzeExecutionTrace(interleaved, {
        maxIdenticalCalls: 3,
        identicalCallScope: "consecutive",
      });
      expect(consecutiveScope.action).toBe("allow");
      expect(Object.values(consecutiveScope.duplicateSignatures)).toContain(3);
    });
  });

  describe("LOOP004: 2-step & 3-step ping-pong / oscillating cycles", () => {
    it("halts on 2-step ping-pong cycles (A -> B -> A -> B) without false positives on A -> A -> A", () => {
      const pingPong = analyzeExecutionTrace(
        [
          { toolName: "check_job", arguments: { jobId: "j1", verbose: false } },
          { toolName: "retry_job", arguments: { jobId: "j1" } },
          { toolName: "check_job", arguments: { verbose: false, jobId: "j1" } },
          { toolName: "retry_job", arguments: { jobId: "j1" } },
        ],
        { maxIdenticalCalls: 5, maxCycleRepeats: 2 },
      );

      expect(pingPong.action).toBe("halt");
      expect(pingPong.firstHaltStepIndex).toBe(3);
      const cycleViolation = pingPong.violations.find((v) => v.code === "LOOP004");
      expect(cycleViolation).toBeDefined();
      expect(cycleViolation?.details?.cycleLength).toBe(2);

      // Pure identical repetition A -> A -> A -> A should classify as LOOP003, never LOOP004
      const purelyIdentical = analyzeExecutionTrace(
        [
          { toolName: "same", arguments: { x: 1 } },
          { toolName: "same", arguments: { x: 1 } },
          { toolName: "same", arguments: { x: 1 } },
          { toolName: "same", arguments: { x: 1 } },
        ],
        { maxIdenticalCalls: 3, maxCycleRepeats: 2 },
      );
      expect(purelyIdentical.violations.some((v) => v.code === "LOOP003")).toBe(true);
      expect(purelyIdentical.violations.some((v) => v.code === "LOOP004")).toBe(false);
    });

    it("detects 3-step cycles (A -> B -> C -> A -> B -> C) with early warning at step 5", () => {
      const steps = [
        { toolName: "fetch", arguments: { cursor: "0" } },
        { toolName: "transform", arguments: { mode: "strict" } },
        { toolName: "reset_cursor", arguments: { target: "0" } },
        { toolName: "fetch", arguments: { cursor: "0" } },
        { toolName: "transform", arguments: { mode: "strict" } },
        { toolName: "reset_cursor", arguments: { target: "0" } },
      ];

      const emerging = analyzeExecutionTrace(steps.slice(0, 5), {
        maxIdenticalCalls: 5,
        maxCycleRepeats: 2,
      });
      expect(emerging.action).toBe("warn");
      expect(emerging.violations.some((v) => v.code === "LOOP004" && v.action === "warn")).toBe(true);

      const fullCycle = analyzeExecutionTrace(steps, {
        maxIdenticalCalls: 5,
        maxCycleRepeats: 2,
      });
      expect(fullCycle.action).toBe("halt");
      expect(fullCycle.firstHaltStepIndex).toBe(5);
      const v = fullCycle.violations.find((x) => x.code === "LOOP004");
      expect(v?.action).toBe("halt");
      expect(v?.details?.cycleLength).toBe(3);
    });

    it("avoids false positives on normal multi-file read/edit loops while supporting tool_name cycle mode", () => {
      const normalWorkflow = [
        { toolName: "read_file", arguments: { path: "a.ts" } },
        { toolName: "edit_file", arguments: { path: "a.ts" } },
        { toolName: "read_file", arguments: { path: "b.ts" } },
        { toolName: "edit_file", arguments: { path: "b.ts" } },
        { toolName: "read_file", arguments: { path: "c.ts" } },
        { toolName: "edit_file", arguments: { path: "c.ts" } },
      ];

      const canonicalMode = analyzeExecutionTrace(normalWorkflow, { maxCycleRepeats: 2 });
      expect(canonicalMode.action).toBe("allow");

      const toolNameMode = analyzeExecutionTrace(normalWorkflow, {
        maxCycleRepeats: 3,
        cycleMatchMode: "tool_name",
      });
      expect(toolNameMode.action).toBe("halt");
      expect(toolNameMode.violations.some((v) => v.code === "LOOP004")).toBe(true);
    });
  });

  describe("LOOP005: sliding-window rate burst checks", () => {
    it("allows calls spaced across windows and halts on rapid bursts inside burstWindowMs", () => {
      const spaced = analyzeExecutionTrace(
        [
          { toolName: "t", arguments: { i: 1 }, timestampMs: 1000 },
          { toolName: "t", arguments: { i: 2 }, timestampMs: 1200 },
          { toolName: "t", arguments: { i: 3 }, timestampMs: 1400 },
          { toolName: "t", arguments: { i: 4 }, timestampMs: 2000 },
          { toolName: "t", arguments: { i: 5 }, timestampMs: 2200 },
          { toolName: "t", arguments: { i: 6 }, timestampMs: 2400 },
        ],
        {
          burstWindowMs: 1000,
          maxCallsInWindow: 3,
          warnThresholdRatio: false,
        },
      );
      expect(spaced.action).toBe("allow");

      const burst = analyzeExecutionTrace(
        [
          { toolName: "t", arguments: { i: 1 }, timestampMs: 5000 },
          { toolName: "t", arguments: { i: 2 }, timestampMs: 5050 },
          { toolName: "t", arguments: { i: 3 }, timestampMs: 5100 },
          { toolName: "t", arguments: { i: 4 }, timestampMs: 5150 },
        ],
        {
          burstWindowMs: 1000,
          maxCallsInWindow: 3,
        },
      );
      expect(burst.action).toBe("halt");
      expect(burst.firstWarnStepIndex).toBe(2);
      expect(burst.firstHaltStepIndex).toBe(3);
      expect(burst.violations.some((v) => v.code === "LOOP005" && v.action === "halt")).toBe(true);
    });

    it("uses injectable clock in live ExecutionLoopGuard for burst detection", () => {
      let currentTime = 10_000;
      const guard = new ExecutionLoopGuard({
        burstWindowMs: 500,
        maxCallsInWindow: 2,
        warnThresholdRatio: false,
        now: () => currentTime,
      });

      expect(guard.recordStep({ toolName: "api", arguments: { i: 1 } }).action).toBe("allow");
      currentTime += 100;
      expect(guard.recordStep({ toolName: "api", arguments: { i: 2 } }).action).toBe("allow");
      currentTime += 100;
      const burstVerdict = guard.recordStep({ toolName: "api", arguments: { i: 3 } });
      expect(burstVerdict.action).toBe("halt");
      expect(burstVerdict.violations[0]?.code).toBe("LOOP005");
    });
  });

  describe("ExecutionLoopGuard stateful lifecycle, dry-run & enforcement", () => {
    it("supports non-mutating checkStep, LoopGuardError on enforceStep, stickyHalt, and reset()", () => {
      let clock = 0;
      const guard = new ExecutionLoopGuard({
        maxToolCalls: 3,
        maxIdenticalCalls: 2,
        warnThresholdRatio: false,
        now: () => {
          clock += 1000;
          return clock;
        },
      });

      // Dry-run checkStep must not mutate internal counters or history
      const preview = guard.checkStep({ toolName: "lookup", arguments: { id: 1 } });
      expect(preview.action).toBe("allow");
      expect(guard.getHistory()).toHaveLength(0);
      expect(guard.getStatus().budget.toolCallsUsed).toBe(0);

      guard.enforceStep({ toolName: "lookup", arguments: { id: 1 } });
      expect(guard.getHistory()).toHaveLength(1);
      expect(guard.isHalted()).toBe(false);

      // Dry-run sees impending LOOP003 halt without tripping guard yet
      const impending = guard.checkStep({ toolName: "lookup", arguments: { id: 1 } });
      expect(impending.action).toBe("halt");
      expect(guard.isHalted()).toBe(false);

      // Live enforceStep throws LoopGuardError and sets stickyHalt
      let thrown: unknown;
      try {
        guard.enforceStep({ toolName: "lookup", arguments: { id: 1 } });
      } catch (err) {
        thrown = err;
      }
      expect(thrown).toBeInstanceOf(LoopGuardError);
      expect((thrown as LoopGuardError).verdict.action).toBe("halt");
      expect(guard.isHalted()).toBe(true);

      // Sticky circuit breaker keeps halting even on a distinct tool until reset()
      const postHalt = guard.recordStep({ toolName: "different_tool", arguments: { ok: true } });
      expect(postHalt.action).toBe("halt");
      expect(postHalt.violations.some((v) => v.code === "LOOP003")).toBe(true);

      guard.reset();
      expect(guard.isHalted()).toBe(false);
      expect(guard.getHistory()).toHaveLength(0);
      expect(guard.recordStep({ toolName: "lookup", arguments: { id: 1 } }).action).toBe("allow");
    });

    it("validates invalid options and empty toolName clearly", () => {
      expect(() => new ExecutionLoopGuard({ maxDepth: -1 })).toThrow(RangeError);
      expect(() => new ExecutionLoopGuard({ maxIdenticalCalls: 0 })).toThrow(RangeError);
      expect(() => new ExecutionLoopGuard({ maxCycleRepeats: 1 })).toThrow(RangeError);
      expect(() => new ExecutionLoopGuard({ warnThresholdRatio: 1.5 })).toThrow(RangeError);
      expect(() => analyzeExecutionTrace([{ toolName: "   " }])).toThrow(TypeError);
    });
  });
});
