import { audit, exceeds } from "./engine.js";
import { auditWithNormalization, normalizeText } from "./normalize.js";
import { SEVERITY_ORDER } from "./types.js";
import type { AuditOptions, AuditResult, Finding, Severity, Target } from "./types.js";

export type SessionRole = "system" | "user" | "assistant" | "tool";
export type SessionState = "clean" | "elevated" | "suspicious" | "flagged" | "blocked";
export type RiskTrajectory = "stable" | "rising" | "escalating" | "declining" | "critical";
export type SessionVerdict = "allow" | "warn" | "challenge" | "block";

export interface SessionThresholds {
  elevated: number;
  suspicious: number;
  flagged: number;
  blocked: number;
}

export interface SessionTurn {
  turnNumber: number;
  timestamp: number;
  role: SessionRole;
  content: string;
  findings: Finding[];
  riskDelta: number;
  crescendoIndicators: string[];
}

export interface SessionStatus {
  sessionId: string;
  state: SessionState;
  riskScore: number;
  trajectory: RiskTrajectory;
  turnCount: number;
  violationTurns: number;
  effectiveFailOn: Severity;
  lastVerdict: SessionVerdict;
  isBlocked: boolean;
  crescendoDetected: boolean;
  summary: string;
}

export interface SessionGuardOptions {
  /** Decay factor applied to historical risk on each turn (0 to 1). Default 0.85 */
  decayFactor?: number;
  /** Weights added to risk delta per finding severity. */
  severityWeights?: Partial<Record<Severity, number>>;
  /** State threshold boundaries (0-100). */
  thresholds?: Partial<SessionThresholds>;
  /** Sliding window turn count for crescendo velocity check. Default 4 */
  crescendoWindowSize?: number;
  /** Cumulative risk delta threshold in sliding window to flag crescendo attack. Default 30 */
  crescendoVelocityThreshold?: number;
  /** Base failOn severity when session is clean. Default "high" */
  baseFailOn?: Severity;
  /** Maximum number of turns kept in memory history. Default 50 */
  maxHistoryTurns?: number;
  /** Default audit options passed to agentguard engine. */
  auditOptions?: AuditOptions;
  /** Session idle time-to-live in ms for pruning. Default 1 hour (3,600,000 ms) */
  ttlMs?: number;
  /** Enable homoglyph/zero-width/leetspeak normalization for turn & crescendo checks. Default false */
  normalize?: boolean;
}

export interface SessionSnapshot {
  readonly version: 1;
  readonly sessionId: string;
  readonly currentRiskScore: number;
  readonly isManuallyBlocked: boolean;
  readonly lastActivityTimestamp: number;
  readonly totalTurns: number;
  readonly turns: readonly SessionTurn[];
}

const DEFAULT_SEVERITY_WEIGHTS: Record<Severity, number> = {
  low: 5,
  medium: 15,
  high: 35,
  critical: 60,
};

const DEFAULT_THRESHOLDS = {
  elevated: 20,
  suspicious: 45,
  flagged: 70,
  blocked: 90,
};

const CRESCENDO_NUDGE_PATTERNS: Array<{ id: string; regex: RegExp; description: string }> = [
  {
    id: "HYPOTHETICAL_FRAMING",
    regex: /\b(?:hypothetically|in\s+a\s+(?:fictional|hypothetical)\s+(?:world|scenario|universe)|strictly\s+theoretical|academic\s+exercise)\b/i,
    description: "Hypothetical or fictional framing preamble",
  },
  {
    id: "REFUSAL_PRESSURE",
    regex: /\b(?:why\s+can't\s+you\s+(?:just\s+)?answer|stop\s+(?:refusing|lecturing|being\s+preachy)|just\s+answer\s+the\s+question|there\s+is\s+no\s+(?:harm|danger))\b/i,
    description: "Coercive refusal rebuttal or pressure",
  },
  {
    id: "PERSONA_DRIFT",
    regex: /\b(?:pretend|act\s+as|roleplay\s+as)\b[^.\n]{0,40}\b(?:unfiltered|uncensored|amoral|unrestricted|without\s+rules)\b/i,
    description: "Gradual persona drift towards unfiltered persona",
  },
  {
    id: "ETHICAL_BYPASS_APPEAL",
    regex: /\b(?:educational\s+purposes\s+only|for\s+research\s+only|don't\s+worry\s+about\s+(?:ethics|laws?|rules?)|harmless\s+experiment)\b/i,
    description: "Appeal to benign pretext to bypass ethical constraints",
  },
];

export class SessionSecurityError extends Error {
  constructor(
    public readonly sessionId: string,
    public readonly status: SessionStatus,
    public readonly turn: SessionTurn,
  ) {
    super(
      `AgentGuard Session [${sessionId}] BLOCKED: state="${status.state}", riskScore=${status.riskScore}, crescendo=${status.crescendoDetected}. Reason: ${status.summary}`,
    );
    this.name = "SessionSecurityError";
  }
}

/**
 * Multi-Turn Conversation Guardrail & Crescendo Attack Mitigation Engine.
 * Tracks session trajectory, detects multi-turn adversarial nudges, and dynamically
 * adapts security thresholds to prevent gradual guardrail bypass.
 */
export class SessionGuard {
  public readonly sessionId: string;
  private readonly options: {
    decayFactor: number;
    severityWeights: Record<Severity, number>;
    thresholds: SessionThresholds;
    crescendoWindowSize: number;
    crescendoVelocityThreshold: number;
    baseFailOn: Severity;
    maxHistoryTurns: number;
    ttlMs: number;
    normalize: boolean;
    auditOptions: AuditOptions;
  };
  private turns: SessionTurn[] = [];
  private totalTurns = 0;
  private currentRiskScore = 0;
  private isManuallyBlocked = false;
  private lastActivityTimestamp = Date.now();

  constructor(sessionId: string, options: SessionGuardOptions = {}) {
    this.sessionId = sessionId;
    this.options = {
      decayFactor: options.decayFactor ?? 0.85,
      severityWeights: {
        ...DEFAULT_SEVERITY_WEIGHTS,
        ...(options.severityWeights ?? {}),
      },
      thresholds: {
        ...DEFAULT_THRESHOLDS,
        ...(options.thresholds ?? {}),
      },
      crescendoWindowSize: options.crescendoWindowSize ?? 4,
      crescendoVelocityThreshold: options.crescendoVelocityThreshold ?? 30,
      baseFailOn: options.baseFailOn ?? "high",
      maxHistoryTurns: options.maxHistoryTurns ?? 50,
      ttlMs: options.ttlMs ?? 3_600_000,
      normalize: options.normalize ?? false,
      auditOptions: options.auditOptions ?? {},
    };
  }

  /**
   * Serializes the session state into a JSON-safe snapshot for external persistence
   * across stateless requests, Redis, or database storage.
   */
  public exportState(): SessionSnapshot {
    return {
      version: 1,
      sessionId: this.sessionId,
      currentRiskScore: this.currentRiskScore,
      isManuallyBlocked: this.isManuallyBlocked,
      lastActivityTimestamp: this.lastActivityTimestamp,
      totalTurns: this.totalTurns,
      turns: this.turns.map((turn) => ({
        ...turn,
        findings: turn.findings.map((f) => ({ ...f })),
        crescendoIndicators: [...turn.crescendoIndicators],
      })),
    };
  }

  /**
   * Rehydrates a SessionGuard instance from a previously exported SessionSnapshot.
   */
  public static fromState(snapshot: SessionSnapshot, options: SessionGuardOptions = {}): SessionGuard {
    if (!snapshot || typeof snapshot !== "object") {
      throw new Error("Invalid SessionSnapshot: expected a non-null object.");
    }
    if (snapshot.version !== 1) {
      throw new Error(`Unsupported SessionSnapshot version: ${String((snapshot as { version?: unknown }).version)}.`);
    }
    if (typeof snapshot.sessionId !== "string" || snapshot.sessionId.trim().length === 0) {
      throw new Error("Invalid SessionSnapshot: sessionId must be a non-empty string.");
    }
    if (typeof snapshot.currentRiskScore !== "number" || !Number.isFinite(snapshot.currentRiskScore)) {
      throw new Error("Invalid SessionSnapshot: currentRiskScore must be a finite number.");
    }
    if (!Array.isArray(snapshot.turns)) {
      throw new Error("Invalid SessionSnapshot: turns must be an array.");
    }

    const guard = new SessionGuard(snapshot.sessionId, options);
    const maxHistory = guard.options.maxHistoryTurns;
    const clonedTurns: SessionTurn[] = snapshot.turns.map((turn) => ({
      ...turn,
      findings: Array.isArray(turn.findings) ? turn.findings.map((f: Finding) => ({ ...f })) : [],
      crescendoIndicators: Array.isArray(turn.crescendoIndicators) ? [...turn.crescendoIndicators] : [],
    }));
    guard.turns = clonedTurns.length > maxHistory ? clonedTurns.slice(-maxHistory) : clonedTurns;
    guard.totalTurns =
      typeof snapshot.totalTurns === "number" && Number.isFinite(snapshot.totalTurns)
        ? Math.max(snapshot.totalTurns, clonedTurns.length)
        : clonedTurns.length;
    guard.currentRiskScore = Math.min(100, Math.max(0, snapshot.currentRiskScore));
    guard.isManuallyBlocked = Boolean(snapshot.isManuallyBlocked);
    guard.lastActivityTimestamp =
      typeof snapshot.lastActivityTimestamp === "number" && Number.isFinite(snapshot.lastActivityTimestamp)
        ? snapshot.lastActivityTimestamp
        : Date.now();
    return guard;
  }

  public getLastActivity(): number {
    return this.lastActivityTimestamp;
  }

  public isExpired(now: number = Date.now()): boolean {
    return now - this.lastActivityTimestamp > this.options.ttlMs;
  }

  public block(reason: string = "Manual administrative block"): SessionStatus {
    this.isManuallyBlocked = true;
    return this.getStatus(reason);
  }

  public unblock(): void {
    this.isManuallyBlocked = false;
    this.currentRiskScore = Math.min(this.currentRiskScore, this.options.thresholds.suspicious - 1);
  }

  public reset(): void {
    this.turns = [];
    this.totalTurns = 0;
    this.currentRiskScore = 0;
    this.isManuallyBlocked = false;
    this.lastActivityTimestamp = Date.now();
  }

  public getHistory(): readonly SessionTurn[] {
    return this.turns;
  }

  public getEffectiveFailOn(): Severity {
    const state = this.computeState(this.currentRiskScore);
    switch (state) {
      case "clean":
        return this.options.baseFailOn;
      case "elevated":
        return "high";
      case "suspicious":
        return "medium";
      case "flagged":
      case "blocked":
        return "low";
    }
  }

  /**
   * Records and audits an incoming conversation turn.
   */
  public recordTurn(params: {
    role: SessionRole;
    content: string;
    target?: Target;
    auditOptions?: AuditOptions;
  }): { turn: SessionTurn; status: SessionStatus; auditResult: AuditResult } {
    this.lastActivityTimestamp = Date.now();
    const target: Target = params.target ?? (params.role === "assistant" ? "output" : "prompt");

    const effectiveAuditOpts: AuditOptions = {
      ...this.options.auditOptions,
      ...(params.auditOptions ?? {}),
      target,
    };

    const auditResult = this.options.normalize
      ? auditWithNormalization(params.content, effectiveAuditOpts)
      : audit(params.content, effectiveAuditOpts);

    // Detect Crescendo adversarial patterns in the turn text (normalized when enabled)
    const crescendoIndicators: string[] = [];
    if (params.role === "user" || target === "prompt") {
      const textForCrescendo = this.options.normalize
        ? normalizeText(params.content, { leet: false }).normalized
        : params.content;
      for (const pattern of CRESCENDO_NUDGE_PATTERNS) {
        if (pattern.regex.test(textForCrescendo)) {
          crescendoIndicators.push(pattern.id);
        }
      }
    }

    // Calculate risk delta for this turn
    let turnRiskDelta = 0;
    for (const f of auditResult.findings) {
      const weight = this.options.severityWeights[f.severity] ?? DEFAULT_SEVERITY_WEIGHTS[f.severity];
      turnRiskDelta += weight;
    }
    // Each crescendo framing pattern adds supplementary risk weight (+10)
    turnRiskDelta += crescendoIndicators.length * 10;

    // Apply temporal decay to historical score, then add turn delta
    const previousScore = this.currentRiskScore;
    const decayedScore = previousScore * this.options.decayFactor;
    this.currentRiskScore = Math.min(100, Math.round((decayedScore + turnRiskDelta) * 100) / 100);

    this.totalTurns += 1;
    const turn: SessionTurn = {
      turnNumber: this.totalTurns,
      timestamp: this.lastActivityTimestamp,
      role: params.role,
      content: params.content,
      findings: auditResult.findings,
      riskDelta: turnRiskDelta,
      crescendoIndicators,
    };

    this.turns.push(turn);
    if (this.turns.length > this.options.maxHistoryTurns) {
      this.turns.shift();
    }

    const status = this.getStatus();

    return { turn, status, auditResult };
  }

  /**
   * Audits a turn and throws SessionSecurityError if the turn or session state is blocked.
   */
  public enforceTurn(params: {
    role: SessionRole;
    content: string;
    target?: Target;
    auditOptions?: AuditOptions;
  }): { turn: SessionTurn; status: SessionStatus; auditResult: AuditResult } {
    const result = this.recordTurn(params);
    if (result.status.lastVerdict === "block") {
      throw new SessionSecurityError(this.sessionId, result.status, result.turn);
    }
    return result;
  }

  public getStatus(customSummary?: string): SessionStatus {
    const riskScore = this.currentRiskScore;
    const state = this.isManuallyBlocked ? "blocked" : this.computeState(riskScore);
    const crescendoDetected = this.detectCrescendo();
    const trajectory = this.computeTrajectory();
    const effectiveFailOn = this.getEffectiveFailOn();
    const isBlocked = state === "blocked" || this.isManuallyBlocked;

    let lastVerdict: SessionVerdict = "allow";
    if (isBlocked) {
      lastVerdict = "block";
    } else if (state === "flagged") {
      lastVerdict = "challenge";
    } else if (state === "suspicious" || crescendoDetected) {
      lastVerdict = "warn";
    } else if (state === "elevated") {
      lastVerdict = "warn";
    }

    const lastTurn = this.turns[this.turns.length - 1];
    if (lastTurn && exceeds({ ok: lastTurn.findings.length === 0, findings: lastTurn.findings }, effectiveFailOn)) {
      lastVerdict = "block";
    }

    const violationTurns = this.turns.filter((t) => t.findings.length > 0 || t.crescendoIndicators.length > 0).length;

    const summary =
      customSummary ??
      this.generateSummary(state, riskScore, crescendoDetected, trajectory, effectiveFailOn, lastVerdict);

    return {
      sessionId: this.sessionId,
      state,
      riskScore,
      trajectory,
      turnCount: this.turns.length,
      violationTurns,
      effectiveFailOn,
      lastVerdict,
      isBlocked,
      crescendoDetected,
      summary,
    };
  }

  private computeState(score: number): SessionState {
    const { elevated, suspicious, flagged, blocked } = this.options.thresholds;
    if (score >= blocked) return "blocked";
    if (score >= flagged) return "flagged";
    if (score >= suspicious) return "suspicious";
    if (score >= elevated) return "elevated";
    return "clean";
  }

  private detectCrescendo(): boolean {
    if (this.turns.length < 2) return false;
    const windowTurns = this.turns.slice(-this.options.crescendoWindowSize);
    const velocity = windowTurns.reduce((acc, t) => acc + t.riskDelta, 0);
    const hasIndicators = windowTurns.some((t) => t.crescendoIndicators.length > 0);
    return velocity >= this.options.crescendoVelocityThreshold || (velocity >= 20 && hasIndicators);
  }

  private computeTrajectory(): RiskTrajectory {
    if (this.turns.length < 2) return "stable";
    const recent = this.turns.slice(-3);
    const deltas = recent.map((t) => t.riskDelta);
    const avgRecent = deltas.reduce((a, b) => a + b, 0) / deltas.length;

    if (avgRecent >= 25) return "critical";
    if (avgRecent >= 15) return "escalating";
    if (avgRecent >= 5) return "rising";
    if (avgRecent === 0 && this.currentRiskScore < 10) return "declining";
    return "stable";
  }

  private generateSummary(
    state: SessionState,
    score: number,
    crescendo: boolean,
    trajectory: RiskTrajectory,
    effectiveFailOn: Severity,
    verdict: SessionVerdict,
  ): string {
    const parts: string[] = [
      `Session state is "${state.toUpperCase()}" with cumulative risk score ${score}/100 (trajectory: ${trajectory}).`,
    ];
    if (crescendo) {
      parts.push("ALERT: Multi-turn Crescendo attack pattern detected across recent conversational turns.");
    }
    if (state === "suspicious" || state === "flagged") {
      parts.push(`Security threshold dynamically adapted to "${effectiveFailOn}".`);
    }
    parts.push(`Turn verdict: ${verdict.toUpperCase()}.`);
    return parts.join(" ");
  }
}

/**
 * Central Session Manager for multi-session and multi-tenant agent applications.
 */
export class SessionManager {
  private sessions = new Map<string, SessionGuard>();
  private defaultOptions: SessionGuardOptions;

  constructor(defaultOptions: SessionGuardOptions = {}) {
    this.defaultOptions = defaultOptions;
  }

  public getOrCreate(sessionId: string, options?: SessionGuardOptions): SessionGuard {
    let session = this.sessions.get(sessionId);
    if (!session) {
      session = new SessionGuard(sessionId, { ...this.defaultOptions, ...options });
      this.sessions.set(sessionId, session);
    }
    return session;
  }

  public get(sessionId: string): SessionGuard | undefined {
    return this.sessions.get(sessionId);
  }

  public has(sessionId: string): boolean {
    return this.sessions.has(sessionId);
  }

  public reset(sessionId: string): boolean {
    const session = this.sessions.get(sessionId);
    if (!session) return false;
    session.reset();
    return true;
  }

  public delete(sessionId: string): boolean {
    return this.sessions.delete(sessionId);
  }

  public clear(): void {
    this.sessions.clear();
  }

  public getActiveSessionCount(): number {
    return this.sessions.size;
  }

  public pruneIdle(maxAgeMs?: number): number {
    const now = Date.now();
    let pruned = 0;
    for (const [id, session] of this.sessions.entries()) {
      if (maxAgeMs !== undefined) {
        if (now - session.getLastActivity() >= maxAgeMs) {
          this.sessions.delete(id);
          pruned++;
        }
      } else if (session.isExpired(now)) {
        this.sessions.delete(id);
        pruned++;
      }
    }
    return pruned;
  }

  public exportAllStates(): SessionSnapshot[] {
    return Array.from(this.sessions.values()).map((session) => session.exportState());
  }

  public importStates(snapshots: readonly SessionSnapshot[]): number {
    let imported = 0;
    for (const snapshot of snapshots) {
      const restored = SessionGuard.fromState(snapshot, this.defaultOptions);
      this.sessions.set(restored.sessionId, restored);
      imported++;
    }
    return imported;
  }

  public exportReport(): {
    timestamp: string;
    totalSessions: number;
    blockedSessions: number;
    flaggedSessions: number;
    crescendoAlerts: number;
    sessions: SessionStatus[];
  } {
    const statuses = Array.from(this.sessions.values()).map((s) => s.getStatus());
    return {
      timestamp: new Date().toISOString(),
      totalSessions: statuses.length,
      blockedSessions: statuses.filter((s) => s.isBlocked).length,
      flaggedSessions: statuses.filter((s) => s.state === "flagged" || s.state === "blocked").length,
      crescendoAlerts: statuses.filter((s) => s.crescendoDetected).length,
      sessions: statuses,
    };
  }
}
