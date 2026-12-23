import { describe, expect, it } from "vitest";
import {
  ApprovalError,
  ApprovalGate,
  enforceApproval,
  evaluateApprovalRequest,
  signApprovalGrant,
  verifyApprovalGrant,
} from "./approvalGate.js";

const SECRET = "hitl-approval-hmac-secret-2026";

describe("ApprovalGate (HITL001-HITL003)", () => {
  it("allows unguarded actions and blocks high-risk actions missing a grant (HITL001)", () => {
    const opts = {
      requireApprovalFor: ["delete_*", "wire_transfer"],
      secretKey: SECRET,
    };

    const safe = evaluateApprovalRequest({ action: "read_balance", arguments: { id: 1 } }, opts);
    expect(safe.ok).toBe(true);
    expect(safe.requiresApproval).toBe(false);

    const unapproved = evaluateApprovalRequest(
      { action: "delete_database", arguments: { db: "prod" } },
      opts,
    );
    expect(unapproved.blocked).toBe(true);
    expect(unapproved.violations[0]?.code).toBe("HITL001");
  });

  it("verifies action-bound HMAC grants and catches tampering, mismatch, approver, and expiry (HITL002)", () => {
    const now = 1_760_000_000_000;
    const grant = signApprovalGrant(
      {
        action: "wire_transfer",
        arguments: { to: "acct-99", amount: 500 },
        approver: "alice@acme.dev",
        issuedAtMs: now,
        ttlMs: 60_000,
      },
      SECRET,
    );

    const valid = verifyApprovalGrant(grant.token, {
      action: "wire_transfer",
      arguments: { amount: 500, to: "acct-99" }, // canonical key order independent
      secretKey: SECRET,
      allowedApprovers: ["alice@acme.dev"],
      nowMs: now + 10_000,
    });
    expect(valid.valid).toBe(true);

    const argTamper = verifyApprovalGrant(grant.token, {
      action: "wire_transfer",
      arguments: { to: "acct-99", amount: 99999 },
      secretKey: SECRET,
      nowMs: now + 10_000,
    });
    expect(argTamper.valid).toBe(false);
    expect(argTamper.reason).toBe("arguments_mismatch");

    const actionTamper = verifyApprovalGrant(grant.token, {
      action: "delete_database",
      arguments: { to: "acct-99", amount: 500 },
      secretKey: SECRET,
      nowMs: now + 10_000,
    });
    expect(actionTamper.valid).toBe(false);
    expect(actionTamper.reason).toBe("action_mismatch");

    const badApprover = verifyApprovalGrant(grant.token, {
      action: "wire_transfer",
      arguments: { to: "acct-99", amount: 500 },
      secretKey: SECRET,
      allowedApprovers: ["bob@acme.dev"],
      nowMs: now + 10_000,
    });
    expect(badApprover.valid).toBe(false);
    expect(badApprover.reason).toBe("approver_not_allowed");

    const expired = verifyApprovalGrant(grant.token, {
      action: "wire_transfer",
      arguments: { to: "acct-99", amount: 500 },
      secretKey: SECRET,
      nowMs: now + 120_000,
    });
    expect(expired.valid).toBe(false);
    expect(expired.expired).toBe(true);
    expect(expired.reason).toBe("expired");
  });

  it("blocks replayed single-use nonces in ApprovalGate (HITL003) and throws ApprovalError", () => {
    const now = 1_760_000_000_000;
    const gate = new ApprovalGate({
      requireApprovalFor: ["deploy_*"],
      secretKey: SECRET,
      allowedApprovers: ["lead@acme.dev"],
      nowMs: now,
    });

    const grant = gate.sign({
      action: "deploy_prod",
      arguments: { sha: "abc123" },
      approver: "lead@acme.dev",
      issuedAtMs: now,
      ttlMs: 120_000,
    });

    const first = gate.enforce({
      action: "deploy_prod",
      arguments: { sha: "abc123" },
      approvalToken: grant.token,
    });
    expect(first.ok).toBe(true);
    expect(first.approver).toBe("lead@acme.dev");

    const replay = gate.evaluate({
      action: "deploy_prod",
      arguments: { sha: "abc123" },
      approvalToken: grant.token,
    });
    expect(replay.blocked).toBe(true);
    expect(replay.violations[0]?.code).toBe("HITL003");

    expect(() =>
      enforceApproval(
        { action: "deploy_prod", arguments: { sha: "abc123" } },
        { requireApprovalFor: ["deploy_*"], secretKey: SECRET },
      ),
    ).toThrowError(ApprovalError);
  });

  it("persists and rehydrates consumed nonces across ApprovalGate instances", () => {
    const now = 1_760_000_000_000;
    const gateA = new ApprovalGate({
      requireApprovalFor: ["delete_*"],
      secretKey: SECRET,
      nowMs: now,
    });

    const grant = gateA.sign({
      action: "delete_bucket",
      arguments: { bucket: "logs-prod" },
      approver: "sec@acme.dev",
      issuedAtMs: now,
      ttlMs: 60_000,
    });

    const first = gateA.enforce({
      action: "delete_bucket",
      arguments: { bucket: "logs-prod" },
      approvalToken: grant.token,
    });
    expect(first.expiresAtMs).toBe(now + 60_000);
    expect(gateA.getConsumedNonceCount()).toBe(1);

    const exported = gateA.exportConsumedNonces(now + 5_000);
    expect(exported).toHaveLength(1);

    const gateB = new ApprovalGate({
      requireApprovalFor: ["delete_*"],
      secretKey: SECRET,
      nowMs: now + 10_000,
    });
    const importedCount = gateB.importConsumedNonces(
      [
        ...exported,
        { nonce: "expired-nonce", expiresAtMs: now + 1_000 },
        { nonce: "  ", expiresAtMs: now + 50_000 },
      ],
      now + 10_000,
    );
    expect(importedCount).toBe(1);
    expect(gateB.getConsumedNonceCount()).toBe(1);

    const replayOnB = gateB.evaluate({
      action: "delete_bucket",
      arguments: { bucket: "logs-prod" },
      approvalToken: grant.token,
    });
    expect(replayOnB.blocked).toBe(true);
    expect(replayOnB.violations[0]?.code).toBe("HITL003");
  });

  it("retains consumed nonces throughout the clockSkewMs grace window before pruning", () => {
    const now = 1_760_000_000_000;
    const gate = new ApprovalGate({
      requireApprovalFor: ["rotate_keys"],
      secretKey: SECRET,
      clockSkewMs: 30_000,
    });

    const grant = gate.sign({
      action: "rotate_keys",
      arguments: { env: "prod" },
      approver: "ops@acme.dev",
      issuedAtMs: now,
      ttlMs: 10_000,
    });

    const first = gate.enforce({
      action: "rotate_keys",
      arguments: { env: "prod" },
      approvalToken: grant.token,
      nowMs: now + 5_000,
    });
    expect(first.ok).toBe(true);

    // At now + 20_000: token is past expiresAtMs (now + 10_000) but still within clockSkewMs (30_000).
    // Nonce must NOT be pruned yet, so replay is blocked with HITL003 instead of re-allowing!
    const replayDuringSkew = gate.evaluate({
      action: "rotate_keys",
      arguments: { env: "prod" },
      approvalToken: grant.token,
      nowMs: now + 20_000,
    });
    expect(replayDuringSkew.blocked).toBe(true);
    expect(replayDuringSkew.violations[0]?.code).toBe("HITL003");

    // Once past expiresAtMs + clockSkewMs (now + 45_000), expired nonces are pruned cleanly.
    expect(gate.exportConsumedNonces(now + 45_000)).toEqual([]);
    expect(gate.getConsumedNonceCount()).toBe(0);
  });
});
