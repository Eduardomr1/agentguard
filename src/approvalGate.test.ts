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
});
