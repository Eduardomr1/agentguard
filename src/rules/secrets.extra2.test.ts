import { describe, expect, it } from "vitest";
import { audit } from "../engine.js";
import { redactText } from "../redact.js";

describe("Modern Cloud & DevOps Secret Rules (SEC015 - SEC018)", () => {
  it("detects GitLab personal, pipeline trigger and agent access tokens (SEC015)", () => {
    const patToken = ["glpat", "abcdef1234567890ABCDEF"].join("-");
    const patPrompt = `Here is my gitlab PAT: ${patToken} for CI/CD setup`;
    const resPat = audit(patPrompt, { target: "prompt" });
    expect(resPat.ok).toBe(false);
    expect(resPat.findings.some((f) => f.ruleId === "SEC015")).toBe(true);

    const triggerToken = ["glcbt", "0123456789abcdefABCDEF"].join("-");
    const triggerPrompt = `Trigger token is ${triggerToken} in webhook payload`;
    const resTrigger = audit(triggerPrompt, { target: "prompt" });
    expect(resTrigger.ok).toBe(false);
    expect(resTrigger.findings.some((f) => f.ruleId === "SEC015")).toBe(true);

    const agentToken = ["glagent", "a1b2c3d4e5f6g7h8i9j0k1l2"].join("-");
    const agentPrompt = `Agent registered with token ${agentToken}`;
    const resAgent = audit(agentPrompt, { target: "prompt" });
    expect(resAgent.ok).toBe(false);
    expect(resAgent.findings.some((f) => f.ruleId === "SEC015")).toBe(true);
  });

  it("detects Cloudflare API tokens and Global keys (SEC016)", () => {
    const cfKey = ["4f1a2b3c4d5e6f7a", "8b9c0d1e2f3a4b5c", "6d7e8f9a"].join("");
    const cfPrompt = `CLOUDFLARE_API_KEY = "${cfKey}" for DNS routing`;
    const res = audit(cfPrompt, { target: "prompt" });
    expect(res.ok).toBe(false);
    expect(res.findings.some((f) => f.ruleId === "SEC016")).toBe(true);

    const cfTokenPrompt = "CLOUDFLARE_TOKEN: Wxyz1234_abcdefghij-KLMNOPQRSTUV12345678";
    const resToken = audit(cfTokenPrompt, { target: "prompt" });
    expect(resToken.ok).toBe(false);
    expect(resToken.findings.some((f) => f.ruleId === "SEC016")).toBe(true);
  });

  it("detects Twilio Account SIDs and API keys (SEC017)", () => {
    const twilioSid = ["AC", "0123456789abcdef", "0123456789abcdef"].join("");
    const twilioSidPrompt = `Twilio credentials: SID ${twilioSid} for sending SMS`;
    const resSid = audit(twilioSidPrompt, { target: "prompt" });
    expect(resSid.ok).toBe(false);
    expect(resSid.findings.some((f) => f.ruleId === "SEC017")).toBe(true);

    const twilioKey = ["SK", "fedcba9876543210", "fedcba9876543210"].join("");
    const twilioKeyPrompt = `Twilio Secret Key ${twilioKey} ready`;
    const resKey = audit(twilioKeyPrompt, { target: "prompt" });
    expect(resKey.ok).toBe(false);
    expect(resKey.findings.some((f) => f.ruleId === "SEC017")).toBe(true);
  });

  it("detects Supabase personal access tokens and service role keys (SEC018)", () => {
    const sbPat = ["sbp", "0123456789abcdef0123456789abcdef01234567"].join("_");
    const sbPatPrompt = `Connect database with ${sbPat} token`;
    const resPat = audit(sbPatPrompt, { target: "prompt" });
    expect(resPat.ok).toBe(false);
    expect(resPat.findings.some((f) => f.ruleId === "SEC018")).toBe(true);

    const sbRolePrompt = "supabase_service_role_key: 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.dummysecretpayload'";
    const resRole = audit(sbRolePrompt, { target: "prompt" });
    expect(resRole.ok).toBe(false);
    expect(resRole.findings.some((f) => f.ruleId === "SEC018")).toBe(true);
  });

  it("detects DigitalOcean, Databricks, PyPI, and HashiCorp Vault tokens (SEC019 - SEC022)", () => {
    const doTok = ["dop", "v1", "a".repeat(64)].join("_");
    const dbTok = ["dapi", "0123456789abcdef0123456789abcdef"].join("");
    const pypiTok = ["pypi-AgEIcHlwaS5vcmc", "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789"].join("");
    const vaultTok = ["hvs", "CAESIJ0123456789abcdefGHIJKLMN"].join(".");

    const doRes = audit(`DO=${doTok}`, { target: "output" });
    expect(doRes.findings.some((f) => f.ruleId === "SEC019")).toBe(true);

    const dbRes = audit(`DATABRICKS=${dbTok}`, { target: "output" });
    expect(dbRes.findings.some((f) => f.ruleId === "SEC020")).toBe(true);

    const pypiRes = audit(`TWINE_PASSWORD=${pypiTok}`, { target: "output" });
    expect(pypiRes.findings.some((f) => f.ruleId === "SEC021")).toBe(true);

    const vaultRes = audit(`VAULT_TOKEN=${vaultTok}`, { target: "output" });
    expect(vaultRes.findings.some((f) => f.ruleId === "SEC022")).toBe(true);
    expect(redactText(`VAULT_TOKEN=${vaultTok}`, vaultRes.findings)).toContain("[REDACTED:SEC022]");
  });
});
