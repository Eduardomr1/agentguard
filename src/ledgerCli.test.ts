import { describe, expect, it } from "vitest";
import { AuditLedger } from "./auditLedger.js";
import { runCli } from "./cli.js";

describe("CLI `ledger` command", () => {
  it("lists ledger subcommand and --require-hmac in --help output", async () => {
    const out: string[] = [];
    const code = await runCli(["--help"], {
      stdout: (s) => out.push(s),
      stderr: () => {},
    });
    expect(code).toBe(0);
    const help = out.join("");
    expect(help).toContain("agentguard ledger [file|-]");
    expect(help).toContain("--require-hmac");
  });

  it("verifies an intact HMAC-signed JSONL ledger (exit 0) in JSON and Markdown modes", async () => {
    const key = "cli-ledger-key";
    const ledger = new AuditLedger({ secretKey: key });
    ledger.append({
      kind: "prompt_audit",
      decision: "allow",
      summary: "clean prompt",
      timestampMs: 1000,
    });
    ledger.append({
      kind: "egress",
      decision: "block",
      ruleCodes: ["NET001"],
      severity: "critical",
      summary: "blocked IMDS",
      timestampMs: 2000,
    });
    const jsonl = ledger.toJsonl();

    const outJson: string[] = [];
    const codeJson = await runCli(
      ["ledger", "-", "--secret-key", key, "--require-hmac", "--json"],
      {
        stdout: (s) => outJson.push(s),
        stderr: () => {},
        readInput: () => jsonl,
      },
    );
    expect(codeJson).toBe(0);
    const parsed = JSON.parse(outJson.join(""));
    expect(parsed.verification.ok).toBe(true);
    expect(parsed.summary.totalEntries).toBe(2);

    const outMd: string[] = [];
    const codeMd = await runCli(
      ["ledger", "-", "--secret-key", key, "--require-hmac", "--markdown", "-"],
      {
        stdout: (s) => outMd.push(s),
        stderr: () => {},
        readInput: () => jsonl,
      },
    );
    expect(codeMd).toBe(0);
    expect(outMd.join("")).toContain("VERIFIED (INTACT)");
    expect(outMd.join("")).toContain("`NET001`");
  });

  it("returns exit code 1 when ledger chain is tampered or HMAC fails", async () => {
    const ledger = new AuditLedger({ secretKey: "secret-a" });
    ledger.append({ kind: "tool_call", decision: "allow", summary: "ok", timestampMs: 1000 });
    const tampered = [{ ...ledger.entries()[0]!, summary: "forged summary" }];

    const out: string[] = [];
    const code = await runCli(
      ["ledger", "-", "--secret-key", "secret-a", "--require-hmac"],
      {
        stdout: (s) => out.push(s),
        stderr: () => {},
        readInput: () => JSON.stringify(tampered),
      },
    );
    expect(code).toBe(1);
    expect(out.join("")).toContain("Status: TAMPERED");
    expect(out.join("")).toContain("LED001");
  });

  it("returns exit code 2 for empty or invalid JSONL input", async () => {
    const err1: string[] = [];
    const code1 = await runCli(["ledger", "-"], {
      stdout: () => {},
      stderr: (s) => err1.push(s),
      readInput: () => "   ",
    });
    expect(code1).toBe(2);
    expect(err1.join("")).toContain("empty");

    const err2: string[] = [];
    const code2 = await runCli(["ledger", "-"], {
      stdout: () => {},
      stderr: (s) => err2.push(s),
      readInput: () => "{not-valid-jsonl",
    });
    expect(code2).toBe(2);
    expect(err2.join("")).toContain("Invalid ledger");
  });
});
