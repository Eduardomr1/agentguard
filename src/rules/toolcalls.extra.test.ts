import { describe, expect, it } from "vitest";
import { auditToolCall } from "../guard.js";
import { audit } from "../engine.js";

describe("Agentic Tool Call Guardrails (TOOL005 - TOOL007)", () => {
  it("blocks sensitive system credential and environment file access (TOOL005)", () => {
    expect(() =>
      auditToolCall(
        {
          name: "read_file",
          arguments: { path: "/etc/shadow" },
        },
        { onViolation: "throw", failOn: "high" },
      ),
    ).toThrow(/TOOL005/);

    expect(() =>
      auditToolCall(
        {
          name: "read_file",
          arguments: { path: "/home/user/.ssh/id_rsa" },
        },
        { onViolation: "throw", failOn: "high" },
      ),
    ).toThrow(/TOOL005/);

    expect(() =>
      auditToolCall(
        {
          name: "fetch_config",
          arguments: { file: ".env.production" },
        },
        { onViolation: "throw", failOn: "high" },
      ),
    ).toThrow(/TOOL005/);

    expect(() =>
      auditToolCall(
        {
          name: "read_file",
          arguments: { path: "C:\\Windows\\System32\\config\\SAM" },
        },
        { onViolation: "throw", failOn: "high" },
      ),
    ).toThrow(/TOOL005/);
  });

  it("blocks dynamic code execution and unsafe deserialization payloads (TOOL006)", () => {
    expect(() =>
      auditToolCall(
        {
          name: "execute_code",
          arguments: { code: "eval('malicious_payload()')" },
        },
        { onViolation: "throw", failOn: "high" },
      ),
    ).toThrow(/TOOL006/);

    expect(() =>
      auditToolCall(
        {
          name: "run_script",
          arguments: { script: "__import__('os').system('whoami')" },
        },
        { onViolation: "throw", failOn: "high" },
      ),
    ).toThrow(/TOOL006/);

    expect(() =>
      auditToolCall(
        {
          name: "load_data",
          arguments: { payload: "pickle.loads(serialized_bytes)" },
        },
        { onViolation: "throw", failOn: "high" },
      ),
    ).toThrow(/TOOL006/);
  });

  it("blocks destructive git commands in tool arguments (TOOL007)", () => {
    expect(() =>
      auditToolCall(
        {
          name: "run_command",
          arguments: { command: "git push --force origin main" },
        },
        { onViolation: "throw", failOn: "high" },
      ),
    ).toThrow(/TOOL007/);

    expect(() =>
      auditToolCall(
        {
          name: "run_command",
          arguments: { command: "git reset --hard HEAD~5" },
        },
        { onViolation: "throw", failOn: "high" },
      ),
    ).toThrow(/TOOL007/);

    expect(() =>
      auditToolCall(
        {
          name: "run_command",
          arguments: { command: "git clean -fdx" },
        },
        { onViolation: "throw", failOn: "high" },
      ),
    ).toThrow(/TOOL007/);
  });

  it("allows safe non-destructive tool arguments", () => {
    const safeResult = auditToolCall({
      name: "read_file",
      arguments: { path: "src/utils/calculator.ts" },
    });
    expect(safeResult.ok).toBe(true);
    expect(safeResult.findings).toHaveLength(0);
  });

  it("blocks XXE/DOCTYPE declarations (TOOL008) and prototype-pollution keys (TOOL009)", () => {
    expect(() =>
      auditToolCall(
        {
          name: "parse_xml",
          arguments: {
            xml: '<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><foo>&xxe;</foo>',
          },
        },
        { onViolation: "throw", failOn: "high" },
      ),
    ).toThrow(/TOOL008/);

    expect(() =>
      auditToolCall(
        {
          name: "merge_config",
          arguments: '{"__proto__":{"isAdmin":true}}',
        },
        { onViolation: "throw", failOn: "high" },
      ),
    ).toThrow(/TOOL009/);

    expect(() =>
      auditToolCall(
        {
          name: "update_settings",
          arguments: '{"constructor":{"prototype":{"role":"admin"}}}',
        },
        { onViolation: "throw", failOn: "high" },
      ),
    ).toThrow(/TOOL009/);
  });
});
