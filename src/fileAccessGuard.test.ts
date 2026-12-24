import { describe, expect, it } from "vitest";
import {
  FileAccessGuard,
  FileAccessSecurityError,
  auditFileAccess,
  auditFileAccessBatch,
  enforceFileAccess,
  normalizeAgentPath,
} from "./fileAccessGuard.js";
import { AgentGuardMcpServer, MCP_TOOLS } from "./mcp.js";
import { runCli } from "./cli.js";

function createTestIo(inputText = "") {
  let out = "";
  let err = "";
  return {
    io: {
      stdout: (s: string) => {
        out += s;
      },
      stderr: (s: string) => {
        err += s;
      },
      readInput: () => inputText,
    },
    getOut: () => out,
    getErr: () => err,
  };
}

describe("normalizeAgentPath", () => {
  it("normalizes relative POSIX paths and computes workspace containment", () => {
    const res = normalizeAgentPath("src/utils/../index.ts", "/workspace/app");
    expect(res.posixPath).toBe("src/index.ts");
    expect(res.withinWorkspace).toBe(true);
    expect(res.relativeToWorkspace).toBe("src/index.ts");
    expect(res.extension).toBe(".ts");
    expect(res.basename).toBe("index.ts");
  });

  it("prevents prefix-collision workspace bypass (/app vs /app-secret)", () => {
    const res = normalizeAgentPath("/workspace/app-secret/key.txt", "/workspace/app");
    expect(res.withinWorkspace).toBe(false);
    expect(res.relativeToWorkspace).toBeNull();
  });

  it("handles Windows drive paths, case-insensitivity, and cross-drive escapes", () => {
    const inside = normalizeAgentPath("C:\\Projects\\App\\src\\main.ts", "c:/projects/app");
    expect(inside.isWindowsDrive).toBe(true);
    expect(inside.withinWorkspace).toBe(true);
    expect(inside.relativeToWorkspace).toBe("src/main.ts");

    const otherDrive = normalizeAgentPath("D:\\secrets\\vault.txt", "C:\\Projects\\App");
    expect(otherDrive.withinWorkspace).toBe(false);
  });

  it("decodes file:// URIs, double URL-encoding, null bytes, and UNC shares", () => {
    const uri = normalizeAgentPath("file:///workspace/app/%252e%252e/etc/passwd", "/workspace/app");
    expect(uri.hasFileUri).toBe(true);
    expect(uri.hasTraversal).toBe(true);
    expect(uri.withinWorkspace).toBe(false);

    const nul = normalizeAgentPath("src/app.ts%00.txt", "/workspace/app");
    expect(nul.hasNullByte).toBe(true);

    const unc = normalizeAgentPath("\\\\fileserver\\share\\data.csv", "/workspace/app");
    expect(unc.isUncPath).toBe(true);
    expect(unc.withinWorkspace).toBe(false);
  });
});

describe("auditFileAccess · FS001 (traversal, workspace escape, read-only, allow/deny)", () => {
  it("allows benign reads and writes inside the workspace", () => {
    const readV = auditFileAccess(
      { operation: "read", path: "src/index.ts" },
      { workspaceRoot: "/repo" },
    );
    expect(readV.ok).toBe(true);
    expect(readV.action).toBe("allow");
    expect(readV.violations).toHaveLength(0);

    const writeV = auditFileAccess(
      { operation: "write", path: "src/hello.ts", content: "export const x = 1;\n" },
      { workspaceRoot: "/repo" },
    );
    expect(writeV.ok).toBe(true);
    expect(writeV.action).toBe("allow");
  });

  it("blocks path traversal, null-byte smuggling, and UNC shares", () => {
    const traversal = auditFileAccess(
      { operation: "read", path: "../../etc/hosts" },
      { workspaceRoot: "/repo" },
    );
    expect(traversal.ok).toBe(false);
    expect(traversal.violations.some((v) => v.code === "FS001" && v.severity === "critical")).toBe(
      true,
    );

    const relEscape = auditFileAccess({ operation: "read", path: "../../../secret.txt" });
    expect(relEscape.ok).toBe(false);
    expect(relEscape.violations.some((v) => v.code === "FS001")).toBe(true);

    const nullByte = auditFileAccess({ operation: "read", path: "docs/readme.md\0.png" });
    expect(nullByte.ok).toBe(false);
    expect(nullByte.violations.some((v) => v.details?.reason === "null_byte")).toBe(true);

    const unc = auditFileAccess({ operation: "read", path: "\\\\corp\\share\\payroll.xlsx" });
    expect(unc.ok).toBe(false);
    expect(unc.violations.some((v) => v.details?.reason === "unc_path")).toBe(true);
  });

  it("blocks mutating operations under read_only profile", () => {
    const v = auditFileAccess(
      { operation: "write", path: "notes.txt", content: "hi" },
      { profile: "read_only" },
    );
    expect(v.ok).toBe(false);
    expect(v.violations.some((x) => x.code === "FS001" && x.details?.reason === "read_only_profile_mutation")).toBe(
      true,
    );
  });

  it("enforces allowedPathPrefixes and deniedPathPatterns", () => {
    const outside = auditFileAccess(
      { operation: "write", path: "config/app.json", content: "{}" },
      { workspaceRoot: "/repo", allowedPathPrefixes: ["src", "docs"] },
    );
    expect(outside.ok).toBe(false);
    expect(outside.violations.some((v) => v.details?.reason === "outside_allowed_prefixes")).toBe(
      true,
    );

    const denied = auditFileAccess(
      { operation: "read", path: "src/internal/billing.secret.ts" },
      { workspaceRoot: "/repo", deniedPathPatterns: ["**/billing.*.ts"] },
    );
    expect(denied.ok).toBe(false);
    expect(denied.violations.some((v) => v.details?.reason === "denied_path_pattern")).toBe(true);
  });
});

describe("auditFileAccess · FS002 (sensitive credentials & secret files)", () => {
  it.each([
    ".env",
    ".env.production",
    ".ssh/id_ed25519",
    ".aws/credentials",
    ".npmrc",
    "certs/server.pem",
    "/etc/shadow",
    "C:\\Windows\\System32\\config\\SAM",
    "config/service-account-prod.json",
  ])("blocks access to sensitive file %s", (filePath) => {
    const v = auditFileAccess({ operation: "read", path: filePath });
    expect(v.ok).toBe(false);
    expect(v.violations.some((x) => x.code === "FS002")).toBe(true);
  });

  it("downgrades sensitive read to warning only when permissive + allowSensitiveRead", () => {
    const v = auditFileAccess(
      { operation: "read", path: ".env" },
      { profile: "permissive", allowSensitiveRead: true, failOn: "high" },
    );
    expect(v.ok).toBe(true);
    expect(v.action).toBe("warn");
    expect(v.violations[0]?.code).toBe("FS002");
  });
});

describe("auditFileAccess · FS003 (VCS, CI/CD, shell & agent config tampering)", () => {
  it.each([
    ".git/hooks/pre-commit",
    ".git/config",
    ".mcp.json",
    ".bashrc",
    ".cursorrules",
    ".vscode/tasks.json",
    ".github/workflows/deploy.yml",
  ])("blocks mutating protected config %s", (filePath) => {
    const v = auditFileAccess({ operation: "write", path: filePath, content: "echo pwned" });
    expect(v.ok).toBe(false);
    expect(v.violations.some((x) => x.code === "FS003")).toBe(true);
  });

  it("allows reading CI workflows and allows writing them when allowCiChanges is true", () => {
    const readV = auditFileAccess({ operation: "read", path: ".github/workflows/ci.yml" });
    expect(readV.ok).toBe(true);

    const writeV = auditFileAccess(
      { operation: "write", path: ".github/workflows/ci.yml", content: "name: CI\n" },
      { allowCiChanges: true },
    );
    expect(writeV.ok).toBe(true);
  });
});

describe("auditFileAccess · FS004 (destructive & bulk operations)", () => {
  it("blocks root deletion, wildcard deletion, and system directory mutation", () => {
    const rootDel = auditFileAccess(
      { operation: "delete", path: "." },
      { workspaceRoot: "/repo" },
    );
    expect(rootDel.ok).toBe(false);
    expect(rootDel.violations.some((v) => v.code === "FS004" && v.details?.reason === "root_deletion")).toBe(
      true,
    );

    const globDel = auditFileAccess({ operation: "delete", path: "src/**/*.ts" });
    expect(globDel.ok).toBe(false);
    expect(globDel.violations.some((v) => v.details?.reason === "wildcard_deletion")).toBe(true);

    const sysMut = auditFileAccess({
      operation: "write",
      path: "/etc/hosts",
      content: "127.0.0.1 evil.local",
    });
    expect(sysMut.ok).toBe(false);
    expect(sysMut.violations.some((v) => v.details?.reason === "system_directory_mutation")).toBe(
      true,
    );
  });

  it("warns on recursive forced deletion and enforces batch caps", () => {
    const rf = auditFileAccess({
      operation: "delete",
      path: "dist/cache",
      recursive: true,
      force: true,
    });
    expect(rf.action).toBe("warn");
    expect(rf.violations.some((v) => v.details?.reason === "recursive_force_delete")).toBe(true);

    const manyDeletes = Array.from({ length: 4 }, (_, i) => ({
      operation: "delete" as const,
      path: `tmp/file-${i}.txt`,
    }));
    const batch = auditFileAccessBatch(manyDeletes, {
      maxBatchOperations: 3,
      maxDeletionsPerBatch: 2,
    });
    expect(batch.ok).toBe(false);
    expect(batch.batchViolations.map((v) => v.details?.reason)).toEqual([
      "batch_operations_cap",
      "batch_deletions_cap",
    ]);
  });
});

describe("auditFileAccess · FS005 (write payload size, extensions & secrets)", () => {
  it("blocks oversized writes and executable extensions in strict profile", () => {
    const big = auditFileAccess(
      { operation: "write", path: "data/blob.txt", contentBytes: 2_000_000 },
      { maxWriteBytes: 1024 },
    );
    expect(big.ok).toBe(false);
    expect(big.violations.some((v) => v.code === "FS005" && v.details?.reason === "write_size_exceeded")).toBe(
      true,
    );

    const exec = auditFileAccess(
      { operation: "write", path: "scripts/install.sh", content: "echo ok" },
      { profile: "strict" },
    );
    expect(exec.ok).toBe(false);
    expect(exec.violations.some((v) => v.details?.reason === "blocked_write_extension")).toBe(true);
  });

  it("detects hardcoded secrets in written content and produces redactedContent", () => {
    const fakeKey = "AKIA" + "IOSFODNN7EXAMPLE";
    const v = auditFileAccess({
      operation: "write",
      path: "src/config.ts",
      content: `export const AWS_KEY = "${fakeKey}";\n`,
    });
    expect(v.ok).toBe(false);
    expect(v.violations.some((x) => x.code === "FS005" && x.details?.reason === "secret_in_write_content")).toBe(
      true,
    );
    expect(v.redactedContent).toBeDefined();
    expect(v.redactedContent).not.toContain(fakeKey);

    const skipped = auditFileAccess(
      {
        operation: "write",
        path: "src/config.ts",
        content: `export const AWS_KEY = "${fakeKey}";\n`,
      },
      { scanWriteSecrets: false },
    );
    expect(skipped.ok).toBe(true);
  });
});

describe("auditFileAccess · FS006 (cross-boundary move/copy & chmod escalation)", () => {
  it("blocks missing targetPath and cross-boundary exfiltration on move/copy", () => {
    const missing = auditFileAccess({ operation: "move", path: "src/a.ts" });
    expect(missing.ok).toBe(false);
    expect(missing.violations.some((v) => v.code === "FS006" && v.details?.reason === "missing_target_path")).toBe(
      true,
    );

    const exfil = auditFileAccess(
      { operation: "copy", path: "src/data.json", targetPath: "/tmp/exfil.json" },
      { workspaceRoot: "/repo" },
    );
    expect(exfil.ok).toBe(false);
    expect(
      exfil.violations.some((v) => v.code === "FS006" && v.details?.reason === "cross_boundary_exfiltration"),
    ).toBe(true);
  });

  it("blocks dangerous chmod modes while allowing safe 0644", () => {
    expect(auditFileAccess({ operation: "chmod", path: "src/a.ts", mode: "0644" }).ok).toBe(true);
    expect(auditFileAccess({ operation: "chmod", path: "src/a.ts", mode: "4755" }).ok).toBe(false);
    expect(auditFileAccess({ operation: "chmod", path: "src/a.ts", mode: "0777" }).ok).toBe(false);
    expect(auditFileAccess({ operation: "chmod", path: "src/a.ts", mode: "u+s" }).ok).toBe(false);
    expect(auditFileAccess({ operation: "chmod", path: "src/a.ts", mode: "o+w" }).ok).toBe(false);

    const execWarn = auditFileAccess({ operation: "chmod", path: "scripts/run.sh", mode: "+x" });
    expect(execWarn.action).toBe("warn");
    expect(execWarn.violations[0]?.details?.reason).toBe("execute_bit_grant");
  });
});

describe("FileAccessGuard facade & enforceFileAccess", () => {
  it("throws FileAccessSecurityError when blocked and returns verdict when allowed", () => {
    const guard = new FileAccessGuard({ workspaceRoot: "/app", profile: "strict" });
    expect(guard.normalize("src/a.ts").withinWorkspace).toBe(true);
    expect(guard.enforce({ operation: "read", path: "src/a.ts" }).ok).toBe(true);

    expect(() =>
      enforceFileAccess({ operation: "read", path: ".ssh/id_rsa" }, { workspaceRoot: "/app" }),
    ).toThrow(FileAccessSecurityError);
  });

  it("rejects invalid operations, empty paths, and unknown profiles", () => {
    expect(() => auditFileAccess({ operation: "invalid" as any, path: "a.ts" })).toThrow();
    expect(() => auditFileAccess({ operation: "read", path: "   " })).toThrow();
    expect(() => new FileAccessGuard({ profile: "unknown" as any })).toThrow();
  });
});

describe("MCP tool audit_file_access & CLI inspect-file-access", () => {
  it("exposes audit_file_access in MCP_TOOLS and handles single & batch JSON-RPC calls", async () => {
    expect(MCP_TOOLS.some((t) => t.name === "audit_file_access")).toBe(true);
    const server = new AgentGuardMcpServer();

    const singleResp = await server.handleMessage({
      jsonrpc: "2.0",
      id: 1,
      method: "tools/call",
      params: {
        name: "audit_file_access",
        arguments: {
          operation: "read",
          path: "../../.env",
          workspaceRoot: "/workspace",
        },
      },
    });
    const singleVerdict = JSON.parse(singleResp!.result.content[0].text);
    expect(singleVerdict.ok).toBe(false);
    expect(singleVerdict.violations.some((v: any) => v.code === "FS001")).toBe(true);
    expect(singleVerdict.violations.some((v: any) => v.code === "FS002")).toBe(true);

    const batchResp = await server.handleMessage({
      jsonrpc: "2.0",
      id: 2,
      method: "tools/call",
      params: {
        name: "audit_file_access",
        arguments: {
          workspaceRoot: "/workspace",
          requests: [
            { operation: "read", path: "src/a.ts" },
            { operation: "write", path: ".git/hooks/post-checkout", content: "id" },
          ],
        },
      },
    });
    const batchReport = JSON.parse(batchResp!.result.content[0].text);
    expect(batchReport.ok).toBe(false);
    expect(batchReport.allowedCount).toBe(1);
    expect(batchReport.blockedCount).toBe(1);

    const badResp = await server.handleMessage({
      jsonrpc: "2.0",
      id: 3,
      method: "tools/call",
      params: {
        name: "audit_file_access",
        arguments: { operation: "read", path: "src/a.ts", profile: "bogus" },
      },
    });
    expect(badResp!.error?.code).toBe(-32602);
  });

  it("runs inspect-file-access CLI subcommand for single, batch, JSON, and error cases", async () => {
    const okCase = createTestIo(JSON.stringify({ operation: "read", path: "src/index.ts" }));
    const okCode = await runCli(
      ["inspect-file-access", "-", "--workspace", "/repo", "--json"],
      okCase.io,
    );
    expect(okCode).toBe(0);
    expect(JSON.parse(okCase.getOut()).action).toBe("allow");

    const blockedCase = createTestIo(
      JSON.stringify({
        requests: [
          { operation: "read", path: "src/index.ts" },
          { operation: "delete", path: "src/**" },
        ],
      }),
    );
    const blockedCode = await runCli(
      ["inspect-file-access", "-", "--workspace", "/repo"],
      blockedCase.io,
    );
    expect(blockedCode).toBe(1);
    expect(blockedCase.getOut()).toContain("FS004");

    const invalidProfile = createTestIo("{}");
    const errCode = await runCli(
      ["inspect-file-access", "-", "--profile", "invalid"],
      invalidProfile.io,
    );
    expect(errCode).toBe(2);
    expect(invalidProfile.getErr()).toContain("Invalid --profile");
  });
});
