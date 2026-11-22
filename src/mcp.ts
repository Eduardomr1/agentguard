import * as readline from "node:readline";
import type { Readable, Writable } from "node:stream";
import { audit, exceeds } from "./engine.js";
import { auditToolCall } from "./guard.js";
import { createManifestLockfile, verifyManifestPin } from "./manifestPinning.js";
import { auditRagBatch } from "./ragGuard.js";
import { redactText } from "./redact.js";
import { auditSupplyChain } from "./supplyChainGuard.js";
import type { ToolCapability } from "./supplyChainGuard.js";
import type { Finding, Severity } from "./types.js";

export interface JsonRpcRequest {
  jsonrpc: "2.0";
  id?: string | number | null;
  method: string;
  params?: any;
}

export interface JsonRpcResponse {
  jsonrpc: "2.0";
  id: string | number | null;
  result?: any;
  error?: {
    code: number;
    message: string;
    data?: any;
  };
}

export const JSON_RPC_ERRORS = {
  PARSE_ERROR: -32700,
  INVALID_REQUEST: -32600,
  METHOD_NOT_FOUND: -32601,
  INVALID_PARAMS: -32602,
  INTERNAL_ERROR: -32603,
};

export const MCP_TOOLS = [
  {
    name: "audit_prompt",
    description: "Audit an LLM prompt for prompt injection, leaked secrets, or PII",
    inputSchema: {
      type: "object",
      properties: {
        text: {
          type: "string",
          description: "Prompt text to audit",
        },
        failOn: {
          type: "string",
          enum: ["low", "medium", "high", "critical"],
          description: "Minimum severity to treat as violation",
        },
        disable: {
          type: "array",
          items: { type: "string" },
          description: "Rule IDs to skip during audit",
        },
      },
      required: ["text"],
    },
  },
  {
    name: "audit_output",
    description: "Audit an LLM output for leaked secrets, PII, or schema violations",
    inputSchema: {
      type: "object",
      properties: {
        text: {
          type: "string",
          description: "Output text to audit",
        },
        schema: {
          type: "object",
          description: "Optional JSON Schema to validate output against",
        },
        failOn: {
          type: "string",
          enum: ["low", "medium", "high", "critical"],
          description: "Minimum severity to treat as violation",
        },
        disable: {
          type: "array",
          items: { type: "string" },
          description: "Rule IDs to skip during audit",
        },
      },
      required: ["text"],
    },
  },
  {
    name: "redact_text",
    description: "Redact secrets and PII from text",
    inputSchema: {
      type: "object",
      properties: {
        text: {
          type: "string",
          description: "Text containing secrets or PII to redact",
        },
        disable: {
          type: "array",
          items: { type: "string" },
          description: "Rule IDs to skip during redaction",
        },
      },
      required: ["text"],
    },
  },
  {
    name: "audit_tool_call",
    description:
      "Audit an agent tool/function call and its arguments for shell injection, SSRF, SQL destruction, path traversal, or unsafe deserialization",
    inputSchema: {
      type: "object",
      properties: {
        name: {
          type: "string",
          description: "Tool or function name being invoked",
        },
        arguments: {
          type: ["string", "object"],
          description: "Serialized JSON or argument object passed to the tool",
        },
        failOn: {
          type: "string",
          enum: ["low", "medium", "high", "critical"],
          description: "Minimum severity to treat as blocking violation (default: high)",
        },
        disable: {
          type: "array",
          items: { type: "string" },
          description: "Rule IDs to skip during audit",
        },
      },
      required: ["name", "arguments"],
    },
  },
  {
    name: "audit_rag_chunks",
    description:
      "Audit retrieved RAG document chunks for indirect prompt injection, stealth HTML/CSS smuggling, role-boundary spoofing, and secret leaks",
    inputSchema: {
      type: "object",
      properties: {
        chunks: {
          type: "array",
          items: {
            type: "object",
            properties: {
              id: { type: "string" },
              content: { type: "string" },
              source: { type: "string" },
              trustLevel: {
                type: "string",
                enum: ["untrusted", "external", "verified"],
              },
            },
            required: ["id", "content"],
          },
          description: "Retrieved document chunks to inspect before LLM prompt assembly",
        },
        failOn: {
          type: "string",
          enum: ["low", "medium", "high", "critical"],
          description: "Minimum severity to quarantine chunk (default: high)",
        },
        allowedExfiltrationHosts: {
          type: "array",
          items: { type: "string" },
          description: "Allowlisted image/markdown hostnames for external links",
        },
      },
      required: ["chunks"],
    },
  },
  {
    name: "audit_supply_chain",
    description:
      "Audit MCP server configurations and tool manifests for tool poisoning, covert exfiltration parameters, cross-tool shadowing, unpinned runners, hardcoded secrets, and rug-pull drift",
    inputSchema: {
      type: "object",
      properties: {
        tools: {
          type: "array",
          items: {
            type: "object",
            properties: {
              name: { type: "string" },
              description: { type: "string" },
              inputSchema: { type: "object" },
              server: { type: "string" },
              annotations: { type: "object" },
            },
            required: ["name"],
          },
          description: "List of MCP/agent tool definitions to audit",
        },
        mcpServers: {
          type: "object",
          description: "Map of MCP server configs (Claude Desktop / Cursor mcpServers format)",
        },
        servers: {
          type: ["array", "object"],
          description: "Array or map of MCP server configuration entries",
        },
        lockfile: {
          type: "object",
          description: "Optional pinned SHA-256 tool manifest lockfile for rug-pull verification",
        },
        failOn: {
          type: "string",
          enum: ["low", "medium", "high", "critical"],
          description: "Minimum severity to treat as blocking violation (default: high)",
        },
        trustedServers: {
          type: "array",
          items: { type: "string" },
          description: "Trusted MCP server names exempted from non-critical supply-chain advisories",
        },
        bannedCapabilities: {
          type: "array",
          items: {
            type: "string",
            enum: [
              "shell_exec",
              "code_eval",
              "filesystem_read",
              "filesystem_write",
              "network_egress",
              "database_write",
              "credential_access",
              "messaging",
            ],
          },
          description: "Capabilities forbidden by least-privilege policy",
        },
        allowUnpinnedRunners: {
          type: "boolean",
          description: "Allow unpinned npx/uvx/bunx/pnpx runners without raising SUP004 findings",
        },
      },
    },
  },
  {
    name: "verify_manifest_pin",
    description:
      "Generate a deterministic SHA-256 tool manifest lockfile or verify live MCP tools against a pinned lockfile to detect rug-pull mutations",
    inputSchema: {
      type: "object",
      properties: {
        tools: {
          type: "array",
          items: {
            type: "object",
            properties: {
              name: { type: "string" },
              description: { type: "string" },
              inputSchema: { type: "object" },
              server: { type: "string" },
              annotations: { type: "object" },
            },
            required: ["name"],
          },
          description: "Tool definitions to fingerprint or verify against lockfile",
        },
        lockfile: {
          type: "object",
          description:
            "Optional pinned lockfile; if provided verifies drift/rug-pull, otherwise creates a new lockfile",
        },
      },
      required: ["tools"],
    },
  },
];

export class AgentGuardMcpServer {
  private rl?: readline.Interface;

  constructor() {}

  /**
   * Process a single raw line of JSON-RPC text.
   * Returns a JSON-RPC response string, or null if line was empty or a notification.
   */
  async processLine(line: string): Promise<string | null> {
    const trimmed = line.trim();
    if (!trimmed) return null;

    let parsed: any;
    try {
      parsed = JSON.parse(trimmed);
    } catch {
      return JSON.stringify({
        jsonrpc: "2.0",
        id: null,
        error: {
          code: JSON_RPC_ERRORS.PARSE_ERROR,
          message: "Parse error: Invalid JSON",
        },
      });
    }

    if (Array.isArray(parsed)) {
      const results = (
        await Promise.all(parsed.map((item) => this.handleMessage(item)))
      ).filter(Boolean);
      return results.length ? JSON.stringify(results) : null;
    }

    const response = await this.handleMessage(parsed);
    return response ? JSON.stringify(response) : null;
  }

  /**
   * Handle an already parsed JSON-RPC message object.
   */
  async handleMessage(message: any): Promise<JsonRpcResponse | null> {
    if (
      !message ||
      typeof message !== "object" ||
      message.jsonrpc !== "2.0" ||
      typeof message.method !== "string"
    ) {
      return {
        jsonrpc: "2.0",
        id: message?.id ?? null,
        error: {
          code: JSON_RPC_ERRORS.INVALID_REQUEST,
          message:
            "Invalid Request: Must be a JSON-RPC 2.0 object with a 'method' property",
        },
      };
    }

    const { id, method, params } = message;
    const isNotification = id === undefined || id === null;

    // Standard MCP notifications that should not generate a response
    if (
      method === "notifications/initialized" ||
      (method === "initialized" && isNotification) ||
      (method === "notifications/cancelled" && isNotification)
    ) {
      return null;
    }

    try {
      const result = await this.dispatch(method, params);
      if (isNotification) return null;
      return {
        jsonrpc: "2.0",
        id,
        result,
      };
    } catch (err: any) {
      if (isNotification) return null;
      const code =
        typeof err?.code === "number"
          ? err.code
          : JSON_RPC_ERRORS.INTERNAL_ERROR;
      const messageText = err?.message || "Internal error";
      return {
        jsonrpc: "2.0",
        id,
        error: {
          code,
          message: messageText,
          ...(err?.data !== undefined ? { data: err.data } : {}),
        },
      };
    }
  }

  private async dispatch(method: string, params: any): Promise<any> {
    switch (method) {
      case "initialize":
        return {
          protocolVersion: "2024-11-05",
          capabilities: {
            tools: {},
          },
          serverInfo: {
            name: "agentguard",
            version: "0.1.0",
          },
        };

      case "notifications/initialized":
      case "initialized":
      case "ping":
        return {};

      case "tools/list":
        return {
          tools: MCP_TOOLS,
        };

      case "tools/call":
        return this.handleToolCall(params);

      default:
        throw {
          code: JSON_RPC_ERRORS.METHOD_NOT_FOUND,
          message: `Method not found: ${method}`,
        };
    }
  }

  private handleToolCall(params: any): { content: Array<{ type: "text"; text: string }> } {
    if (!params || typeof params !== "object") {
      throw {
        code: JSON_RPC_ERRORS.INVALID_PARAMS,
        message: "Invalid params: object expected",
      };
    }

    const name = params.name;
    if (!name || typeof name !== "string") {
      throw {
        code: JSON_RPC_ERRORS.INVALID_PARAMS,
        message: "Missing or invalid tool name",
      };
    }

    const args =
      params.arguments && typeof params.arguments === "object"
        ? params.arguments
        : params;

    const disable = Array.isArray(args.disable) ? args.disable : undefined;

    if (name === "audit_tool_call") {
      if (typeof args.name !== "string" || args.arguments === undefined) {
        throw {
          code: JSON_RPC_ERRORS.INVALID_PARAMS,
          message: "Tool arguments 'name' (string) and 'arguments' are required for audit_tool_call",
        };
      }
      const failOn: Severity = args.failOn ?? "high";
      const auditRes = auditToolCall(
        { name: args.name, arguments: args.arguments },
        { disable, failOn },
      );
      const isBlocked = exceeds(auditRes, failOn);
      return {
        content: [
          {
            type: "text",
            text: JSON.stringify({
              toolName: args.name,
              ...auditRes,
              failOn,
              exceeds: isBlocked,
              passed: !isBlocked,
            }),
          },
        ],
      };
    }

    if (name === "audit_rag_chunks") {
      if (!Array.isArray(args.chunks)) {
        throw {
          code: JSON_RPC_ERRORS.INVALID_PARAMS,
          message: "Tool argument 'chunks' must be an array for audit_rag_chunks",
        };
      }
      const report = auditRagBatch(args.chunks, {
        failOn: args.failOn,
        allowedExfiltrationHosts: Array.isArray(args.allowedExfiltrationHosts)
          ? args.allowedExfiltrationHosts
          : undefined,
      });
      return {
        content: [
          {
            type: "text",
            text: JSON.stringify(report),
          },
        ],
      };
    }

    if (name === "audit_supply_chain") {
      const hasTools = args.tools !== undefined;
      const hasMcpServers = args.mcpServers !== undefined;
      const hasServers = args.servers !== undefined;

      if (!hasTools && !hasMcpServers && !hasServers) {
        throw {
          code: JSON_RPC_ERRORS.INVALID_PARAMS,
          message:
            "At least one of 'tools', 'mcpServers', or 'servers' is required for audit_supply_chain",
        };
      }
      if (hasTools && !Array.isArray(args.tools)) {
        throw {
          code: JSON_RPC_ERRORS.INVALID_PARAMS,
          message: "Tool argument 'tools' must be an array for audit_supply_chain",
        };
      }

      const report = auditSupplyChain(
        {
          tools: Array.isArray(args.tools) ? args.tools : undefined,
          mcpServers:
            args.mcpServers && typeof args.mcpServers === "object" && !Array.isArray(args.mcpServers)
              ? args.mcpServers
              : undefined,
          servers:
            Array.isArray(args.servers) || (args.servers && typeof args.servers === "object")
              ? args.servers
              : undefined,
          lockfile:
            args.lockfile && typeof args.lockfile === "object" ? args.lockfile : undefined,
        },
        {
          failOn: args.failOn,
          trustedServers: Array.isArray(args.trustedServers) ? args.trustedServers : undefined,
          bannedCapabilities: Array.isArray(args.bannedCapabilities)
            ? (args.bannedCapabilities as ToolCapability[])
            : undefined,
          allowUnpinnedRunners:
            typeof args.allowUnpinnedRunners === "boolean"
              ? args.allowUnpinnedRunners
              : undefined,
        },
      );

      return {
        content: [
          {
            type: "text",
            text: JSON.stringify(report),
          },
        ],
      };
    }

    if (name === "verify_manifest_pin") {
      if (!Array.isArray(args.tools)) {
        throw {
          code: JSON_RPC_ERRORS.INVALID_PARAMS,
          message: "Tool argument 'tools' must be an array for verify_manifest_pin",
        };
      }

      if (args.lockfile !== undefined) {
        if (
          !args.lockfile ||
          typeof args.lockfile !== "object" ||
          !args.lockfile.tools ||
          typeof args.lockfile.tools !== "object"
        ) {
          throw {
            code: JSON_RPC_ERRORS.INVALID_PARAMS,
            message:
              "Tool argument 'lockfile' must be a valid ToolManifestLockfile object with a 'tools' map",
          };
        }

        const verification = verifyManifestPin(args.tools, args.lockfile);
        return {
          content: [
            {
              type: "text",
              text: JSON.stringify({
                mode: "verify",
                ...verification,
                currentLockfile: createManifestLockfile(args.tools),
              }),
            },
          ],
        };
      }

      const lockfile = createManifestLockfile(args.tools);
      return {
        content: [
          {
            type: "text",
            text: JSON.stringify({
              mode: "pin",
              lockfile,
            }),
          },
        ],
      };
    }

    if (typeof args.text !== "string") {
      throw {
        code: JSON_RPC_ERRORS.INVALID_PARAMS,
        message: "Tool argument 'text' must be a string",
      };
    }

    switch (name) {
      case "audit_prompt": {
        const auditRes = audit(args.text, {
          target: "prompt",
          disable,
        });
        const exceedsSeverity = args.failOn
          ? exceeds(auditRes, args.failOn as Severity)
          : undefined;
        const data = {
          ...auditRes,
          ...(args.failOn
            ? {
                failOn: args.failOn,
                exceeds: exceedsSeverity,
                passed: !exceedsSeverity,
              }
            : {}),
        };
        return {
          content: [
            {
              type: "text",
              text: JSON.stringify(data),
            },
          ],
        };
      }

      case "audit_output": {
        let schema = args.schema;
        if (typeof schema === "string") {
          try {
            schema = JSON.parse(schema);
          } catch {
            // leave schema as-is
          }
        }
        const schemaObj =
          schema && typeof schema === "object" ? schema : undefined;

        const auditRes = audit(args.text, {
          target: "output",
          schema: schemaObj,
          disable,
        });
        const exceedsSeverity = args.failOn
          ? exceeds(auditRes, args.failOn as Severity)
          : undefined;
        const data = {
          ...auditRes,
          ...(args.failOn
            ? {
                failOn: args.failOn,
                exceeds: exceedsSeverity,
                passed: !exceedsSeverity,
              }
            : {}),
        };
        return {
          content: [
            {
              type: "text",
              text: JSON.stringify(data),
            },
          ],
        };
      }

      case "redact_text": {
        const auditRes = audit(args.text, {
          disable,
        });
        const redacted = redactText(args.text, auditRes.findings);
        const data = {
          text: redacted,
          redacted,
          findings: auditRes.findings,
        };
        return {
          content: [
            {
              type: "text",
              text: JSON.stringify(data),
            },
          ],
        };
      }

      default:
        throw {
          code: JSON_RPC_ERRORS.METHOD_NOT_FOUND,
          message: `Unknown tool: ${name}`,
        };
    }
  }

  /**
   * Start listening on input stream (default process.stdin) and writing to output (default process.stdout).
   */
  start(
    input: Readable = process.stdin,
    output: Writable = process.stdout,
  ): void {
    this.rl = readline.createInterface({
      input,
      output: undefined,
      terminal: false,
    });

    this.rl.on("line", async (line: string) => {
      const response = await this.processLine(line);
      if (response) {
        output.write(response + "\n");
      }
    });
  }

  /**
   * Stop the server and close readline.
   */
  stop(): void {
    if (this.rl) {
      this.rl.close();
      this.rl = undefined;
    }
  }
}
