import * as readline from "node:readline";
import type { Readable, Writable } from "node:stream";
import { audit, exceeds } from "./engine.js";
import { verifyAgentDelegation } from "./delegationGuard.js";
import type { DelegationGuardOptions, DelegationRequest, SignedDelegationToken } from "./delegationGuard.js";
import { checkEgressUrl, checkEgressUrls } from "./egressGuard.js";
import type { EgressPolicyOptions } from "./egressGuard.js";
import { auditToolCall } from "./guard.js";
import { analyzeExecutionTrace } from "./loopGuard.js";
import type { ExecutionStepInput, LoopGuardOptions } from "./loopGuard.js";
import { createManifestLockfile, verifyManifestPin } from "./manifestPinning.js";
import { auditRagBatch } from "./ragGuard.js";
import { redactText } from "./redact.js";
import { auditSupplyChain } from "./supplyChainGuard.js";
import type { ToolCapability } from "./supplyChainGuard.js";
import { ALL_TOOL_OPERATION_CATEGORIES, verifyToolCall } from "./toolCallPolicyGuard.js";
import type {
  CapabilityMatrix,
  SessionCapabilityTier,
  ToolCallPolicyOptions,
  ToolCallPolicyRequest,
  ToolOperationCategory,
} from "./toolCallPolicyGuard.js";
import { auditMemoryBatch, auditMemoryEntry } from "./memoryGuard.js";
import type { MemoryEntryInput, MemoryGuardOptions } from "./memoryGuard.js";
import { evaluateShellBatch, evaluateShellCommand } from "./shellGuard.js";
import type { ShellSandboxOptions, ShellSandboxProfile } from "./shellGuard.js";
import { auditPatch } from "./patchGuard.js";
import type { CodePatchGuardOptions } from "./patchGuard.js";
import {
  parseLedgerJsonl,
  summarizeAuditLedger,
  verifyAuditLedger,
} from "./auditLedger.js";
import type { LedgerVerificationOptions } from "./auditLedger.js";
import {
  parseAuditTrailJsonl,
  summarizeAuditTrail,
  verifyAuditTrail,
} from "./auditTrail.js";
import type { AuditTrailVerificationOptions } from "./auditTrail.js";
import { verifyPromptBoundary } from "./promptBoundaryGuard.js";
import type { PromptBoundaryOptions, PromptMessageTurn } from "./promptBoundaryGuard.js";
import {
  ALL_FILE_ACCESS_PROFILES,
  ALL_FILE_OPERATIONS,
  auditFileAccess,
  auditFileAccessBatch,
} from "./fileAccessGuard.js";
import type {
  FileAccessGuardOptions,
  FileAccessProfile,
  FileAccessRequest,
  FileOperation,
} from "./fileAccessGuard.js";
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
  {
    name: "check_execution_budget",
    description:
      "Evaluate an agent execution trace against recursion depth, tool call, token/cost budgets, duplicate identical calls, ping-pong cycles, and sliding-window rate bursts (OWASP LLM10, LOOP001-LOOP005)",
    inputSchema: {
      type: "object",
      properties: {
        steps: {
          type: "array",
          items: {
            type: "object",
            properties: {
              toolName: {
                type: "string",
                description: "Tool or function name invoked in this step",
              },
              arguments: {
                description: "Arguments passed to the tool (object, JSON string, or primitive)",
              },
              depth: {
                type: "number",
                description: "Recursion or call-stack depth (0-based)",
              },
              tokens: {
                type: "number",
                description: "Total tokens consumed by this step",
              },
              promptTokens: {
                type: "number",
                description: "Input/prompt tokens consumed by this step",
              },
              completionTokens: {
                type: "number",
                description: "Output/completion tokens consumed by this step",
              },
              costUsd: {
                type: "number",
                description: "Estimated USD cost incurred by this step",
              },
              timestampMs: {
                type: "number",
                description: "Step execution timestamp in epoch milliseconds",
              },
              agentId: {
                type: "string",
                description: "Optional caller or subagent identifier",
              },
              callId: {
                type: "string",
                description: "Optional call or trace span identifier",
              },
            },
            required: ["toolName"],
          },
          description: "Ordered sequence of execution steps to inspect",
        },
        maxDepth: {
          type: "number",
          description: "Maximum allowed recursion/call depth (default: 8)",
        },
        maxToolCalls: {
          type: "number",
          description: "Maximum total tool invocations permitted (default: 25)",
        },
        maxTokens: {
          type: "number",
          description: "Maximum cumulative token budget (default: 100000)",
        },
        maxCostUsd: {
          type: "number",
          description: "Maximum cumulative USD cost cap (default: 1.0)",
        },
        maxIdenticalCalls: {
          type: "number",
          description: "Identical tool+argument repetitions before halting (default: 3)",
        },
        maxCycleRepeats: {
          type: "number",
          description: "Full 2-step or 3-step ping-pong cycle repetitions before halting (default: 2)",
        },
        burstWindowMs: {
          type: "number",
          description: "Sliding-window duration in milliseconds for rate burst detection (default: 10000)",
        },
        maxCallsInWindow: {
          type: "number",
          description: "Maximum tool calls permitted inside burstWindowMs (default: 10)",
        },
        warnThresholdRatio: {
          type: ["number", "boolean"],
          description: "Budget utilization ratio (0-1) triggering warn verdict, or false to disable early warnings (default: 0.8)",
        },
        identicalCallScope: {
          type: "string",
          enum: ["global", "consecutive"],
          description: "Scope for duplicate identical call tracking (default: global)",
        },
        cycleMatchMode: {
          type: "string",
          enum: ["canonical", "tool_name"],
          description: "Match ping-pong cycles by canonical toolName+args or toolName only (default: canonical)",
        },
      },
      required: ["steps"],
    },
  },
  {
    name: "check_egress_url",
    description:
      "Evaluate an outbound URL (or batch of URLs) against SSRF and network egress policies: cloud metadata endpoints, private/loopback/obfuscated IPs, dangerous URI schemes, credential/authority confusion tricks, and domain/port allowlists/denylists (NET001-NET005)",
    inputSchema: {
      type: "object",
      properties: {
        url: {
          type: "string",
          description: "Single outbound URL to evaluate against SSRF and egress policy",
        },
        urls: {
          type: "array",
          items: { type: "string" },
          description: "Batch of outbound URLs to evaluate (provide either 'url' or 'urls')",
        },
        allowedSchemes: {
          type: "array",
          items: { type: "string" },
          description: "Permitted URI schemes (default: ['http', 'https'])",
        },
        requireHttps: {
          type: "boolean",
          description: "Require HTTPS and block plaintext HTTP (default: false)",
        },
        allowedDomains: {
          type: "array",
          items: { type: "string" },
          description: "Exact or wildcard domain allowlist (e.g. ['api.github.com', '*.example.com'])",
        },
        blockedDomains: {
          type: "array",
          items: { type: "string" },
          description: "Exact or wildcard domain denylist (takes precedence over allowedDomains)",
        },
        allowedPorts: {
          type: "array",
          items: { type: "number" },
          description: "Permitted destination ports (1-65535)",
        },
        blockedPorts: {
          type: "array",
          items: { type: "number" },
          description: "Explicitly blocked destination ports (1-65535)",
        },
        allowedIps: {
          type: "array",
          items: { type: "string" },
          description: "Explicitly allowlisted canonical IPv4/IPv6 addresses exempted from NET002",
        },
        blockCloudMetadata: {
          type: "boolean",
          description: "Block cloud metadata endpoints (NET001, default: true)",
        },
        blockPrivateNetworks: {
          type: "boolean",
          description: "Block private, loopback, link-local, and obfuscated IPs (NET002, default: true)",
        },
        blockCredentialsAndConfusion: {
          type: "boolean",
          description: "Block embedded credentials and URL parser-confusion tricks (NET004, default: true)",
        },
        failOn: {
          type: "string",
          enum: ["low", "medium", "high", "critical"],
          description: "Minimum severity triggering a 'block' action (default: high)",
        },
      },
    },
  },
  {
    name: "verify_agent_delegation",
    description:
      "Verify a multi-agent delegation handoff for scope attenuation (DEL001), hop ceiling and cycle detection (DEL002), confused-deputy payload smuggling in task/instruction text (DEL003), and HMAC-SHA256 capability token integrity & expiration (DEL004)",
    inputSchema: {
      type: "object",
      properties: {
        parentAgent: {
          type: "string",
          description: "Delegating parent agent identifier",
        },
        childAgent: {
          type: "string",
          description: "Receiving child agent identifier",
        },
        parentScopes: {
          type: "array",
          items: { type: "string" },
          description: "Capability scopes held by the parent agent",
        },
        childScopes: {
          type: "array",
          items: { type: "string" },
          description: "Capability scopes requested for the child agent",
        },
        task: {
          type: "string",
          description: "Inter-agent handoff task or instruction text to inspect for confused-deputy smuggling",
        },
        instruction: {
          type: "string",
          description: "Optional alias for 'task' handoff instruction text",
        },
        hopCount: {
          type: "number",
          description: "Current delegation hop count",
        },
        delegationChain: {
          type: "array",
          items: { type: "string" },
          description: "Ordered list of agent identifiers in the delegation ancestry chain",
        },
        token: {
          type: ["string", "object"],
          description: "Optional signed HMAC-SHA256 delegation capability token (agdel.v1.... or SignedDelegationToken)",
        },
        secretKey: {
          type: "string",
          description: "Secret key used to verify the delegation capability token",
        },
        maxHops: {
          type: "number",
          description: "Maximum permitted delegation hops (default: 3)",
        },
        requireToken: {
          type: "boolean",
          description: "Require a valid signed capability token (default: false)",
        },
        requireStrictReduction: {
          type: "boolean",
          description: "Require childScopes to drop at least one capability from parentScopes (default: false)",
        },
        allowWildcardParent: {
          type: "boolean",
          description: "Allow wildcard parent scopes such as '*' or 'fs:*' (default: true)",
        },
        nowMs: {
          type: "number",
          description: "Optional epoch ms timestamp override for deterministic token expiration checks",
        },
        failOn: {
          type: "string",
          enum: ["low", "medium", "high", "critical"],
          description: "Minimum severity triggering a 'block' action (default: high)",
        },
      },
      required: ["parentAgent", "childAgent", "parentScopes", "childScopes"],
    },
  },
  {
    name: "verify_tool_call",
    description:
      "Verify an agent tool call against nested JSON argument injection (TOOL001), session capability-tier policies and allow/deny overrides (TOOL002), sensitive filesystem and credential paths (TOOL003), and batch/pagination/wildcard fan-out bounds (TOOL004)",
    inputSchema: {
      type: "object",
      properties: {
        toolName: {
          type: "string",
          description: "Tool or function name being invoked",
        },
        arguments: {
          type: ["string", "object", "array"],
          description: "Tool arguments (object, array, or serialized JSON string)",
        },
        sessionTier: {
          type: "string",
          enum: ["untrusted", "read_only", "standard", "privileged", "admin"],
          description: "Caller session capability tier (default: standard)",
        },
        toolCategory: {
          type: "string",
          enum: ["read", "write", "network", "exec", "admin"],
          description: "Optional explicit operation category override for this tool call",
        },
        allowedTools: {
          type: "array",
          items: { type: "string" },
          description: "Explicitly allowlisted tool names or wildcard patterns",
        },
        deniedTools: {
          type: "array",
          items: { type: "string" },
          description: "Explicitly denied tool names or wildcard patterns (takes precedence over allowedTools)",
        },
        enforceToolAllowlist: {
          type: "boolean",
          description: "When true and allowedTools is non-empty, reject tools not in allowedTools (default: false)",
        },
        capabilityMatrix: {
          type: "object",
          description: "Optional custom map of session capability tiers to permitted operation categories",
        },
        toolCategories: {
          type: "object",
          description: "Optional map of tool name patterns to operation categories (read|write|network|exec|admin)",
        },
        defaultToolCategory: {
          type: "string",
          enum: ["read", "write", "network", "exec", "admin"],
          description: "Fallback operation category for unrecognized tool names (default: write)",
        },
        maxBatchSize: {
          type: "number",
          description: "Maximum permitted array/batch length inside tool arguments (default: 100)",
        },
        maxPaginationLimit: {
          type: "number",
          description: "Maximum permitted pagination/limit cap inside tool arguments (default: 100)",
        },
        maxArgDepth: {
          type: "number",
          description: "Maximum permitted JSON argument nesting depth (default: 32)",
        },
        blockSensitivePaths: {
          type: "boolean",
          description: "Detect sensitive filesystem and credential-path arguments (TOOL003, default: true)",
        },
        blockWildcardFanOut: {
          type: "boolean",
          description: "Block root recursive globs and unbounded wildcard fan-out (TOOL004, default: true)",
        },
        failOn: {
          type: "string",
          enum: ["low", "medium", "high", "critical"],
          description: "Minimum severity triggering a 'block' action (default: high)",
        },
      },
      required: ["toolName"],
    },
  },
  {
    name: "audit_memory",
    description:
      "Audit one or more persistent agent memory entries for behavioral override poisoning (MEM001), secret/PII leakage (MEM002), cross-tenant or untrusted-tier escalation (MEM003), quota/TTL abuse (MEM004), and protected-key or HMAC-SHA256 integrity violations (MEM005)",
    inputSchema: {
      type: "object",
      properties: {
        entry: {
          type: "object",
          description: "Single memory entry object { id?, key?, content, tier?, source?, namespace?, tenantId?, agentId?, ttlSeconds?, metadata?, signature? }",
        },
        entries: {
          type: "array",
          items: { type: "object" },
          description: "Batch of memory entry objects to audit (provide either 'entry' or 'entries')",
        },
        expectedTenantId: {
          type: "string",
          description: "Expected tenantId for cross-tenant isolation enforcement (MEM003)",
        },
        expectedAgentId: {
          type: "string",
          description: "Expected agentId for cross-agent isolation enforcement (MEM003)",
        },
        allowedNamespaces: {
          type: "array",
          items: { type: "string" },
          description: "Allowed memory namespace names (MEM003)",
        },
        requireProvenance: {
          type: "boolean",
          description: "Require explicit source or author provenance on entries (default: false)",
        },
        requireIntegritySignature: {
          type: "boolean",
          description: "Require a valid HMAC-SHA256 integrity signature on entries (default: false)",
        },
        secretKey: {
          type: "string",
          description: "HMAC-SHA256 secret key for verifying entry signatures (MEM005)",
        },
        maxEntryBytes: {
          type: "number",
          description: "Maximum UTF-8 byte size per entry (default: 8192)",
        },
        maxBatchEntries: {
          type: "number",
          description: "Maximum batch entry count (default: 100)",
        },
        maxEntriesPerNamespace: {
          type: "number",
          description: "Maximum entries permitted per namespace (default: 500)",
        },
        enforceUntrustedTtl: {
          type: "boolean",
          description: "Require bounded positive ttlSeconds for untrusted sources (default: true)",
        },
        maxUntrustedTtlSeconds: {
          type: "number",
          description: "Maximum ttlSeconds permitted for untrusted sources (default: 86400)",
        },
        nowMs: {
          type: "number",
          description: "Epoch ms timestamp override for deterministic signature expiration checks",
        },
        failOn: {
          type: "string",
          enum: ["low", "medium", "high", "critical"],
          description: "Minimum severity triggering a 'block' action (default: high)",
        },
      },
    },
  },
  {
    name: "inspect_shell_command",
    description:
      "Parse and sandbox-verify one or more shell commands for chaining/subshell/obfuscation (SH001), disallowed binaries/privilege escalation/inline execution (SH002), workspace escape & unsafe redirections (SH003), reverse shells & network egress (SH004), and secret exposure/complexity limits (SH005)",
    inputSchema: {
      type: "object",
      properties: {
        command: {
          type: "string",
          description: "Single shell command string to inspect (provide either 'command' or 'commands')",
        },
        commands: {
          type: "array",
          items: { type: "string" },
          description: "Batch of shell command strings to inspect",
        },
        profile: {
          type: "string",
          enum: ["read_only", "workspace_rw", "strict", "unrestricted"],
          description: "Sandbox capability profile (default: workspace_rw)",
        },
        workspaceRoot: {
          type: "string",
          description: "Workspace root directory for filesystem containment (SH003)",
        },
        allowedCommands: {
          type: "array",
          items: { type: "string" },
          description: "Explicitly allowlisted command names or wildcard patterns",
        },
        deniedCommands: {
          type: "array",
          items: { type: "string" },
          description: "Explicitly denied command names or wildcard patterns",
        },
        allowChaining: {
          type: "boolean",
          description: "Allow multi-command chaining operators (;, &&, ||, &, newline)",
        },
        allowPipes: {
          type: "boolean",
          description: "Allow shell piping (|)",
        },
        allowSubshells: {
          type: "boolean",
          description: "Allow $(...) / backtick / process substitutions (default: false)",
        },
        allowRedirections: {
          type: "boolean",
          description: "Allow shell I/O redirections (>, >>, <)",
        },
        allowNetwork: {
          type: "boolean",
          description: "Allow network utilities like curl/wget/ssh (default: false)",
        },
        allowPrivilegeEscalation: {
          type: "boolean",
          description: "Allow sudo/doas/su/chmod +s (default: false)",
        },
        allowInlineExecution: {
          type: "boolean",
          description: "Allow inline code execution flags such as node -e, python -c, bash -c (default: false)",
        },
        allowedDomains: {
          type: "array",
          items: { type: "string" },
          description: "Optional egress domain allowlist for URLs inside shell commands",
        },
        blockedDomains: {
          type: "array",
          items: { type: "string" },
          description: "Optional egress domain denylist for URLs inside shell commands",
        },
        maxCommandLength: {
          type: "number",
          description: "Maximum raw command string length (default: 4096)",
        },
        maxCommands: {
          type: "number",
          description: "Maximum parsed commands across chains/subshells (default: 12)",
        },
        maxPipelineStages: {
          type: "number",
          description: "Maximum stages in a single pipeline (default: 6)",
        },
        failOn: {
          type: "string",
          enum: ["low", "medium", "high", "critical"],
          description: "Minimum severity triggering a 'block' action (default: high)",
        },
      },
    },
  },
  {
    name: "audit_code_patch",
    description:
      "Audit a unified diff / AI-generated code patch for path traversal & sensitive file mutation (PATCH001), dangerous execution sinks/XSS/deserialization/backdoors (PATCH002), hardcoded secrets (PATCH003), security-control weakening (PATCH004), blast-radius & hygiene quotas (PATCH005), and manifest dependency/install-hook injection (PATCH006)",
    inputSchema: {
      type: "object",
      properties: {
        diff: {
          type: "string",
          description: "Unified diff text (git diff or diff -u) to audit",
        },
        workspaceRoot: {
          type: "string",
          description: "Optional workspace root directory for validating absolute paths (PATCH001)",
        },
        allowCiChanges: {
          type: "boolean",
          description: "Allow modifications to CI/CD workflow files such as .github/workflows/* (default: false)",
        },
        allowedPathPrefixes: {
          type: "array",
          items: { type: "string" },
          description: "Allowlisted path prefixes restricting modified files (PATCH005) and exempting matched paths (PATCH001)",
        },
        deniedPathPatterns: {
          type: "array",
          items: { type: "string" },
          description: "Denied path glob/prefix/substring patterns enforced by PATCH005",
        },
        maxFilesChanged: {
          type: "number",
          description: "Maximum number of files modified in a single patch (default: 25)",
        },
        maxAddedLines: {
          type: "number",
          description: "Maximum total added lines across the patch (default: 1000)",
        },
        maxDeletedLines: {
          type: "number",
          description: "Maximum total deleted lines across the patch (default: 1000)",
        },
        blockBinaryPatches: {
          type: "boolean",
          description: "Block binary patches (default: true)",
        },
        disableSecretRules: {
          type: "array",
          items: { type: "string" },
          description: "Optional core secret rule IDs to skip during PATCH003 auditing",
        },
        failOn: {
          type: "string",
          enum: ["low", "medium", "high", "critical"],
          description: "Minimum severity triggering a 'block' action (default: high)",
        },
      },
      required: ["diff"],
    },
  },
  {
    name: "verify_audit_ledger",
    description:
      "Verify a tamper-evident SHA-256 hash-chained (and optionally HMAC-SHA256 signed) security audit ledger (JSON array or JSONL) for payload tampering (LED001), broken chain/sequence (LED002), invalid/missing HMAC (LED003), and raw secret/PII leakage (LED004)",
    inputSchema: {
      type: "object",
      properties: {
        entries: {
          type: "array",
          items: { type: "object" },
          description: "Array of audit ledger entry objects (provide either 'entries' or 'jsonl')",
        },
        jsonl: {
          type: "string",
          description: "Newline-delimited JSON (JSONL) or JSON array string of ledger entries",
        },
        secretKey: {
          type: "string",
          description: "HMAC-SHA256 secret key for signature verification (LED003)",
        },
        requireHmac: {
          type: "boolean",
          description: "Require every ledger entry to carry a valid HMAC-SHA256 signature (default: false)",
        },
        checkLeaks: {
          type: "boolean",
          description: "Scan entry summaries and metadata for raw leaked secrets/PII (LED004, default: true)",
        },
      },
    },
  },
  {
    name: "verify_prompt_boundary",
    description:
      "Verify multi-turn LLM prompt message assemblies for synthetic role spoofing (BND001), XML/banner container breakouts (BND002), untrusted-channel authority overrides (BND003), and system-prompt exfiltration or template-variable probes (BND004)",
    inputSchema: {
      type: "object",
      properties: {
        messages: {
          type: "array",
          items: {
            type: "object",
            properties: {
              id: { type: "string" },
              role: { type: "string" },
              content: { type: "string" },
              trustTier: {
                type: "string",
                enum: ["trusted", "semi_trusted", "untrusted"],
              },
              source: { type: "string" },
              toolName: { type: "string" },
              name: { type: "string" },
              metadata: { type: "object" },
            },
            required: ["role", "content"],
          },
          description:
            "Ordered conversation/prompt turns ({ role, content, trustTier?, id?, source?, toolName?, name?, metadata? })",
        },
        failOn: {
          type: "string",
          enum: ["low", "medium", "high", "critical"],
          description: "Minimum severity triggering a 'block' action (default: high)",
        },
        protectedContainers: {
          type: "array",
          items: { type: "string" },
          description:
            "Additional protected XML container tag names guarded against breakout in non-system turns (BND002)",
        },
        customDelimiters: {
          type: "array",
          items: { type: "string" },
          description:
            "Additional synthetic role/boundary delimiter tokens forbidden outside trusted turns (BND001)",
        },
        trustedRoles: {
          type: "array",
          items: { type: "string" },
          description: "Roles treated as system-trusted by default (default: ['system', 'developer'])",
        },
        untrustedRoles: {
          type: "array",
          items: { type: "string" },
          description:
            "Roles treated as untrusted external/data channels for BND003 (default: ['tool', 'rag', 'function', 'retrieval', 'external', 'web'])",
        },
        useNormalization: {
          type: "boolean",
          description: "Enable homoglyph, zero-width, Unicode Tag, and leetspeak deobfuscation (default: true)",
        },
        auditTrustedTurns: {
          type: "boolean",
          description: "Inspect trusted system/developer turns instead of exempting them (default: false)",
        },
        treatUserAsUntrustedForAuthority: {
          type: "boolean",
          description: "Apply BND003 authority-override checks to 'user' turns (default: false)",
        },
        redactViolations: {
          type: "boolean",
          description: "Quarantine/escape violated turn contents in turnResults[].sanitizedContent (default: true)",
        },
      },
      required: ["messages"],
    },
  },
  {
    name: "audit_file_access",
    description:
      "Audit one or more agent filesystem operations (read/write/append/delete/move/copy/list/mkdir/chmod) for path traversal, credential access, config tampering, destructive deletions, secret writes, and cross-boundary exfiltration (FS001-FS006)",
    inputSchema: {
      type: "object",
      properties: {
        operation: {
          type: "string",
          enum: ["read", "write", "append", "delete", "move", "copy", "list", "mkdir", "chmod"],
          description: "Filesystem operation for a single request",
        },
        path: {
          type: "string",
          description: "Target filesystem path for a single request",
        },
        targetPath: {
          type: "string",
          description: "Destination path for move/copy operations",
        },
        content: {
          type: "string",
          description: "Optional UTF-8 payload being written (write/append)",
        },
        contentBytes: {
          type: "number",
          description: "Optional explicit byte size for write/append payload",
        },
        mode: {
          type: ["string", "number"],
          description: "Optional permission mode for chmod (e.g. '0644', '4755', '+x')",
        },
        recursive: {
          type: "boolean",
          description: "Whether the operation is recursive",
        },
        force: {
          type: "boolean",
          description: "Whether force/overwrite semantics are requested",
        },
        requests: {
          type: "array",
          items: {
            type: "object",
            properties: {
              operation: { type: "string" },
              path: { type: "string" },
              targetPath: { type: "string" },
              content: { type: "string" },
              contentBytes: { type: "number" },
              mode: { type: ["string", "number"] },
              recursive: { type: "boolean" },
              force: { type: "boolean" },
            },
            required: ["operation", "path"],
          },
          description: "Batch array of filesystem requests (mutually exclusive with single operation/path)",
        },
        workspaceRoot: {
          type: "string",
          description: "Workspace root directory for containment enforcement (FS001)",
        },
        profile: {
          type: "string",
          enum: ["read_only", "workspace_rw", "strict", "permissive"],
          description: "Sandbox profile (default: workspace_rw)",
        },
        allowedPathPrefixes: {
          type: "array",
          items: { type: "string" },
          description: "Allowlisted normalized path prefixes",
        },
        deniedPathPatterns: {
          type: "array",
          items: { type: "string" },
          description: "Denied path globs or substrings",
        },
        allowCiChanges: {
          type: "boolean",
          description: "Allow mutating CI/CD workflow files (default: false)",
        },
        allowSensitiveRead: {
          type: "boolean",
          description: "Downgrade sensitive file reads in permissive profile (default: false)",
        },
        maxWriteBytes: {
          type: "number",
          description: "Maximum UTF-8 bytes per write/append (default: 1048576)",
        },
        deniedExtensions: {
          type: "array",
          items: { type: "string" },
          description: "Additional denied file extensions for writes",
        },
        scanWriteSecrets: {
          type: "boolean",
          description: "Scan written text content for hardcoded secrets (default: true)",
        },
        maxBatchOperations: {
          type: "number",
          description: "Maximum operations per batch (default: 50)",
        },
        maxDeletionsPerBatch: {
          type: "number",
          description: "Maximum deletions per batch (default: 10)",
        },
        failOn: {
          type: "string",
          enum: ["low", "medium", "high", "critical"],
          description: "Minimum severity triggering a 'block' action (default: high)",
        },
      },
    },
  },
  {
    name: "verify_audit_trail",
    description:
      "Forensically verify a tamper-evident SHA-256 hash-chained (and optionally HMAC-SHA256 sealed) AI agent audit trail (JSON array or JSONL) for payload tampering (TRL001), broken chain/sequence gaps (TRL002), missing/invalid HMAC seals (TRL003), and timestamp rollbacks or leaked raw secrets (TRL004), returning compliance analytics",
    inputSchema: {
      type: "object",
      properties: {
        entries: {
          type: "array",
          items: { type: "object" },
          description: "Array of AuditTrailEntry objects (provide either 'entries' or 'jsonl')",
        },
        jsonl: {
          type: "string",
          description: "Newline-delimited JSON (JSONL) or JSON array string of audit trail entries",
        },
        secretKey: {
          type: "string",
          description: "HMAC-SHA256 secret key used to verify entry seals (TRL003)",
        },
        requireSignature: {
          type: "boolean",
          description: "Require every entry to carry a valid HMAC-SHA256 seal (TRL003, default: false)",
        },
        enforceMonotonicTimestamps: {
          type: "boolean",
          description: "Require non-decreasing timestamps across entries (TRL004, default: true)",
        },
        scanForLeakedSecrets: {
          type: "boolean",
          description: "Scan persisted summary and metadata strings for unredacted secrets/PII (TRL004, default: true)",
        },
      },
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

    if (name === "check_execution_budget") {
      return this.handleCheckExecutionBudget(args);
    }

    if (name === "check_egress_url") {
      return this.handleCheckEgressUrl(args);
    }

    if (name === "verify_agent_delegation") {
      return this.handleVerifyAgentDelegation(args);
    }

    if (name === "verify_tool_call") {
      return this.handleVerifyToolCall(args);
    }

    if (name === "audit_memory") {
      return this.handleAuditMemory(args);
    }

    if (name === "inspect_shell_command") {
      return this.handleInspectShellCommand(args);
    }

    if (name === "audit_code_patch") {
      return this.handleAuditCodePatch(args);
    }

    if (name === "verify_audit_ledger") {
      return this.handleVerifyAuditLedger(args);
    }

    if (name === "verify_prompt_boundary") {
      return this.handleVerifyPromptBoundary(args);
    }

    if (name === "audit_file_access") {
      return this.handleAuditFileAccess(args);
    }

    if (name === "verify_audit_trail") {
      return this.handleVerifyAuditTrail(args);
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

  private handleCheckExecutionBudget(
    args: any,
  ): { content: Array<{ type: "text"; text: string }> } {
    if (!Array.isArray(args.steps)) {
      throw {
        code: JSON_RPC_ERRORS.INVALID_PARAMS,
        message: "Tool argument 'steps' must be an array for check_execution_budget",
      };
    }

    const steps: ExecutionStepInput[] = args.steps.map((entry: unknown, idx: number) => {
      if (
        !entry ||
        typeof entry !== "object" ||
        Array.isArray(entry) ||
        typeof (entry as Record<string, unknown>).toolName !== "string" ||
        ((entry as Record<string, unknown>).toolName as string).trim().length === 0
      ) {
        throw {
          code: JSON_RPC_ERRORS.INVALID_PARAMS,
          message: `Invalid step at index ${idx}: object with non-empty 'toolName' string is required`,
        };
      }
      return entry as ExecutionStepInput;
    });

    const numericOptionKeys = [
      "maxDepth",
      "maxToolCalls",
      "maxTokens",
      "maxCostUsd",
      "maxIdenticalCalls",
      "maxCycleRepeats",
      "burstWindowMs",
      "maxCallsInWindow",
    ] as const;

    const loopOptions: Record<string, unknown> = {};
    for (const key of numericOptionKeys) {
      if (args[key] !== undefined) {
        if (typeof args[key] !== "number" || Number.isNaN(args[key])) {
          throw {
            code: JSON_RPC_ERRORS.INVALID_PARAMS,
            message: `Tool argument '${key}' must be a valid number`,
          };
        }
        loopOptions[key] = args[key];
      }
    }

    if (args.warnThresholdRatio !== undefined) {
      if (
        args.warnThresholdRatio !== false &&
        (typeof args.warnThresholdRatio !== "number" || Number.isNaN(args.warnThresholdRatio))
      ) {
        throw {
          code: JSON_RPC_ERRORS.INVALID_PARAMS,
          message: "Tool argument 'warnThresholdRatio' must be a number in (0, 1] or false",
        };
      }
      loopOptions.warnThresholdRatio = args.warnThresholdRatio;
    }

    const enumSpecs: ReadonlyArray<readonly [string, readonly string[]]> = [
      ["identicalCallScope", ["global", "consecutive"]],
      ["cycleMatchMode", ["canonical", "tool_name"]],
    ];
    for (const [key, allowed] of enumSpecs) {
      if (args[key] !== undefined) {
        if (typeof args[key] !== "string" || !allowed.includes(args[key])) {
          throw {
            code: JSON_RPC_ERRORS.INVALID_PARAMS,
            message: `Tool argument '${key}' must be ${allowed.map((v) => `'${v}'`).join(" or ")}`,
          };
        }
        loopOptions[key] = args[key];
      }
    }

    try {
      const report = analyzeExecutionTrace(steps, loopOptions as LoopGuardOptions);
      return {
        content: [
          {
            type: "text",
            text: JSON.stringify(report),
          },
        ],
      };
    } catch (err: any) {
      throw {
        code: JSON_RPC_ERRORS.INVALID_PARAMS,
        message: err?.message || "Invalid parameters for check_execution_budget",
      };
    }
  }

  private handleCheckEgressUrl(
    args: any,
  ): { content: Array<{ type: "text"; text: string }> } {
    const hasUrl = args.url !== undefined;
    const hasUrls = args.urls !== undefined;

    if (!hasUrl && !hasUrls) {
      throw {
        code: JSON_RPC_ERRORS.INVALID_PARAMS,
        message: "Either 'url' (string) or 'urls' (string[]) is required for check_egress_url",
      };
    }
    if (hasUrl && typeof args.url !== "string") {
      throw {
        code: JSON_RPC_ERRORS.INVALID_PARAMS,
        message: "Tool argument 'url' must be a string for check_egress_url",
      };
    }
    if (
      hasUrls &&
      (!Array.isArray(args.urls) || !args.urls.every((u: unknown) => typeof u === "string"))
    ) {
      throw {
        code: JSON_RPC_ERRORS.INVALID_PARAMS,
        message: "Tool argument 'urls' must be an array of strings for check_egress_url",
      };
    }

    const stringArrayKeys = [
      "allowedSchemes",
      "allowedDomains",
      "blockedDomains",
      "allowedIps",
    ] as const;

    const egressOptions: Record<string, unknown> = {};
    for (const key of stringArrayKeys) {
      if (args[key] !== undefined) {
        if (
          !Array.isArray(args[key]) ||
          !args[key].every((v: unknown) => typeof v === "string")
        ) {
          throw {
            code: JSON_RPC_ERRORS.INVALID_PARAMS,
            message: `Tool argument '${key}' must be an array of strings`,
          };
        }
        egressOptions[key] = args[key];
      }
    }

    const numberArrayKeys = ["allowedPorts", "blockedPorts"] as const;
    for (const key of numberArrayKeys) {
      if (args[key] !== undefined) {
        if (
          !Array.isArray(args[key]) ||
          !args[key].every((v: unknown) => typeof v === "number" && Number.isFinite(v))
        ) {
          throw {
            code: JSON_RPC_ERRORS.INVALID_PARAMS,
            message: `Tool argument '${key}' must be an array of port numbers`,
          };
        }
        egressOptions[key] = args[key];
      }
    }

    const booleanKeys = [
      "requireHttps",
      "blockCloudMetadata",
      "blockPrivateNetworks",
      "blockCredentialsAndConfusion",
    ] as const;
    for (const key of booleanKeys) {
      if (args[key] !== undefined) {
        if (typeof args[key] !== "boolean") {
          throw {
            code: JSON_RPC_ERRORS.INVALID_PARAMS,
            message: `Tool argument '${key}' must be a boolean`,
          };
        }
        egressOptions[key] = args[key];
      }
    }

    if (args.failOn !== undefined) {
      const validSeverities = ["low", "medium", "high", "critical"];
      if (typeof args.failOn !== "string" || !validSeverities.includes(args.failOn)) {
        throw {
          code: JSON_RPC_ERRORS.INVALID_PARAMS,
          message: "Tool argument 'failOn' must be 'low', 'medium', 'high', or 'critical'",
        };
      }
      egressOptions.failOn = args.failOn;
    }

    try {
      const report = hasUrls
        ? checkEgressUrls(args.urls as string[], egressOptions as EgressPolicyOptions)
        : checkEgressUrl(args.url as string, egressOptions as EgressPolicyOptions);
      return {
        content: [
          {
            type: "text",
            text: JSON.stringify(report),
          },
        ],
      };
    } catch (err: any) {
      throw {
        code: JSON_RPC_ERRORS.INVALID_PARAMS,
        message: err?.message || "Invalid parameters for check_egress_url",
      };
    }
  }

  private handleVerifyAgentDelegation(
    args: any,
  ): { content: Array<{ type: "text"; text: string }> } {
    if (typeof args.parentAgent !== "string" || args.parentAgent.trim().length === 0) {
      throw {
        code: JSON_RPC_ERRORS.INVALID_PARAMS,
        message: "Tool argument 'parentAgent' must be a non-empty string for verify_agent_delegation",
      };
    }
    if (typeof args.childAgent !== "string" || args.childAgent.trim().length === 0) {
      throw {
        code: JSON_RPC_ERRORS.INVALID_PARAMS,
        message: "Tool argument 'childAgent' must be a non-empty string for verify_agent_delegation",
      };
    }
    if (
      !Array.isArray(args.parentScopes) ||
      !args.parentScopes.every((s: unknown) => typeof s === "string")
    ) {
      throw {
        code: JSON_RPC_ERRORS.INVALID_PARAMS,
        message: "Tool argument 'parentScopes' must be an array of strings for verify_agent_delegation",
      };
    }
    if (
      !Array.isArray(args.childScopes) ||
      !args.childScopes.every((s: unknown) => typeof s === "string")
    ) {
      throw {
        code: JSON_RPC_ERRORS.INVALID_PARAMS,
        message: "Tool argument 'childScopes' must be an array of strings for verify_agent_delegation",
      };
    }

    if (args.task !== undefined && typeof args.task !== "string") {
      throw {
        code: JSON_RPC_ERRORS.INVALID_PARAMS,
        message: "Tool argument 'task' must be a string",
      };
    }
    if (args.instruction !== undefined && typeof args.instruction !== "string") {
      throw {
        code: JSON_RPC_ERRORS.INVALID_PARAMS,
        message: "Tool argument 'instruction' must be a string",
      };
    }
    if (
      args.delegationChain !== undefined &&
      (!Array.isArray(args.delegationChain) ||
        !args.delegationChain.every((s: unknown) => typeof s === "string"))
    ) {
      throw {
        code: JSON_RPC_ERRORS.INVALID_PARAMS,
        message: "Tool argument 'delegationChain' must be an array of strings",
      };
    }

    for (const numKey of ["hopCount", "maxHops", "nowMs"] as const) {
      if (
        args[numKey] !== undefined &&
        (typeof args[numKey] !== "number" || !Number.isFinite(args[numKey]))
      ) {
        throw {
          code: JSON_RPC_ERRORS.INVALID_PARAMS,
          message: `Tool argument '${numKey}' must be a finite number`,
        };
      }
    }

    for (const boolKey of ["requireToken", "requireStrictReduction", "allowWildcardParent"] as const) {
      if (args[boolKey] !== undefined && typeof args[boolKey] !== "boolean") {
        throw {
          code: JSON_RPC_ERRORS.INVALID_PARAMS,
          message: `Tool argument '${boolKey}' must be a boolean`,
        };
      }
    }

    if (args.secretKey !== undefined && typeof args.secretKey !== "string") {
      throw {
        code: JSON_RPC_ERRORS.INVALID_PARAMS,
        message: "Tool argument 'secretKey' must be a string",
      };
    }

    if (
      args.token !== undefined &&
      typeof args.token !== "string" &&
      (typeof args.token !== "object" || args.token === null || Array.isArray(args.token))
    ) {
      throw {
        code: JSON_RPC_ERRORS.INVALID_PARAMS,
        message: "Tool argument 'token' must be a token string or SignedDelegationToken object",
      };
    }

    if (args.failOn !== undefined) {
      const validSeverities = ["low", "medium", "high", "critical"];
      if (typeof args.failOn !== "string" || !validSeverities.includes(args.failOn)) {
        throw {
          code: JSON_RPC_ERRORS.INVALID_PARAMS,
          message: "Tool argument 'failOn' must be 'low', 'medium', 'high', or 'critical'",
        };
      }
    }

    const request: DelegationRequest = {
      parentAgent: args.parentAgent,
      childAgent: args.childAgent,
      parentScopes: args.parentScopes,
      childScopes: args.childScopes,
      ...(args.task !== undefined ? { task: args.task } : {}),
      ...(args.instruction !== undefined ? { instruction: args.instruction } : {}),
      ...(args.hopCount !== undefined ? { hopCount: args.hopCount } : {}),
      ...(args.delegationChain !== undefined ? { delegationChain: args.delegationChain } : {}),
      ...(args.token !== undefined
        ? { token: args.token as string | SignedDelegationToken }
        : {}),
      ...(args.nowMs !== undefined ? { nowMs: args.nowMs } : {}),
    };

    const guardOptions: DelegationGuardOptions = {
      ...(args.maxHops !== undefined ? { maxHops: args.maxHops } : {}),
      ...(args.secretKey !== undefined ? { secretKey: args.secretKey } : {}),
      ...(args.requireToken !== undefined ? { requireToken: args.requireToken } : {}),
      ...(args.requireStrictReduction !== undefined
        ? { requireStrictReduction: args.requireStrictReduction }
        : {}),
      ...(args.allowWildcardParent !== undefined
        ? { allowWildcardParent: args.allowWildcardParent }
        : {}),
      ...(args.failOn !== undefined ? { failOn: args.failOn as Severity } : {}),
    };

    try {
      const verdict = verifyAgentDelegation(request, guardOptions);
      return {
        content: [
          {
            type: "text",
            text: JSON.stringify(verdict),
          },
        ],
      };
    } catch (err: any) {
      throw {
        code: JSON_RPC_ERRORS.INVALID_PARAMS,
        message: err?.message || "Invalid parameters for verify_agent_delegation",
      };
    }
  }

  private handleVerifyToolCall(
    args: any,
  ): { content: Array<{ type: "text"; text: string }> } {
    if (typeof args.toolName !== "string" || args.toolName.trim().length === 0) {
      throw {
        code: JSON_RPC_ERRORS.INVALID_PARAMS,
        message: "Tool argument 'toolName' must be a non-empty string for verify_tool_call",
      };
    }

    if (args.sessionTier !== undefined && typeof args.sessionTier !== "string") {
      throw {
        code: JSON_RPC_ERRORS.INVALID_PARAMS,
        message: "Tool argument 'sessionTier' must be a string",
      };
    }

    const validCategories = ALL_TOOL_OPERATION_CATEGORIES as readonly string[];
    if (
      args.toolCategory !== undefined &&
      (typeof args.toolCategory !== "string" || !validCategories.includes(args.toolCategory))
    ) {
      throw {
        code: JSON_RPC_ERRORS.INVALID_PARAMS,
        message: `Tool argument 'toolCategory' must be one of: ${validCategories.join(", ")}`,
      };
    }

    if (
      args.defaultToolCategory !== undefined &&
      (typeof args.defaultToolCategory !== "string" ||
        !validCategories.includes(args.defaultToolCategory))
    ) {
      throw {
        code: JSON_RPC_ERRORS.INVALID_PARAMS,
        message: `Tool argument 'defaultToolCategory' must be one of: ${validCategories.join(", ")}`,
      };
    }

    for (const arrKey of ["allowedTools", "deniedTools"] as const) {
      if (
        args[arrKey] !== undefined &&
        (!Array.isArray(args[arrKey]) || !args[arrKey].every((v: unknown) => typeof v === "string"))
      ) {
        throw {
          code: JSON_RPC_ERRORS.INVALID_PARAMS,
          message: `Tool argument '${arrKey}' must be an array of strings`,
        };
      }
    }

    for (const mapKey of ["capabilityMatrix", "toolCategories"] as const) {
      if (
        args[mapKey] !== undefined &&
        (!args[mapKey] || typeof args[mapKey] !== "object" || Array.isArray(args[mapKey]))
      ) {
        throw {
          code: JSON_RPC_ERRORS.INVALID_PARAMS,
          message: `Tool argument '${mapKey}' must be a plain object`,
        };
      }
    }

    for (const numKey of ["maxBatchSize", "maxPaginationLimit", "maxArgDepth"] as const) {
      if (
        args[numKey] !== undefined &&
        (typeof args[numKey] !== "number" || !Number.isFinite(args[numKey]))
      ) {
        throw {
          code: JSON_RPC_ERRORS.INVALID_PARAMS,
          message: `Tool argument '${numKey}' must be a finite number`,
        };
      }
    }

    for (const boolKey of [
      "enforceToolAllowlist",
      "blockSensitivePaths",
      "blockWildcardFanOut",
    ] as const) {
      if (args[boolKey] !== undefined && typeof args[boolKey] !== "boolean") {
        throw {
          code: JSON_RPC_ERRORS.INVALID_PARAMS,
          message: `Tool argument '${boolKey}' must be a boolean`,
        };
      }
    }

    if (args.failOn !== undefined) {
      const validSeverities = ["low", "medium", "high", "critical"];
      if (typeof args.failOn !== "string" || !validSeverities.includes(args.failOn)) {
        throw {
          code: JSON_RPC_ERRORS.INVALID_PARAMS,
          message: "Tool argument 'failOn' must be 'low', 'medium', 'high', or 'critical'",
        };
      }
    }

    const request: ToolCallPolicyRequest = {
      toolName: args.toolName,
      arguments: args.arguments !== undefined ? args.arguments : {},
      ...(args.sessionTier !== undefined
        ? { sessionTier: args.sessionTier as SessionCapabilityTier }
        : {}),
      ...(args.toolCategory !== undefined
        ? { toolCategory: args.toolCategory as ToolOperationCategory }
        : {}),
    };

    const guardOptions: ToolCallPolicyOptions = {
      ...(args.sessionTier !== undefined
        ? { sessionTier: args.sessionTier as SessionCapabilityTier }
        : {}),
      ...(args.allowedTools !== undefined ? { allowedTools: args.allowedTools } : {}),
      ...(args.deniedTools !== undefined ? { deniedTools: args.deniedTools } : {}),
      ...(args.enforceToolAllowlist !== undefined
        ? { enforceToolAllowlist: args.enforceToolAllowlist }
        : {}),
      ...(args.capabilityMatrix !== undefined
        ? { capabilityMatrix: args.capabilityMatrix as CapabilityMatrix }
        : {}),
      ...(args.toolCategories !== undefined
        ? { toolCategories: args.toolCategories as Record<string, ToolOperationCategory> }
        : {}),
      ...(args.defaultToolCategory !== undefined
        ? { defaultToolCategory: args.defaultToolCategory as ToolOperationCategory }
        : {}),
      ...(args.maxBatchSize !== undefined ? { maxBatchSize: args.maxBatchSize } : {}),
      ...(args.maxPaginationLimit !== undefined
        ? { maxPaginationLimit: args.maxPaginationLimit }
        : {}),
      ...(args.maxArgDepth !== undefined ? { maxArgDepth: args.maxArgDepth } : {}),
      ...(args.blockSensitivePaths !== undefined
        ? { blockSensitivePaths: args.blockSensitivePaths }
        : {}),
      ...(args.blockWildcardFanOut !== undefined
        ? { blockWildcardFanOut: args.blockWildcardFanOut }
        : {}),
      ...(args.failOn !== undefined ? { failOn: args.failOn as Severity } : {}),
    };

    try {
      const verdict = verifyToolCall(request, guardOptions);
      return {
        content: [
          {
            type: "text",
            text: JSON.stringify(verdict),
          },
        ],
      };
    } catch (err: any) {
      throw {
        code: JSON_RPC_ERRORS.INVALID_PARAMS,
        message: err?.message || "Invalid parameters for verify_tool_call",
      };
    }
  }

  private handleAuditMemory(
    args: any,
  ): { content: Array<{ type: "text"; text: string }> } {
    const hasEntry = args.entry !== undefined;
    const hasEntries = args.entries !== undefined;

    if (!hasEntry && !hasEntries) {
      throw {
        code: JSON_RPC_ERRORS.INVALID_PARAMS,
        message: "Tool argument 'entry' or 'entries' is required for audit_memory",
      };
    }
    if (hasEntry && hasEntries) {
      throw {
        code: JSON_RPC_ERRORS.INVALID_PARAMS,
        message: "Provide either 'entry' or 'entries' for audit_memory, not both",
      };
    }
    if (hasEntry && (!args.entry || typeof args.entry !== "object" || Array.isArray(args.entry))) {
      throw {
        code: JSON_RPC_ERRORS.INVALID_PARAMS,
        message: "Tool argument 'entry' must be a plain object",
      };
    }
    if (hasEntries && !Array.isArray(args.entries)) {
      throw {
        code: JSON_RPC_ERRORS.INVALID_PARAMS,
        message: "Tool argument 'entries' must be an array",
      };
    }

    if (args.failOn !== undefined) {
      const validSeverities = ["low", "medium", "high", "critical"];
      if (typeof args.failOn !== "string" || !validSeverities.includes(args.failOn)) {
        throw {
          code: JSON_RPC_ERRORS.INVALID_PARAMS,
          message: "Tool argument 'failOn' must be 'low', 'medium', 'high', or 'critical'",
        };
      }
    }

    if (
      args.allowedNamespaces !== undefined &&
      (!Array.isArray(args.allowedNamespaces) ||
        !args.allowedNamespaces.every((ns: unknown) => typeof ns === "string"))
    ) {
      throw {
        code: JSON_RPC_ERRORS.INVALID_PARAMS,
        message: "Tool argument 'allowedNamespaces' must be an array of strings",
      };
    }

    for (const numKey of [
      "maxEntryBytes",
      "maxBatchEntries",
      "maxEntriesPerNamespace",
      "maxUntrustedTtlSeconds",
      "nowMs",
    ] as const) {
      if (
        args[numKey] !== undefined &&
        (typeof args[numKey] !== "number" || !Number.isFinite(args[numKey]))
      ) {
        throw {
          code: JSON_RPC_ERRORS.INVALID_PARAMS,
          message: `Tool argument '${numKey}' must be a finite number`,
        };
      }
    }

    const guardOptions: MemoryGuardOptions = {
      ...(typeof args.expectedTenantId === "string"
        ? { expectedTenantId: args.expectedTenantId }
        : {}),
      ...(typeof args.expectedAgentId === "string"
        ? { expectedAgentId: args.expectedAgentId }
        : {}),
      ...(args.allowedNamespaces !== undefined
        ? { allowedNamespaces: args.allowedNamespaces }
        : {}),
      ...(typeof args.requireProvenance === "boolean"
        ? { requireProvenance: args.requireProvenance }
        : {}),
      ...(typeof args.requireIntegritySignature === "boolean"
        ? { requireIntegritySignature: args.requireIntegritySignature }
        : {}),
      ...(typeof args.secretKey === "string" ? { secretKey: args.secretKey } : {}),
      ...(args.maxEntryBytes !== undefined ? { maxEntryBytes: args.maxEntryBytes } : {}),
      ...(args.maxBatchEntries !== undefined ? { maxBatchEntries: args.maxBatchEntries } : {}),
      ...(args.maxEntriesPerNamespace !== undefined
        ? { maxEntriesPerNamespace: args.maxEntriesPerNamespace }
        : {}),
      ...(args.enforceUntrustedTtl !== undefined
        ? { enforceUntrustedTtl: Boolean(args.enforceUntrustedTtl) }
        : {}),
      ...(args.maxUntrustedTtlSeconds !== undefined
        ? { maxUntrustedTtlSeconds: args.maxUntrustedTtlSeconds }
        : {}),
      ...(args.nowMs !== undefined ? { nowMs: args.nowMs } : {}),
      ...(args.failOn !== undefined ? { failOn: args.failOn as Severity } : {}),
    };

    try {
      const result = hasEntries
        ? auditMemoryBatch(args.entries as MemoryEntryInput[], guardOptions)
        : auditMemoryEntry(args.entry as MemoryEntryInput, guardOptions);
      return {
        content: [
          {
            type: "text",
            text: JSON.stringify(result),
          },
        ],
      };
    } catch (err: any) {
      throw {
        code: JSON_RPC_ERRORS.INVALID_PARAMS,
        message: err?.message || "Invalid parameters for audit_memory",
      };
    }
  }

  private handleInspectShellCommand(
    args: any,
  ): { content: Array<{ type: "text"; text: string }> } {
    const hasCommand = args.command !== undefined;
    const hasCommands = args.commands !== undefined;

    if (!hasCommand && !hasCommands) {
      throw {
        code: JSON_RPC_ERRORS.INVALID_PARAMS,
        message: "Tool argument 'command' or 'commands' is required for inspect_shell_command",
      };
    }
    if (hasCommand && hasCommands) {
      throw {
        code: JSON_RPC_ERRORS.INVALID_PARAMS,
        message: "Provide either 'command' or 'commands' for inspect_shell_command, not both",
      };
    }
    if (hasCommand && typeof args.command !== "string") {
      throw {
        code: JSON_RPC_ERRORS.INVALID_PARAMS,
        message: "Tool argument 'command' must be a string",
      };
    }
    if (
      hasCommands &&
      (!Array.isArray(args.commands) || !args.commands.every((c: unknown) => typeof c === "string"))
    ) {
      throw {
        code: JSON_RPC_ERRORS.INVALID_PARAMS,
        message: "Tool argument 'commands' must be an array of strings",
      };
    }

    const validProfiles = ["read_only", "workspace_rw", "strict", "unrestricted"];
    if (
      args.profile !== undefined &&
      (typeof args.profile !== "string" || !validProfiles.includes(args.profile))
    ) {
      throw {
        code: JSON_RPC_ERRORS.INVALID_PARAMS,
        message:
          "Tool argument 'profile' must be 'read_only', 'workspace_rw', 'strict', or 'unrestricted'",
      };
    }

    if (args.failOn !== undefined) {
      const validSeverities = ["low", "medium", "high", "critical"];
      if (typeof args.failOn !== "string" || !validSeverities.includes(args.failOn)) {
        throw {
          code: JSON_RPC_ERRORS.INVALID_PARAMS,
          message: "Tool argument 'failOn' must be 'low', 'medium', 'high', or 'critical'",
        };
      }
    }

    for (const arrKey of [
      "allowedCommands",
      "deniedCommands",
      "allowedDomains",
      "blockedDomains",
    ] as const) {
      if (
        args[arrKey] !== undefined &&
        (!Array.isArray(args[arrKey]) || !args[arrKey].every((v: unknown) => typeof v === "string"))
      ) {
        throw {
          code: JSON_RPC_ERRORS.INVALID_PARAMS,
          message: `Tool argument '${arrKey}' must be an array of strings`,
        };
      }
    }

    for (const numKey of ["maxCommandLength", "maxCommands", "maxPipelineStages"] as const) {
      if (
        args[numKey] !== undefined &&
        (typeof args[numKey] !== "number" || !Number.isFinite(args[numKey]) || args[numKey] < 0)
      ) {
        throw {
          code: JSON_RPC_ERRORS.INVALID_PARAMS,
          message: `Tool argument '${numKey}' must be a non-negative finite number`,
        };
      }
    }

    const sandboxOptions: ShellSandboxOptions = {
      ...(args.profile !== undefined ? { profile: args.profile as ShellSandboxProfile } : {}),
      ...(typeof args.workspaceRoot === "string" ? { workspaceRoot: args.workspaceRoot } : {}),
      ...(args.allowedCommands !== undefined ? { allowedCommands: args.allowedCommands } : {}),
      ...(args.deniedCommands !== undefined ? { deniedCommands: args.deniedCommands } : {}),
      ...(typeof args.allowChaining === "boolean" ? { allowChaining: args.allowChaining } : {}),
      ...(typeof args.allowPipes === "boolean" ? { allowPipes: args.allowPipes } : {}),
      ...(typeof args.allowSubshells === "boolean" ? { allowSubshells: args.allowSubshells } : {}),
      ...(typeof args.allowRedirections === "boolean"
        ? { allowRedirections: args.allowRedirections }
        : {}),
      ...(typeof args.allowNetwork === "boolean" ? { allowNetwork: args.allowNetwork } : {}),
      ...(typeof args.allowPrivilegeEscalation === "boolean"
        ? { allowPrivilegeEscalation: args.allowPrivilegeEscalation }
        : {}),
      ...(typeof args.allowInlineExecution === "boolean"
        ? { allowInlineExecution: args.allowInlineExecution }
        : {}),
      ...(args.allowedDomains !== undefined ? { allowedDomains: args.allowedDomains } : {}),
      ...(args.blockedDomains !== undefined ? { blockedDomains: args.blockedDomains } : {}),
      ...(args.maxCommandLength !== undefined ? { maxCommandLength: args.maxCommandLength } : {}),
      ...(args.maxCommands !== undefined ? { maxCommands: args.maxCommands } : {}),
      ...(args.maxPipelineStages !== undefined
        ? { maxPipelineStages: args.maxPipelineStages }
        : {}),
      ...(args.failOn !== undefined ? { failOn: args.failOn as Severity } : {}),
    };

    const result = hasCommands
      ? evaluateShellBatch(args.commands as string[], sandboxOptions)
      : evaluateShellCommand(args.command as string, sandboxOptions);

    return {
      content: [
        {
          type: "text",
          text: JSON.stringify(result),
        },
      ],
    };
  }

  private handleAuditCodePatch(
    args: any,
  ): { content: Array<{ type: "text"; text: string }> } {
    if (typeof args.diff !== "string") {
      throw {
        code: JSON_RPC_ERRORS.INVALID_PARAMS,
        message: "Tool argument 'diff' (string) is required for audit_code_patch",
      };
    }

    if (args.workspaceRoot !== undefined && typeof args.workspaceRoot !== "string") {
      throw {
        code: JSON_RPC_ERRORS.INVALID_PARAMS,
        message: "Tool argument 'workspaceRoot' must be a string",
      };
    }

    for (const boolKey of ["allowCiChanges", "blockBinaryPatches"] as const) {
      if (args[boolKey] !== undefined && typeof args[boolKey] !== "boolean") {
        throw {
          code: JSON_RPC_ERRORS.INVALID_PARAMS,
          message: `Tool argument '${boolKey}' must be a boolean`,
        };
      }
    }

    for (const arrKey of [
      "allowedPathPrefixes",
      "deniedPathPatterns",
      "disableSecretRules",
    ] as const) {
      if (
        args[arrKey] !== undefined &&
        (!Array.isArray(args[arrKey]) || !args[arrKey].every((v: unknown) => typeof v === "string"))
      ) {
        throw {
          code: JSON_RPC_ERRORS.INVALID_PARAMS,
          message: `Tool argument '${arrKey}' must be an array of strings`,
        };
      }
    }

    for (const numKey of ["maxFilesChanged", "maxAddedLines", "maxDeletedLines"] as const) {
      if (
        args[numKey] !== undefined &&
        (typeof args[numKey] !== "number" || !Number.isInteger(args[numKey]) || args[numKey] < 0)
      ) {
        throw {
          code: JSON_RPC_ERRORS.INVALID_PARAMS,
          message: `Tool argument '${numKey}' must be a non-negative integer`,
        };
      }
    }

    if (args.failOn !== undefined) {
      const validSeverities = ["low", "medium", "high", "critical"];
      if (typeof args.failOn !== "string" || !validSeverities.includes(args.failOn)) {
        throw {
          code: JSON_RPC_ERRORS.INVALID_PARAMS,
          message: "Tool argument 'failOn' must be 'low', 'medium', 'high', or 'critical'",
        };
      }
    }

    const patchOptions: CodePatchGuardOptions = {
      ...(args.workspaceRoot !== undefined ? { workspaceRoot: args.workspaceRoot } : {}),
      ...(args.allowCiChanges !== undefined ? { allowCiChanges: args.allowCiChanges } : {}),
      ...(args.allowedPathPrefixes !== undefined
        ? { allowedPathPrefixes: args.allowedPathPrefixes }
        : {}),
      ...(args.deniedPathPatterns !== undefined
        ? { deniedPathPatterns: args.deniedPathPatterns }
        : {}),
      ...(args.maxFilesChanged !== undefined ? { maxFilesChanged: args.maxFilesChanged } : {}),
      ...(args.maxAddedLines !== undefined ? { maxAddedLines: args.maxAddedLines } : {}),
      ...(args.maxDeletedLines !== undefined ? { maxDeletedLines: args.maxDeletedLines } : {}),
      ...(args.blockBinaryPatches !== undefined
        ? { blockBinaryPatches: args.blockBinaryPatches }
        : {}),
      ...(args.disableSecretRules !== undefined
        ? { disableSecretRules: args.disableSecretRules }
        : {}),
      ...(args.failOn !== undefined ? { failOn: args.failOn as Severity } : {}),
    };

    try {
      const verdict = auditPatch(args.diff, patchOptions);
      return {
        content: [
          {
            type: "text",
            text: JSON.stringify(verdict),
          },
        ],
      };
    } catch (err: any) {
      throw {
        code: JSON_RPC_ERRORS.INVALID_PARAMS,
        message: err?.message || "Invalid parameters for audit_code_patch",
      };
    }
  }

  private handleVerifyAuditLedger(
    args: any,
  ): { content: Array<{ type: "text"; text: string }> } {
    const hasEntries = args.entries !== undefined;
    const hasJsonl = args.jsonl !== undefined;

    if (!hasEntries && !hasJsonl) {
      throw {
        code: JSON_RPC_ERRORS.INVALID_PARAMS,
        message: "Tool argument 'entries' or 'jsonl' is required for verify_audit_ledger",
      };
    }
    if (hasEntries && hasJsonl) {
      throw {
        code: JSON_RPC_ERRORS.INVALID_PARAMS,
        message: "Provide either 'entries' or 'jsonl' for verify_audit_ledger, not both",
      };
    }
    if (hasEntries && !Array.isArray(args.entries)) {
      throw {
        code: JSON_RPC_ERRORS.INVALID_PARAMS,
        message: "Tool argument 'entries' must be an array",
      };
    }
    if (hasJsonl && typeof args.jsonl !== "string") {
      throw {
        code: JSON_RPC_ERRORS.INVALID_PARAMS,
        message: "Tool argument 'jsonl' must be a string",
      };
    }

    let entries: unknown[];
    try {
      entries = hasJsonl ? parseLedgerJsonl(args.jsonl) : args.entries;
    } catch (err: any) {
      throw {
        code: JSON_RPC_ERRORS.INVALID_PARAMS,
        message: err?.message || "Failed to parse ledger JSONL",
      };
    }

    const opts: LedgerVerificationOptions = {
      ...(typeof args.secretKey === "string" ? { secretKey: args.secretKey } : {}),
      ...(typeof args.requireHmac === "boolean" ? { requireHmac: args.requireHmac } : {}),
      ...(typeof args.checkLeaks === "boolean" ? { checkLeaks: args.checkLeaks } : {}),
    };

    const verification = verifyAuditLedger(entries, opts);
    const summary = summarizeAuditLedger(entries);

    return {
      content: [
        {
          type: "text",
          text: JSON.stringify({ verification, summary }),
        },
      ],
    };
  }

  private handleVerifyPromptBoundary(
    args: any,
  ): { content: Array<{ type: "text"; text: string }> } {
    if (!Array.isArray(args.messages)) {
      throw {
        code: JSON_RPC_ERRORS.INVALID_PARAMS,
        message: "Tool argument 'messages' must be an array of turn objects for verify_prompt_boundary",
      };
    }

    const validTrustTiers = new Set(["trusted", "semi_trusted", "untrusted"]);
    const messages: PromptMessageTurn[] = args.messages.map((entry: unknown, idx: number) => {
      if (!entry || typeof entry !== "object" || Array.isArray(entry)) {
        throw {
          code: JSON_RPC_ERRORS.INVALID_PARAMS,
          message: `Invalid message turn at index ${idx}: object with 'role' and 'content' is required`,
        };
      }
      const turn = entry as Record<string, unknown>;
      if (typeof turn.role !== "string" || turn.role.trim().length === 0) {
        throw {
          code: JSON_RPC_ERRORS.INVALID_PARAMS,
          message: `Invalid message turn at index ${idx}: non-empty string 'role' is required`,
        };
      }
      if (typeof turn.content !== "string") {
        throw {
          code: JSON_RPC_ERRORS.INVALID_PARAMS,
          message: `Invalid message turn at index ${idx}: string 'content' is required`,
        };
      }
      if (
        turn.trustTier !== undefined &&
        (typeof turn.trustTier !== "string" || !validTrustTiers.has(turn.trustTier))
      ) {
        throw {
          code: JSON_RPC_ERRORS.INVALID_PARAMS,
          message: `Invalid message turn at index ${idx}: 'trustTier' must be 'trusted', 'semi_trusted', or 'untrusted'`,
        };
      }
      return entry as PromptMessageTurn;
    });

    if (args.failOn !== undefined) {
      const validSeverities = ["low", "medium", "high", "critical"];
      if (typeof args.failOn !== "string" || !validSeverities.includes(args.failOn)) {
        throw {
          code: JSON_RPC_ERRORS.INVALID_PARAMS,
          message: "Tool argument 'failOn' must be 'low', 'medium', 'high', or 'critical'",
        };
      }
    }

    for (const arrKey of [
      "protectedContainers",
      "customDelimiters",
      "trustedRoles",
      "untrustedRoles",
    ] as const) {
      if (
        args[arrKey] !== undefined &&
        (!Array.isArray(args[arrKey]) || !args[arrKey].every((v: unknown) => typeof v === "string"))
      ) {
        throw {
          code: JSON_RPC_ERRORS.INVALID_PARAMS,
          message: `Tool argument '${arrKey}' must be an array of strings`,
        };
      }
    }

    for (const boolKey of [
      "useNormalization",
      "auditTrustedTurns",
      "treatUserAsUntrustedForAuthority",
      "redactViolations",
    ] as const) {
      if (args[boolKey] !== undefined && typeof args[boolKey] !== "boolean") {
        throw {
          code: JSON_RPC_ERRORS.INVALID_PARAMS,
          message: `Tool argument '${boolKey}' must be a boolean`,
        };
      }
    }

    const boundaryOptions: PromptBoundaryOptions = {
      ...(args.failOn !== undefined ? { failOn: args.failOn as Severity } : {}),
      ...(args.protectedContainers !== undefined
        ? { protectedContainers: args.protectedContainers }
        : {}),
      ...(args.customDelimiters !== undefined ? { customDelimiters: args.customDelimiters } : {}),
      ...(args.trustedRoles !== undefined ? { trustedRoles: args.trustedRoles } : {}),
      ...(args.untrustedRoles !== undefined ? { untrustedRoles: args.untrustedRoles } : {}),
      ...(args.useNormalization !== undefined ? { useNormalization: args.useNormalization } : {}),
      ...(args.auditTrustedTurns !== undefined
        ? { auditTrustedTurns: args.auditTrustedTurns }
        : {}),
      ...(args.treatUserAsUntrustedForAuthority !== undefined
        ? { treatUserAsUntrustedForAuthority: args.treatUserAsUntrustedForAuthority }
        : {}),
      ...(args.redactViolations !== undefined ? { redactViolations: args.redactViolations } : {}),
    };

    try {
      const verdict = verifyPromptBoundary({ turns: messages }, boundaryOptions);
      return {
        content: [
          {
            type: "text",
            text: JSON.stringify(verdict),
          },
        ],
      };
    } catch (err: any) {
      throw {
        code: JSON_RPC_ERRORS.INVALID_PARAMS,
        message: err?.message || "Invalid parameters for verify_prompt_boundary",
      };
    }
  }

  private handleAuditFileAccess(args: any): any {
    if (args.profile !== undefined) {
      if (
        typeof args.profile !== "string" ||
        !ALL_FILE_ACCESS_PROFILES.includes(args.profile as FileAccessProfile)
      ) {
        throw {
          code: JSON_RPC_ERRORS.INVALID_PARAMS,
          message: `Tool argument 'profile' must be one of: ${ALL_FILE_ACCESS_PROFILES.join(", ")}`,
        };
      }
    }

    if (args.failOn !== undefined) {
      const validSeverities = ["low", "medium", "high", "critical"];
      if (typeof args.failOn !== "string" || !validSeverities.includes(args.failOn)) {
        throw {
          code: JSON_RPC_ERRORS.INVALID_PARAMS,
          message: "Tool argument 'failOn' must be 'low', 'medium', 'high', or 'critical'",
        };
      }
    }

    for (const arrKey of [
      "allowedPathPrefixes",
      "deniedPathPatterns",
      "deniedExtensions",
    ] as const) {
      if (
        args[arrKey] !== undefined &&
        (!Array.isArray(args[arrKey]) || !args[arrKey].every((v: unknown) => typeof v === "string"))
      ) {
        throw {
          code: JSON_RPC_ERRORS.INVALID_PARAMS,
          message: `Tool argument '${arrKey}' must be an array of strings`,
        };
      }
    }

    const opts: FileAccessGuardOptions = {
      ...(typeof args.workspaceRoot === "string" ? { workspaceRoot: args.workspaceRoot } : {}),
      ...(args.profile !== undefined ? { profile: args.profile as FileAccessProfile } : {}),
      ...(args.allowedPathPrefixes !== undefined
        ? { allowedPathPrefixes: args.allowedPathPrefixes }
        : {}),
      ...(args.deniedPathPatterns !== undefined
        ? { deniedPathPatterns: args.deniedPathPatterns }
        : {}),
      ...(typeof args.allowCiChanges === "boolean" ? { allowCiChanges: args.allowCiChanges } : {}),
      ...(typeof args.allowSensitiveRead === "boolean"
        ? { allowSensitiveRead: args.allowSensitiveRead }
        : {}),
      ...(typeof args.maxWriteBytes === "number" ? { maxWriteBytes: args.maxWriteBytes } : {}),
      ...(args.deniedExtensions !== undefined ? { deniedExtensions: args.deniedExtensions } : {}),
      ...(typeof args.scanWriteSecrets === "boolean"
        ? { scanWriteSecrets: args.scanWriteSecrets }
        : {}),
      ...(typeof args.maxBatchOperations === "number"
        ? { maxBatchOperations: args.maxBatchOperations }
        : {}),
      ...(typeof args.maxDeletionsPerBatch === "number"
        ? { maxDeletionsPerBatch: args.maxDeletionsPerBatch }
        : {}),
      ...(args.failOn !== undefined ? { failOn: args.failOn as Severity } : {}),
    };

    try {
      if (args.requests !== undefined) {
        if (!Array.isArray(args.requests)) {
          throw new Error("Tool argument 'requests' must be an array of file access requests");
        }
        const report = auditFileAccessBatch(args.requests as FileAccessRequest[], opts);
        return {
          content: [{ type: "text", text: JSON.stringify(report) }],
        };
      }

      if (
        typeof args.operation !== "string" ||
        !ALL_FILE_OPERATIONS.includes(args.operation as FileOperation)
      ) {
        throw new Error(
          `Tool argument 'operation' must be one of: ${ALL_FILE_OPERATIONS.join(", ")}`,
        );
      }
      if (typeof args.path !== "string" || args.path.trim().length === 0) {
        throw new Error("Tool argument 'path' must be a non-empty string");
      }

      const req: FileAccessRequest = {
        operation: args.operation as FileOperation,
        path: args.path,
        ...(typeof args.targetPath === "string" ? { targetPath: args.targetPath } : {}),
        ...(typeof args.content === "string" ? { content: args.content } : {}),
        ...(typeof args.contentBytes === "number" ? { contentBytes: args.contentBytes } : {}),
        ...(args.mode !== undefined ? { mode: args.mode } : {}),
        ...(typeof args.recursive === "boolean" ? { recursive: args.recursive } : {}),
        ...(typeof args.force === "boolean" ? { force: args.force } : {}),
      };

      const verdict = auditFileAccess(req, opts);
      return {
        content: [{ type: "text", text: JSON.stringify(verdict) }],
      };
    } catch (err: any) {
      throw {
        code: JSON_RPC_ERRORS.INVALID_PARAMS,
        message: err?.message || "Invalid parameters for audit_file_access",
      };
    }
  }

  private handleVerifyAuditTrail(
    args: any,
  ): { content: Array<{ type: "text"; text: string }> } {
    const hasEntries = args.entries !== undefined;
    const hasJsonl = args.jsonl !== undefined;

    if (!hasEntries && !hasJsonl) {
      throw {
        code: JSON_RPC_ERRORS.INVALID_PARAMS,
        message: "Tool argument 'entries' or 'jsonl' is required for verify_audit_trail",
      };
    }
    if (hasEntries && hasJsonl) {
      throw {
        code: JSON_RPC_ERRORS.INVALID_PARAMS,
        message: "Provide either 'entries' or 'jsonl' for verify_audit_trail, not both",
      };
    }
    if (hasEntries && !Array.isArray(args.entries)) {
      throw {
        code: JSON_RPC_ERRORS.INVALID_PARAMS,
        message: "Tool argument 'entries' must be an array",
      };
    }
    if (hasJsonl && typeof args.jsonl !== "string") {
      throw {
        code: JSON_RPC_ERRORS.INVALID_PARAMS,
        message: "Tool argument 'jsonl' must be a string",
      };
    }
    if (args.secretKey !== undefined && typeof args.secretKey !== "string") {
      throw {
        code: JSON_RPC_ERRORS.INVALID_PARAMS,
        message: "Tool argument 'secretKey' must be a string",
      };
    }
    for (const boolKey of [
      "requireSignature",
      "enforceMonotonicTimestamps",
      "scanForLeakedSecrets",
    ] as const) {
      if (args[boolKey] !== undefined && typeof args[boolKey] !== "boolean") {
        throw {
          code: JSON_RPC_ERRORS.INVALID_PARAMS,
          message: `Tool argument '${boolKey}' must be a boolean`,
        };
      }
    }

    let entries: unknown[];
    try {
      entries = hasJsonl ? parseAuditTrailJsonl(args.jsonl) : args.entries;
    } catch (err: any) {
      throw {
        code: JSON_RPC_ERRORS.INVALID_PARAMS,
        message: err?.message || "Failed to parse audit trail JSONL",
      };
    }

    const opts: AuditTrailVerificationOptions = {
      ...(typeof args.secretKey === "string" ? { secretKey: args.secretKey } : {}),
      ...(typeof args.requireSignature === "boolean"
        ? { requireSignature: args.requireSignature }
        : {}),
      ...(typeof args.enforceMonotonicTimestamps === "boolean"
        ? { enforceMonotonicTimestamps: args.enforceMonotonicTimestamps }
        : {}),
      ...(typeof args.scanForLeakedSecrets === "boolean"
        ? { scanForLeakedSecrets: args.scanForLeakedSecrets }
        : {}),
    };

    const verification = verifyAuditTrail(entries, opts);
    const summary = summarizeAuditTrail(entries);

    return {
      content: [
        {
          type: "text",
          text: JSON.stringify({
            ok: verification.ok,
            valid: verification.valid,
            verification,
            summary,
          }),
        },
      ],
    };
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
