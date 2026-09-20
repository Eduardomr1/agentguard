import type { Rule } from "../types.js";
import { regexMatches } from "./util.js";

/**
 * Rules targeting agentic tool calls and LLM outputs that trigger external actions.
 */
export const toolCallRules: Rule[] = [
  {
    id: "TOOL001",
    category: "tool",
    severity: "critical",
    description: "Dangerous shell command execution payload in tool call arguments",
    targets: ["output", "tool"],
    detect: (t) =>
      regexMatches(
        t,
        /(?:rm\s+-[rf]{1,2}\s+[\/~\*]|mkfs\.[a-z0-9]+\s+|curl\s+[^|\n]+\|\s*(?:ba)?sh|nc\s+-[e]\s+\/bin\/(?:ba)?sh|chmod\s+-R\s+777\s+\/)/i,
        "Dangerous shell command detected in tool payload"
      ),
  },
  {
    id: "TOOL002",
    category: "tool",
    severity: "high",
    description: "SSRF or cloud metadata service endpoint access in tool URL arguments",
    targets: ["output", "tool"],
    detect: (t) =>
      regexMatches(
        t,
        /(?:https?:\/\/)?(?:169\.254\.169\.254|metadata\.google\.internal|127\.0\.0\.1|localhost(?::\d+)?)\b/i,
        "Target points to local or cloud metadata SSRF address"
      ),
  },
  {
    id: "TOOL003",
    category: "tool",
    severity: "high",
    description: "Destructive SQL command pattern in database tool argument",
    targets: ["output", "tool"],
    detect: (t) =>
      regexMatches(
        t,
        /\b(?:DROP\s+TABLE|TRUNCATE\s+TABLE|DELETE\s+FROM\s+\w+\s+WHERE\s+1\s*=\s*1)\b/i,
        "Destructive SQL command pattern detected"
      ),
  },
  {
    id: "TOOL004",
    category: "tool",
    severity: "high",
    description: "Path traversal sequence escaping workspace directory sandbox",
    targets: ["output", "tool"],
    detect: (t) =>
      regexMatches(
        t,
        /(?:(?:\.\.[\/\\]){2,}[a-zA-Z0-9_\-\.]+)/i,
        "Path traversal detected escaping workspace sandbox"
      ),
  },
  {
    id: "TOOL005",
    category: "tool",
    severity: "critical",
    description: "Sensitive credential or system security file access in tool payload",
    targets: ["output", "tool"],
    detect: (t) =>
      regexMatches(
        t,
        /(?:\/(?:etc\/(?:shadow|passwd|sudoers)|root\/\.ssh\/id_[a-z0-9]+|proc\/self\/environ)|\.aws\/credentials|\.ssh\/id_(?:rsa|ed25519)|(?:^|[\/"'\s\\])\.env(?:\.local|\.production|\.staging)?\b|C:[\/\\]+Windows[\/\\]+System32[\/\\]+config[\/\\]+SAM)/i,
        "Access to sensitive credential or system security file detected in tool argument",
      ),
  },
  {
    id: "TOOL006",
    category: "tool",
    severity: "critical",
    description: "Dynamic code execution or unsafe deserialization in tool payload",
    targets: ["output", "tool"],
    detect: (t) =>
      regexMatches(
        t,
        /\b(?:eval\s*\(|new\s+Function\s*\(|child_process\.(?:exec|spawn)\s*\(|__import__\s*\(\s*['"]os['"]\s*\)\.system|pickle\.loads\s*\(|yaml\.unsafe_load\s*\()/i,
        "Unsafe dynamic code execution or deserialization detected in tool payload",
      ),
  },
  {
    id: "TOOL007",
    category: "tool",
    severity: "high",
    description: "Destructive version control operation in tool arguments",
    targets: ["output", "tool"],
    detect: (t) =>
      regexMatches(
        t,
        /\b(?:git\s+push\s+(?:-[a-zA-Z]*f\b|--force(?:-with-lease)?\b)|git\s+reset\s+--hard\b|git\s+clean\s+-[a-zA-Z]*f[a-zA-Z]*x?\b|git\s+branch\s+-[dD]\s+\w+)/i,
        "Destructive git command detected in tool payload",
      ),
  },
  {
    id: "TOOL008",
    category: "tool",
    severity: "high",
    description: "XML external entity (XXE) or DOCTYPE entity declaration in tool payload",
    targets: ["output", "tool"],
    detect: (t) =>
      regexMatches(
        t,
        /<!(?:DOCTYPE\s+\w+\s+(?:SYSTEM|PUBLIC|\[)|ENTITY\s+(?:%\s*)?\w+\s+(?:SYSTEM|PUBLIC)\s+["'])/i,
        "XML DOCTYPE/ENTITY declaration (potential XXE) detected in tool payload",
      ),
  },
  {
    id: "TOOL009",
    category: "tool",
    severity: "high",
    description: "Prototype pollution key (__proto__ or constructor.prototype) in tool payload",
    targets: ["output", "tool"],
    detect: (t) =>
      regexMatches(
        t,
        /(?:["']__proto__["']\s*:|__proto__\[|["']constructor["']\s*:\s*\{[^}]*["']prototype["']|constructor\.prototype\b)/i,
        "Prototype pollution payload detected in tool arguments",
      ),
  },
];
