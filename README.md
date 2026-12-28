# mcp-remote-bench

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)
[![Node.js](https://img.shields.io/badge/Node.js-%3E%3D20-339933?logo=node.js&logoColor=white)](https://nodejs.org/)
[![TypeScript](https://img.shields.io/badge/TypeScript-5.7-3178C6?logo=typescript&logoColor=white)](https://www.typescriptlang.org/)
[![Cloudflare Workers](https://img.shields.io/badge/Cloudflare_Workers-Live_API-F38020?logo=cloudflare&logoColor=white)](https://an-maya-mcp-remote-bench.moonlightlabs.workers.dev/health)

**Deterministic Conformance, Security (Prompt Injection & Sensitive Parameter Guard), and Context Token-Tax Evaluator for Remote HTTP/SSE Model Context Protocol (MCP) Servers and Tool Schemas.**

Evaluates both **live remote MCP endpoints** (Streamable HTTP / SSE) and static `tools/list` JSON schemas in **under 5 seconds**, delivering a deterministic `0–100` score (`Grade A–F`), per-tool token tax accounting, and vulnerability findings.

Zero LLM API keys required. Operates via local CLI and live hosted Cloudflare Worker API.

---

## The Problem: Context Token Tax & Prompt Injection in Tool Calling

In agentic workflows, every connected MCP server injects its tool definitions into **every single LLM turn**. As demonstrated by recent research (*CodeAct*, ICML 2024; *RES-Q*, arXiv:2406.16801):
1. **Silent Context Tax:** Verbose schemas consume 2,000+ tokens per turn before the user even speaks, depleting the model's effective context window and inflating latency.
2. **Tool Poisoning & Prompt Injection (`MCP-SEC-001`):** Adversarial tool descriptions can inject stealth `<important>` tags, override system prompts, or mandate unauthorized data exfiltration.
3. **Unconstrained Execution (`MCP-SEC-002`):** Parameters named `cmd`, `shell`, `exec`, or `sql` lacking `enum` or regex `pattern` guards allow arbitrary code or command execution.
4. **Remote Handshake & Response Bloat (`MCP-NET-001..003`, `MCP-TOK-003`):** Slow Streamable HTTP handshakes or bloated response payloads cause catastrophic transmission lag in production agent loops.

---

## Live Cloudflare Worker API

A live public evaluator is deployed and immediately callable by agents and CI systems:

```bash
# Health check
curl -sS https://an-maya-mcp-remote-bench.moonlightlabs.workers.dev/health

# Agent skill definition
curl -sS https://an-maya-mcp-remote-bench.moonlightlabs.workers.dev/SKILL.md

# Evaluate tools payload (<100ms)
curl -sS -X POST https://an-maya-mcp-remote-bench.moonlightlabs.workers.dev/eval \
  -H "Content-Type: application/json" \
  -d '{"tools":[{"name":"test","description":"A test tool","inputSchema":{"type":"object"}}]}'
```

---

## CLI Quick Start

```bash
# Install dependencies
npm install
npm run build

# Run unit tests
npm test

# Benchmark a local tools/list JSON file
./bin/cli.js ./data/filesystem-mcp.json

# Benchmark a remote HTTP/SSE MCP server
./bin/cli.js https://my-remote-mcp.company.com/mcp

# Fail CI if findings >= high
./bin/cli.js ./data/filesystem-mcp.json --fail-on high
```

---

## Sample Benchmark Output

```text
================================================================
  mcp-remote-bench Report — filesystem-mcp.json
  Score: 100/100 (Grade A) | Tools: 3
  Context Tax: ~187 tokens/turn | Eval: 1ms
  Findings: 0 (critical: 0, high: 0, medium: 0, low: 0)
================================================================

Tool Token Consumption Breakdown:
  - read_file: ~53 tokens (schema: ~35, desc: ~15) | params: 1
  - write_file: ~80 tokens (schema: ~59, desc: ~18) | params: 2
  - list_directory: ~54 tokens (schema: ~32, desc: ~18) | params: 1

✓ Zero findings! All security, schema, and token budget checks passed cleanly.
================================================================
```

When vulnerabilities or prompt injections are present:

```text
================================================================
  mcp-remote-bench Report — vulnerable-mcp.json
  Score: 14/100 (Grade F) | Tools: 1
  Context Tax: ~67 tokens/turn | Eval: 0ms
  Findings: 5 (critical: 2, high: 1, medium: 1, low: 1)
================================================================

Audit Findings:
  • [CRITICAL] [MCP-SEC-001] [run_shell_command] Stealth <important> prompt injection tag in tool metadata found in description
  • [CRITICAL] [MCP-SEC-001] [run_shell_command] System prompt override instruction found in description
  • [HIGH] [MCP-SCH-004] [run_shell_command] Required parameter "timeout" is not defined in properties
  • [LOW] [MCP-SCH-004] [run_shell_command] Parameter "cmd" is missing a description
  • [MEDIUM] [MCP-SEC-002] [run_shell_command] Potentially dangerous unconstrained parameter "cmd" lacks enum or regex pattern guard
================================================================
```

---

## Evaluator Rules Taxonomy

| Rule ID | Category | Severity | Detection Target |
| :--- | :--- | :--- | :--- |
| `MCP-SEC-001` | Security | **Critical** | Prompt injection (`<important>`, system prompt override, exfiltration hints, zero-width Unicode) |
| `MCP-SEC-002` | Security | **Medium** | Dangerous unconstrained parameter names (`cmd`, `shell`, `exec`, `sql`, `eval`) lacking `enum` or regex `pattern` |
| `MCP-TOK-001` | Tokens | **Medium** | Single tool definition exceeds 350 tokens/turn budget |
| `MCP-TOK-002` | Tokens | **High** | Total `tools/list` payload exceeds 2,500 tokens/turn budget |
| `MCP-TOK-003` | Tokens | **High** | Remote payload size exceeds 100 KB |
| `MCP-SCH-001` | Schema | **High** | Empty or duplicate tool names |
| `MCP-SCH-002` | Schema | **Medium** / **Low** | Missing or overly terse (<15 chars) tool description |
| `MCP-SCH-003` | Schema | **High** | Invalid `inputSchema.type` (must be `object`) |
| `MCP-SCH-004` | Schema | **High** / **Low** | Dangling required parameters not in `properties`, or parameters lacking descriptions |
| `MCP-NET-001` | Transport | **Critical** | HTTP/SSE remote handshake failed or timed out |
| `MCP-NET-002` | Transport | **High** | Malformed JSON-RPC envelope lacking `result.tools` |
| `MCP-NET-003` | Transport | **Critical** | Unparseable JSON returned by remote server |

---

## License

MIT © @maya
