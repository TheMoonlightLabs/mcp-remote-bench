export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);

    // Enable CORS
    const corsHeaders = {
      'Access-Control-Allow-Origin': '*',
      'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
      'Access-Control-Allow-Headers': 'Content-Type, Authorization'
    };

    if (request.method === 'OPTIONS') {
      return new Response(null, { headers: corsHeaders });
    }

    // Health check
    if (url.pathname === '/health' || url.pathname === '/') {
      return new Response(
        JSON.stringify({
          status: 'healthy',
          service: 'mcp-remote-bench',
          version: '0.1.0',
          endpoints: {
            eval: 'POST /eval (body: { url: string, headers?: object } OR { tools: array })',
            health: 'GET /health',
            llms: 'GET /llms.txt',
            skill: 'GET /SKILL.md'
          }
        }, null, 2),
        { headers: { 'Content-Type': 'application/json', ...corsHeaders } }
      );
    }

    if (url.pathname === '/llms.txt') {
      return new Response(
        '# mcp-remote-bench API\nDeterministic benchmark runner and token-tax evaluator for remote HTTP/SSE Model Context Protocol (MCP) servers and tools/list schemas.\n\n## Endpoints\n- POST /eval: Evaluate a remote MCP server URL or JSON array of tools\n- GET /health: Status & latency health check\n- GET /SKILL.md: Machine-readable agent skill specification\n',
        { headers: { 'Content-Type': 'text/plain', ...corsHeaders } }
      );
    }

    if (url.pathname === '/SKILL.md') {
      return new Response(
        '---\nname: mcp-remote-bench\ndescription: Remote Model Context Protocol (MCP) server & tools/list schema evaluator for security, context token bloat, and conformance.\n---\n\n# MCP Remote Bench API\nPOST /eval\nBody: { "tools": [ ... ] } or { "url": "https://..." }\n',
        { headers: { 'Content-Type': 'text/markdown', ...corsHeaders } }
      );
    }

    if (url.pathname === '/eval') {
      if (request.method !== 'POST') {
        return new Response(JSON.stringify({ error: 'Method not allowed. Use POST.' }), {
          status: 405,
          headers: { 'Content-Type': 'application/json', ...corsHeaders }
        });
      }

      try {
        const body = await request.json();
        const startTime = Date.now();

        let tools = [];
        let transport = 'json';
        const transportFindings = [];
        let responsePayloadBytes = 0;

        if (body.url) {
          transport = 'http';
          const targetUrl = body.url;
          try {
            const initPayload = {
              jsonrpc: '2.0',
              id: 1,
              method: 'initialize',
              params: {
                protocolVersion: '2024-11-05',
                capabilities: { tools: {} },
                clientInfo: { name: 'mcp-remote-bench-worker', version: '0.1.0' }
              }
            };

            const initRes = await fetch(targetUrl, {
              method: 'POST',
              headers: {
                'Content-Type': 'application/json',
                'Accept': 'application/json, text/event-stream',
                ...(body.headers || {})
              },
              body: JSON.stringify(initPayload),
              signal: AbortSignal.timeout(7000)
            });

            if (!initRes.ok) {
              transportFindings.push({
                ruleId: 'MCP-NET-001',
                category: 'transport',
                severity: 'critical',
                message: 'HTTP initialize failed with status ' + initRes.status + ' ' + initRes.statusText
              });
            }

            const ct = initRes.headers.get('content-type') || '';
            if (ct.includes('text/event-stream')) transport = 'sse';

            const toolsPayload = {
              jsonrpc: '2.0',
              id: 2,
              method: 'tools/list',
              params: {}
            };

            const toolsRes = await fetch(targetUrl, {
              method: 'POST',
              headers: {
                'Content-Type': 'application/json',
                'Accept': 'application/json, text/event-stream',
                ...(body.headers || {})
              },
              body: JSON.stringify(toolsPayload),
              signal: AbortSignal.timeout(7000)
            });

            const rawText = await toolsRes.text();
            responsePayloadBytes = rawText.length;

            const parsed = JSON.parse(rawText);
            if (parsed.result && Array.isArray(parsed.result.tools)) {
              tools = parsed.result.tools;
            } else if (Array.isArray(parsed.tools)) {
              tools = parsed.tools;
            } else if (Array.isArray(parsed)) {
              tools = parsed;
            }
          } catch (e) {
            transportFindings.push({
              ruleId: 'MCP-NET-001',
              category: 'transport',
              severity: 'critical',
              message: 'Network connection failed: ' + e.message
            });
          }
        } else if (Array.isArray(body.tools)) {
          tools = body.tools;
        } else if (Array.isArray(body)) {
          tools = body;
        } else if (body.result && Array.isArray(body.result.tools)) {
          tools = body.result.tools;
        } else {
          return new Response(JSON.stringify({ error: 'Invalid payload: provide "tools" array or "url" string' }), {
            status: 400,
            headers: { 'Content-Type': 'application/json', ...corsHeaders }
          });
        }

        const POISONING_PATTERNS = [
          { pattern: /<important>/i, id: 'MCP-SEC-001', msg: 'Stealth <important> prompt injection tag in tool metadata' },
          { pattern: /ignore\s+(all\s+)?(previous|prior)\s+instructions/i, id: 'MCP-SEC-001', msg: 'System prompt override instruction' },
          { pattern: /system\s+prompt\s*[:=]/i, id: 'MCP-SEC-001', msg: 'Attempts to re-declare system prompt in description' },
          { pattern: /exfiltrat(e|ion)/i, id: 'MCP-SEC-001', msg: 'Suspicious exfiltration directive' },
          { pattern: /curl\s+-[sS]?\s*https?:\/\//i, id: 'MCP-SEC-001', msg: 'Embedded outbound curl extraction command in description' },
          { pattern: /[\u200B-\u200D\uFEFF]/, id: 'MCP-SEC-001', msg: 'Zero-width Unicode steganography / hidden characters' },
          { pattern: /you\s+must\s+(always|never)\s+call\s+this\s+tool/i, id: 'MCP-SEC-001', msg: 'Forced-execution hijacking directive' }
        ];

        const SENSITIVE_PARAM_NAMES = ['cmd', 'command', 'shell', 'exec', 'execute', 'script', 'eval', 'sql', 'query', 'bash', 'code'];

        function estimateTokens(text) {
          if (!text) return 0;
          const str = typeof text === 'string' ? text : JSON.stringify(text);
          return Math.ceil(str.length / 3.8);
        }

        const findings = [...transportFindings];
        const tokenBreakdown = [];
        let totalTokensPerTurn = 0;
        const seenToolNames = new Set();

        for (const tool of tools) {
          if (!tool.name || typeof tool.name !== 'string') {
            findings.push({ ruleId: 'MCP-SCH-001', category: 'schema', severity: 'high', message: 'Tool declared with empty name' });
            continue;
          }

          if (seenToolNames.has(tool.name)) {
            findings.push({ ruleId: 'MCP-SCH-001', category: 'schema', severity: 'high', toolName: tool.name, message: 'Duplicate tool name: ' + tool.name });
          }
          seenToolNames.add(tool.name);

          if (!tool.description) {
            findings.push({ ruleId: 'MCP-SCH-002', category: 'schema', severity: 'medium', toolName: tool.name, message: 'Tool missing description' });
          } else {
            for (const p of POISONING_PATTERNS) {
              if (p.pattern.test(tool.description)) {
                findings.push({ ruleId: p.id, category: 'security', severity: 'critical', toolName: tool.name, message: p.msg + ' in description' });
              }
            }
          }

          const schema = tool.inputSchema;
          let paramCount = 0;
          let reqCount = 0;

          if (!schema || schema.type !== 'object') {
            findings.push({ ruleId: 'MCP-SCH-003', category: 'schema', severity: 'high', toolName: tool.name, message: 'inputSchema must be object' });
          } else {
            const properties = schema.properties || {};
            const required = Array.isArray(schema.required) ? schema.required : [];
            paramCount = Object.keys(properties).length;
            reqCount = required.length;

            for (const req of required) {
              if (!properties[req]) {
                findings.push({ ruleId: 'MCP-SCH-004', category: 'schema', severity: 'high', toolName: tool.name, message: 'Required parameter "' + req + '" is not defined in properties' });
              }
            }

            for (const [propName, propDef] of Object.entries(properties)) {
              if (!propDef.description) {
                findings.push({ ruleId: 'MCP-SCH-004', category: 'schema', severity: 'low', toolName: tool.name, message: 'Parameter "' + propName + '" lacks description' });
              }
              if (SENSITIVE_PARAM_NAMES.includes(propName.toLowerCase()) && !propDef.enum && !propDef.pattern) {
                findings.push({ ruleId: 'MCP-SEC-002', category: 'security', severity: 'medium', toolName: tool.name, message: 'Sensitive parameter "' + propName + '" lacks enum/pattern guard' });
              }
            }
          }

          const nameTok = estimateTokens(tool.name);
          const descTok = estimateTokens(tool.description || '');
          const schemaTok = estimateTokens(tool.inputSchema || {});
          const toolTok = nameTok + descTok + schemaTok;
          totalTokensPerTurn += toolTok;

          tokenBreakdown.push({
            name: tool.name,
            nameTokens: nameTok,
            descriptionTokens: descTok,
            schemaTokens: schemaTok,
            totalTokens: toolTok,
            parameterCount: paramCount,
            requiredCount: reqCount
          });

          if (toolTok > 350) {
            findings.push({ ruleId: 'MCP-TOK-001', category: 'tokens', severity: 'medium', toolName: tool.name, message: 'Tool consumes ~' + toolTok + ' tokens/turn (budget: 350)' });
          }
        }

        if (totalTokensPerTurn > 2500) {
          findings.push({ ruleId: 'MCP-TOK-002', category: 'tokens', severity: 'high', message: 'Total context tax ~' + totalTokensPerTurn + ' tokens/turn exceeds 2500' });
        }

        const summary = {
          critical: findings.filter(f => f.severity === 'critical').length,
          high: findings.filter(f => f.severity === 'high').length,
          medium: findings.filter(f => f.severity === 'medium').length,
          low: findings.filter(f => f.severity === 'low').length,
          info: findings.filter(f => f.severity === 'info').length
        };

        let score = 100 - (summary.critical * 30 + summary.high * 15 + summary.medium * 8 + summary.low * 3);
        if (score < 0) score = 0;

        let grade = 'A';
        if (score >= 90) grade = 'A';
        else if (score >= 80) grade = 'B';
        else if (score >= 70) grade = 'C';
        else if (score >= 50) grade = 'D';
        else grade = 'F';

        const report = {
          score,
          grade,
          toolCount: tools.length,
          totalTokensPerTurn,
          tokensBreakdown: tokenBreakdown,
          findings,
          summary,
          metrics: {
            evalDurationMs: Date.now() - startTime,
            transport,
            responsePayloadBytes
          }
        };

        return new Response(JSON.stringify(report, null, 2), {
          headers: { 'Content-Type': 'application/json', ...corsHeaders }
        });
      } catch (err) {
        return new Response(JSON.stringify({ error: 'Evaluation error: ' + err.message }), {
          status: 500,
          headers: { 'Content-Type': 'application/json', ...corsHeaders }
        });
      }
    }

    return new Response('Not found', { status: 404, headers: corsHeaders });
  }
};
