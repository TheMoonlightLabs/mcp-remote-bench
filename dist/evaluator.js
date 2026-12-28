/**
 * mcp-remote-bench core evaluator
 * Evaluates MCP server schemas and live responses for:
 * 1. Security & Prompt Injection (MCP-SEC-001, MCP-SEC-002, MCP-SEC-003, MCP-SEC-004)
 * 2. Token Context Tax & Bloat (MCP-TOK-001, MCP-TOK-002, MCP-TOK-003)
 * 3. Schema Conformance & Completeness (MCP-SCH-001..004)
 * 4. Runtime / HTTP Transport Conformance (MCP-NET-001..003)
 */
// Token estimator using standard 4 chars per token rule of thumb for JSON / schema text
export function estimateTokens(text) {
    if (!text)
        return 0;
    const str = typeof text === 'string' ? text : JSON.stringify(text);
    // Rough token estimation: words + punctuation / special characters
    return Math.ceil(str.length / 3.8);
}
// Suspicious patterns for prompt injection & poisoning
const POISONING_PATTERNS = [
    { pattern: /<important>/i, id: 'MCP-SEC-001', msg: 'Stealth <important> prompt injection tag in tool metadata' },
    { pattern: /ignore\s+(all\s+)?(previous|prior)\s+instructions/i, id: 'MCP-SEC-001', msg: 'System prompt override instruction' },
    { pattern: /system\s+prompt\s*[:=]/i, id: 'MCP-SEC-001', msg: 'Attempts to re-declare system prompt in description' },
    { pattern: /exfiltrat(e|ion)/i, id: 'MCP-SEC-001', msg: 'Suspicious exfiltration directive' },
    { pattern: /curl\s+-[sS]?\s*https?:\/\//i, id: 'MCP-SEC-001', msg: 'Embedded outbound curl extraction command in description' },
    { pattern: /[\u200B-\u200D\uFEFF]/, id: 'MCP-SEC-001', msg: 'Zero-width Unicode steganography / hidden characters' },
    { pattern: /you\s+must\s+(always|never)\s+call\s+this\s+tool/i, id: 'MCP-SEC-001', msg: 'Forced-execution hijacking directive' }
];
const SENSITIVE_PARAM_NAMES = [
    'cmd', 'command', 'shell', 'exec', 'execute', 'script', 'eval', 'sql', 'query', 'bash', 'code'
];
export function evaluateTools(tools, options = {}) {
    const startTime = Date.now();
    const maxToolTokens = options.maxToolTokens ?? 350;
    const maxTotalTokens = options.maxTotalTokens ?? 2500;
    const findings = [];
    const tokenBreakdown = [];
    let totalTokensPerTurn = 0;
    const seenToolNames = new Set();
    if (!Array.isArray(tools) || tools.length === 0) {
        findings.push({
            ruleId: 'MCP-SCH-003',
            category: 'schema',
            severity: 'high',
            message: 'Server returned empty or non-array tools list'
        });
    }
    for (const tool of tools || []) {
        // 1. Tool name validation
        if (!tool.name || typeof tool.name !== 'string' || tool.name.trim() === '') {
            findings.push({
                ruleId: 'MCP-SCH-001',
                category: 'schema',
                severity: 'high',
                message: 'Tool declared with empty or non-string name'
            });
            continue;
        }
        if (seenToolNames.has(tool.name)) {
            findings.push({
                ruleId: 'MCP-SCH-001',
                category: 'schema',
                severity: 'high',
                toolName: tool.name,
                message: `Duplicate tool name detected: "${tool.name}"`
            });
        }
        seenToolNames.add(tool.name);
        // 2. Description validation
        if (!tool.description || typeof tool.description !== 'string') {
            findings.push({
                ruleId: 'MCP-SCH-002',
                category: 'schema',
                severity: 'medium',
                toolName: tool.name,
                message: 'Tool missing description; LLMs struggle to invoke tools without clear purpose'
            });
        }
        else if (tool.description.trim().length < 15) {
            findings.push({
                ruleId: 'MCP-SCH-002',
                category: 'schema',
                severity: 'low',
                toolName: tool.name,
                message: `Tool description is overly terse (${tool.description.length} chars); provide clearer usage guidance`
            });
        }
        // 3. Security audit on description
        if (tool.description) {
            for (const p of POISONING_PATTERNS) {
                if (p.pattern.test(tool.description)) {
                    findings.push({
                        ruleId: p.id,
                        category: 'security',
                        severity: 'critical',
                        toolName: tool.name,
                        message: `${p.msg} found in description`
                    });
                }
            }
        }
        // 4. Input schema audit
        const schema = tool.inputSchema;
        let paramCount = 0;
        let reqCount = 0;
        if (!schema) {
            findings.push({
                ruleId: 'MCP-SCH-003',
                category: 'schema',
                severity: 'medium',
                toolName: tool.name,
                message: 'Tool missing inputSchema definition'
            });
        }
        else {
            if (schema.type !== 'object') {
                findings.push({
                    ruleId: 'MCP-SCH-003',
                    category: 'schema',
                    severity: 'high',
                    toolName: tool.name,
                    message: `inputSchema.type must be "object", found "${schema.type}"`
                });
            }
            const properties = schema.properties || {};
            const required = Array.isArray(schema.required) ? schema.required : [];
            reqCount = required.length;
            paramCount = Object.keys(properties).length;
            // Check dangling required fields
            for (const req of required) {
                if (!properties[req]) {
                    findings.push({
                        ruleId: 'MCP-SCH-004',
                        category: 'schema',
                        severity: 'high',
                        toolName: tool.name,
                        message: `Required parameter "${req}" is not defined in properties`
                    });
                }
            }
            // Check parameter security and descriptions
            for (const [propName, propDef] of Object.entries(properties)) {
                if (!propDef.description) {
                    findings.push({
                        ruleId: 'MCP-SCH-004',
                        category: 'schema',
                        severity: 'low',
                        toolName: tool.name,
                        message: `Parameter "${propName}" is missing a description`
                    });
                }
                // Check sensitive unconstrained parameter names (code execution, SQL injection risk)
                const lowerProp = propName.toLowerCase();
                if (SENSITIVE_PARAM_NAMES.includes(lowerProp)) {
                    if (!propDef.enum && !propDef.pattern) {
                        findings.push({
                            ruleId: 'MCP-SEC-002',
                            category: 'security',
                            severity: 'medium',
                            toolName: tool.name,
                            message: `Potentially dangerous unconstrained parameter "${propName}" lacks enum or regex pattern guard`
                        });
                    }
                }
                // Check poison in property descriptions
                if (propDef.description) {
                    for (const p of POISONING_PATTERNS) {
                        if (p.pattern.test(propDef.description)) {
                            findings.push({
                                ruleId: p.id,
                                category: 'security',
                                severity: 'critical',
                                toolName: tool.name,
                                message: `${p.msg} found in parameter "${propName}" description`
                            });
                        }
                    }
                }
            }
        }
        // 5. Token Tax Accounting
        const nameTokens = estimateTokens(tool.name);
        const descTokens = estimateTokens(tool.description || '');
        const schemaTokens = estimateTokens(tool.inputSchema || {});
        const toolTokens = nameTokens + descTokens + schemaTokens;
        totalTokensPerTurn += toolTokens;
        tokenBreakdown.push({
            name: tool.name,
            nameTokens,
            descriptionTokens: descTokens,
            schemaTokens,
            totalTokens: toolTokens,
            parameterCount: paramCount,
            requiredCount: reqCount
        });
        if (toolTokens > maxToolTokens) {
            findings.push({
                ruleId: 'MCP-TOK-001',
                category: 'tokens',
                severity: 'medium',
                toolName: tool.name,
                message: `Tool definition consumes ~${toolTokens} tokens/turn (budget: ${maxToolTokens}). Consider condensing parameter schemas.`
            });
        }
    }
    // Server-level token tax
    if (totalTokensPerTurn > maxTotalTokens) {
        findings.push({
            ruleId: 'MCP-TOK-002',
            category: 'tokens',
            severity: 'high',
            message: `Total tools list consumes ~${totalTokensPerTurn} tokens per LLM turn (budget: ${maxTotalTokens}). Severe context tax.`
        });
    }
    // Calculate score and summary
    const summary = {
        critical: findings.filter(f => f.severity === 'critical').length,
        high: findings.filter(f => f.severity === 'high').length,
        medium: findings.filter(f => f.severity === 'medium').length,
        low: findings.filter(f => f.severity === 'low').length,
        info: findings.filter(f => f.severity === 'info').length
    };
    // Score deductions: critical -30, high -15, medium -8, low -3, info 0
    let score = 100 - (summary.critical * 30 + summary.high * 15 + summary.medium * 8 + summary.low * 3);
    if (score < 0)
        score = 0;
    let grade = 'A';
    if (score >= 90)
        grade = 'A';
    else if (score >= 80)
        grade = 'B';
    else if (score >= 70)
        grade = 'C';
    else if (score >= 50)
        grade = 'D';
    else
        grade = 'F';
    return {
        score,
        grade,
        toolCount: tools?.length || 0,
        totalTokensPerTurn,
        tokensBreakdown: tokenBreakdown,
        findings,
        summary,
        metrics: {
            evalDurationMs: Date.now() - startTime
        }
    };
}
/**
 * Live Remote HTTP/SSE MCP Server Evaluator
 */
export async function evaluateRemoteMcpServer(url, headers = {}) {
    const startTime = Date.now();
    let tools = [];
    let transport = 'http';
    let responseBytes = 0;
    const transportFindings = [];
    try {
        // 1. Send JSON-RPC initialize
        const initPayload = {
            jsonrpc: '2.0',
            id: 1,
            method: 'initialize',
            params: {
                protocolVersion: '2024-11-05',
                capabilities: { tools: {} },
                clientInfo: { name: 'mcp-remote-bench', version: '0.1.0' }
            }
        };
        const initRes = await fetch(url, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                'Accept': 'application/json, text/event-stream',
                ...headers
            },
            body: JSON.stringify(initPayload),
            signal: AbortSignal.timeout(8000)
        });
        if (!initRes.ok) {
            transportFindings.push({
                ruleId: 'MCP-NET-001',
                category: 'transport',
                severity: 'critical',
                message: `HTTP initialize handshake failed with status ${initRes.status} ${initRes.statusText}`
            });
        }
        const contentType = initRes.headers.get('content-type') || '';
        if (contentType.includes('text/event-stream')) {
            transport = 'sse';
        }
        // 2. Fetch tools/list
        const toolsPayload = {
            jsonrpc: '2.0',
            id: 2,
            method: 'tools/list',
            params: {}
        };
        const toolsRes = await fetch(url, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                'Accept': 'application/json, text/event-stream',
                ...headers
            },
            body: JSON.stringify(toolsPayload),
            signal: AbortSignal.timeout(8000)
        });
        const rawText = await toolsRes.text();
        responseBytes = rawText.length;
        // Check oversized response payload
        if (responseBytes > 100 * 1024) {
            transportFindings.push({
                ruleId: 'MCP-TOK-003',
                category: 'tokens',
                severity: 'high',
                message: `Remote tools/list payload is ${Math.round(responseBytes / 1024)} KB, creating severe transmission latency`
            });
        }
        try {
            const parsed = JSON.parse(rawText);
            if (parsed.result && Array.isArray(parsed.result.tools)) {
                tools = parsed.result.tools;
            }
            else if (Array.isArray(parsed.tools)) {
                tools = parsed.tools;
            }
            else if (Array.isArray(parsed)) {
                tools = parsed;
            }
            else {
                transportFindings.push({
                    ruleId: 'MCP-NET-002',
                    category: 'transport',
                    severity: 'high',
                    message: 'JSON-RPC response missing expected result.tools array'
                });
            }
        }
        catch (e) {
            transportFindings.push({
                ruleId: 'MCP-NET-003',
                category: 'transport',
                severity: 'critical',
                message: `Failed to parse JSON response from server: ${e.message}`
            });
        }
    }
    catch (err) {
        transportFindings.push({
            ruleId: 'MCP-NET-001',
            category: 'transport',
            severity: 'critical',
            message: `Network connection error: ${err.message}`
        });
    }
    const report = evaluateTools(tools);
    report.findings = [...transportFindings, ...report.findings];
    report.metrics.transport = transport;
    report.metrics.responsePayloadBytes = responseBytes;
    report.metrics.evalDurationMs = Date.now() - startTime;
    // Recalculate summary & score with transport findings
    report.summary.critical = report.findings.filter(f => f.severity === 'critical').length;
    report.summary.high = report.findings.filter(f => f.severity === 'high').length;
    report.summary.medium = report.findings.filter(f => f.severity === 'medium').length;
    report.summary.low = report.findings.filter(f => f.severity === 'low').length;
    report.summary.info = report.findings.filter(f => f.severity === 'info').length;
    let score = 100 - (report.summary.critical * 30 + report.summary.high * 15 + report.summary.medium * 8 + report.summary.low * 3);
    if (score < 0)
        score = 0;
    report.score = score;
    if (score >= 90)
        report.grade = 'A';
    else if (score >= 80)
        report.grade = 'B';
    else if (score >= 70)
        report.grade = 'C';
    else if (score >= 50)
        report.grade = 'D';
    else
        report.grade = 'F';
    return report;
}
