/**
 * mcp-remote-bench core evaluator
 * Evaluates MCP server schemas and live responses for:
 * 1. Security & Prompt Injection (MCP-SEC-001, MCP-SEC-002, MCP-SEC-003, MCP-SEC-004)
 * 2. Token Context Tax & Bloat (MCP-TOK-001, MCP-TOK-002, MCP-TOK-003)
 * 3. Schema Conformance & Completeness (MCP-SCH-001..004)
 * 4. Runtime / HTTP Transport Conformance (MCP-NET-001..003)
 */
export interface ToolProperty {
    type?: string;
    description?: string;
    enum?: string[];
    pattern?: string;
    items?: any;
    [key: string]: any;
}
export interface ToolInputSchema {
    type: string;
    properties?: Record<string, ToolProperty>;
    required?: string[];
    [key: string]: any;
}
export interface McpTool {
    name: string;
    description?: string;
    inputSchema?: ToolInputSchema;
    [key: string]: any;
}
export interface Finding {
    ruleId: string;
    category: 'security' | 'tokens' | 'schema' | 'transport';
    severity: 'critical' | 'high' | 'medium' | 'low' | 'info';
    toolName?: string;
    message: string;
    details?: any;
}
export interface ToolTokenStats {
    name: string;
    nameTokens: number;
    descriptionTokens: number;
    schemaTokens: number;
    totalTokens: number;
    parameterCount: number;
    requiredCount: number;
}
export interface BenchReport {
    score: number;
    grade: 'A' | 'B' | 'C' | 'D' | 'F';
    toolCount: number;
    totalTokensPerTurn: number;
    tokensBreakdown: ToolTokenStats[];
    findings: Finding[];
    summary: {
        critical: number;
        high: number;
        medium: number;
        low: number;
        info: number;
    };
    metrics: {
        evalDurationMs: number;
        transport?: 'http' | 'sse' | 'json';
        responsePayloadBytes?: number;
    };
}
export declare function estimateTokens(text: string | object): number;
export declare function evaluateTools(tools: McpTool[], options?: {
    maxToolTokens?: number;
    maxTotalTokens?: number;
}): BenchReport;
/**
 * Live Remote HTTP/SSE MCP Server Evaluator
 */
export declare function evaluateRemoteMcpServer(url: string, headers?: Record<string, string>): Promise<BenchReport>;
