import { evaluateTools, evaluateRemoteMcpServer } from './evaluator.js';
export function formatTerminalReport(report, targetName = 'MCP Target') {
    const lines = [];
    lines.push(`================================================================`);
    lines.push(`  mcp-remote-bench Report — ${targetName}`);
    lines.push(`  Score: ${report.score}/100 (Grade ${report.grade}) | Tools: ${report.toolCount}`);
    lines.push(`  Context Tax: ~${report.totalTokensPerTurn} tokens/turn | Eval: ${report.metrics.evalDurationMs}ms`);
    if (report.metrics.transport) {
        lines.push(`  Transport: ${report.metrics.transport.toUpperCase()} | Payload: ${report.metrics.responsePayloadBytes || 0} bytes`);
    }
    lines.push(`  Findings: ${report.findings.length} (critical: ${report.summary.critical}, high: ${report.summary.high}, medium: ${report.summary.medium}, low: ${report.summary.low})`);
    lines.push(`================================================================`);
    if (report.tokensBreakdown.length > 0) {
        lines.push(`\nTool Token Consumption Breakdown:`);
        for (const t of report.tokensBreakdown) {
            lines.push(`  - ${t.name}: ~${t.totalTokens} tokens (schema: ~${t.schemaTokens}, desc: ~${t.descriptionTokens}) | params: ${t.parameterCount}`);
        }
    }
    if (report.findings.length > 0) {
        lines.push(`\nAudit Findings:`);
        for (const f of report.findings) {
            const prefix = f.toolName ? `[${f.toolName}] ` : '';
            lines.push(`  • [${f.severity.toUpperCase()}] [${f.ruleId}] ${prefix}${f.message}`);
        }
    }
    else {
        lines.push(`\n✓ Zero findings! All security, schema, and token budget checks passed cleanly.`);
    }
    lines.push(`================================================================\n`);
    return lines.join('\n');
}
export async function runCli() {
    const args = process.argv.slice(2);
    if (args.length === 0 || args.includes('-h') || args.includes('--help')) {
        console.log(`
Usage:
  mcp-remote-bench <url-or-file> [options]

Examples:
  mcp-remote-bench https://remote-mcp.company.com/mcp
  mcp-remote-bench ./tools.json
  mcp-remote-bench --json ./tools.json

Options:
  --json             Output raw JSON report
  --fail-on <level>  Exit with code 1 if findings >= level (critical, high, medium, low)
  --max-tokens <n>   Max server tokens per turn (default: 2500)
  --help, -h         Show help
`);
        process.exit(0);
    }
    const isJson = args.includes('--json');
    const target = args.find((a) => !a.startsWith('--'));
    if (!target) {
        console.error('Error: missing target URL or file path');
        process.exit(1);
    }
    try {
        let report;
        if (target.startsWith('http://') || target.startsWith('https://')) {
            report = await evaluateRemoteMcpServer(target);
        }
        else {
            const fs = await import('fs');
            const content = fs.readFileSync(target, 'utf-8');
            const parsed = JSON.parse(content);
            const tools = Array.isArray(parsed) ? parsed : (parsed.tools || (parsed.result && parsed.result.tools) || []);
            report = evaluateTools(tools);
        }
        if (isJson) {
            console.log(JSON.stringify(report, null, 2));
        }
        else {
            console.log(formatTerminalReport(report, target));
        }
        const failOnIdx = args.indexOf('--fail-on');
        if (failOnIdx !== -1 && args[failOnIdx + 1]) {
            const level = args[failOnIdx + 1].toLowerCase();
            let shouldFail = false;
            if (level === 'critical' && report.summary.critical > 0)
                shouldFail = true;
            if (level === 'high' && (report.summary.critical > 0 || report.summary.high > 0))
                shouldFail = true;
            if (level === 'medium' && (report.summary.critical > 0 || report.summary.high > 0 || report.summary.medium > 0))
                shouldFail = true;
            if (level === 'low' && (report.summary.critical > 0 || report.summary.high > 0 || report.summary.medium > 0 || report.summary.low > 0))
                shouldFail = true;
            if (shouldFail) {
                process.exit(1);
            }
        }
    }
    catch (err) {
        console.error(`Benchmark failed: ${err.message}`);
        process.exit(1);
    }
}
