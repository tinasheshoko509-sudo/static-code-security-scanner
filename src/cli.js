#!/usr/bin/env node
/**
 * codecheck CLI.
 *
 *   node src/cli.js <folder> [--json]
 *
 * Prints findings worst-first. Exits 1 when any critical or high finding is
 * present, so it can gate a CI pipeline.
 */
import { scanPath } from './scan.js';

const args = process.argv.slice(2);
const target = args.find((a) => !a.startsWith('--'));
if (!target) {
  console.error('usage: codecheck <folder> [--json]');
  process.exit(2);
}

const result = scanPath(target);

if (args.includes('--json')) {
  console.log(JSON.stringify(result, null, 2));
} else {
  const counts = result.findings.reduce((c, f) => ((c[f.severity] = (c[f.severity] || 0) + 1), c), {});
  console.log(`codecheck — ${result.filesScanned} files scanned, ${result.findings.length} finding(s)`);
  console.log(['critical', 'high', 'medium', 'low'].map((s) => `${s}: ${counts[s] || 0}`).join('  ') + '\n');
  for (const f of result.findings) {
    console.log(`  ${f.severity.toUpperCase().padEnd(8)}  ${f.file}:${f.line}  ${f.title}`);
    console.log(`            ${f.cwe} · ${f.owasp}`);
    console.log(`            ${f.code}\n`);
  }
}

process.exit(result.findings.some((f) => f.severity === 'critical' || f.severity === 'high') ? 1 : 0);
