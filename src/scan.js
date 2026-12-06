/**
 * codecheck scanning engine.
 *
 * Walks a folder, reads every .js / .mjs / .cjs / .ts file, and runs each rule
 * from rules.js against each line. Zero dependencies: only node:fs and node:path.
 *
 * Taint tracking is deliberately simple and per-file:
 *   1. Any line containing req.body / req.query / ... is "tainted".
 *   2. A variable assigned on such a line (const x = req.query.url + ...)
 *      becomes a tainted name for the rest of the file, and so does any
 *      variable assigned from an already-tainted name.
 *   3. A line mentioning a tainted name is tainted too.
 * It does not follow values across files or functions; see docs for limits.
 */
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join, relative, extname } from 'node:path';
import { RULES, SOURCE } from './rules.js';

const EXTENSIONS = new Set(['.js', '.mjs', '.cjs', '.ts']);
const SKIP_DIRS = new Set(['node_modules', '.git', 'dist', 'build', 'coverage', 'vendor', 'test', 'tests', '__tests__', 'cypress']);
const ASSIGN = /\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=/;
const SEVERITY_ORDER = { critical: 0, high: 1, medium: 2, low: 3 };

export function listFiles(root) {
  const out = [];
  (function walk(dir) {
    for (const name of readdirSync(dir)) {
      const full = join(dir, name);
      const st = statSync(full);
      if (st.isDirectory()) {
        if (!SKIP_DIRS.has(name) && !name.startsWith('.')) walk(full);
      } else if (EXTENSIONS.has(extname(name)) && !name.endsWith('.min.js')) {
        out.push(full);
      }
    }
  })(root);
  return out;
}

const isComment = (line) => /^\s*(\/\/|\*|\/\*)/.test(line);

export function scanSource(source, file = '<input>') {
  const findings = [];
  const tainted = new Set();
  const lines = source.split(/\r?\n/);

  lines.forEach((line, i) => {
    if (isComment(line)) return;

    const mentionsTainted = [...tainted].some((v) => new RegExp(`\\b${v.replace(/\$/g, '\\$')}\\b`).test(line));
    const lineTainted = SOURCE.test(line) || mentionsTainted;

    const assigned = line.match(ASSIGN);
    if (assigned && lineTainted) tainted.add(assigned[1]);

    for (const rule of RULES) {
      if (!rule.pattern.test(line)) continue;
      if (rule.needsTaint && !lineTainted) continue;
      findings.push({
        rule: rule.id,
        title: rule.title,
        severity: rule.severity,
        cwe: rule.cwe,
        owasp: rule.owasp,
        file,
        line: i + 1,
        code: line.trim().slice(0, 160),
        fix: rule.fix,
      });
    }
  });
  return findings;
}

export function scanPath(root) {
  const files = listFiles(root);
  const findings = files.flatMap((f) => scanSource(readFileSync(f, 'utf8'), relative(root, f).replace(/\\/g, '/')));
  findings.sort((a, b) => SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity] || a.file.localeCompare(b.file) || a.line - b.line);
  return { root, filesScanned: files.length, findings };
}
