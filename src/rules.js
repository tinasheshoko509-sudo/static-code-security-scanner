/**
 * Rule set for codecheck.
 *
 * Each rule looks at one line of JavaScript at a time. Rules that need to know
 * whether a value came from the user (`needsTaint: true`) only fire when the
 * line also mentions user input: either `req.body` / `req.query` / `req.params`
 * / `req.headers` / `req.cookies` directly, or a variable that was earlier
 * assigned from one of those in the same file (see `scan.js`).
 *
 * This keeps false alarms down: `eval("2 + 2")` is ugly but not exploitable;
 * `eval(req.body.preTax)` is remote code execution.
 */

export const RULES = [
  {
    id: 'code-injection',
    title: 'User input passed to eval / Function',
    severity: 'critical',
    cwe: 'CWE-95',
    owasp: 'A03:2021 Injection',
    pattern: /\b(eval|Function|setTimeout|setInterval)\s*\(/,
    needsTaint: true,
    fix: 'Never evaluate user input as code. Parse numbers with Number() / parseInt() and validate the result.',
  },
  {
    id: 'nosql-injection',
    title: 'User-controlled value inside a MongoDB $where clause',
    severity: 'critical',
    cwe: 'CWE-943',
    owasp: 'A03:2021 Injection',
    pattern: /\$where\s*:\s*[`'"].*(\$\{|['"]\s*\+)/,
    needsTaint: false,
    fix: 'Drop $where (it runs JavaScript on the database). Use normal query operators such as { userId: id, stocks: { $gt: n } } with typed values.',
  },
  {
    id: 'sql-injection',
    title: 'SQL query built by string concatenation or template literal',
    severity: 'critical',
    cwe: 'CWE-89',
    owasp: 'A03:2021 Injection',
    pattern: /\.(query|execute|raw)\s*\(\s*(`[^`]*\$\{|['"][^'"]*\b(SELECT|INSERT|UPDATE|DELETE)\b[^'"]*['"]\s*\+)/i,
    needsTaint: false,
    fix: 'Use parameterised queries (placeholders such as ? or $1) and pass values separately.',
  },
  {
    id: 'command-injection',
    title: 'User input reaches a shell command',
    severity: 'critical',
    cwe: 'CWE-78',
    owasp: 'A03:2021 Injection',
    pattern: /\b(exec|execSync|spawn|spawnSync)\s*\(/,
    needsTaint: true,
    fix: 'Use execFile/spawn with a fixed program and an argument array, never a shell string built from input.',
  },
  {
    id: 'ssrf',
    title: 'Server fetches a URL the user controls (SSRF)',
    severity: 'high',
    cwe: 'CWE-918',
    owasp: 'A10:2021 Server-Side Request Forgery',
    pattern: /\b(needle\.(get|post|request)|axios(\.(get|post|request))?|fetch|http\.get|https\.get|request(\.get)?)\s*\(/,
    needsTaint: true,
    fix: 'Do not let the caller choose the host. Keep a fixed base URL and allow-list the parts the user may supply.',
  },
  {
    id: 'open-redirect',
    title: 'Redirect target taken from user input',
    severity: 'medium',
    cwe: 'CWE-601',
    owasp: 'A01:2021 Broken Access Control',
    pattern: /\bres\.redirect\s*\(/,
    needsTaint: true,
    fix: 'Redirect only to relative paths or to an allow-list of known destinations.',
  },
  {
    id: 'hardcoded-secret',
    title: 'Secret written directly into the source code',
    severity: 'high',
    cwe: 'CWE-798',
    owasp: 'A07:2021 Identification and Authentication Failures',
    pattern: /\b\w*(secret|password|passwd|api[_-]?key|token|private[_-]?key)\w*\s*[:=]\s*['"`][^'"`\s]{8,}['"`]/i,
    needsTaint: false,
    fix: 'Load secrets from environment variables or a secret manager, and rotate any value that was committed.',
  },
  {
    id: 'weak-crypto',
    title: 'Weak hashing or cipher algorithm',
    severity: 'medium',
    cwe: 'CWE-327',
    owasp: 'A02:2021 Cryptographic Failures',
    pattern: /createHash\s*\(\s*['"](md5|sha1)['"]|createCipher\s*\(/i,
    needsTaint: false,
    fix: 'Hash passwords with bcrypt, scrypt or argon2; use SHA-256+ for integrity and createCipheriv with AES-GCM for encryption.',
  },
  {
    id: 'xss-autoescape-off',
    title: 'Template auto-escaping switched off',
    severity: 'high',
    cwe: 'CWE-79',
    owasp: 'A03:2021 Injection',
    pattern: /autoescape\s*:\s*false/,
    needsTaint: false,
    fix: 'Keep auto-escaping on and mark only trusted, pre-sanitised values as safe.',
  },
];

/** Direct references to request data. */
export const SOURCE = /\breq\.(body|query|params|headers|cookies)\b/;
