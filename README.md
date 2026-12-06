# codecheck — a static code security scanner, and how to benchmark one

Most security holes are visible in the source code long before anyone attacks
the running app: a form field passed to `eval`, a database query glued together
from user input, a secret committed to the repository. **Static application
security testing (SAST)** finds them by reading the code without running it.

### In plain words

Think of it like a building inspector who checks the blueprints instead of
waiting for a break-in. The inspector looks for doors that open from the
outside with no lock: places where anything a visitor types into a website
goes straight into something powerful, such as the database, the server's
command line, or a piece of code the server runs. The inspector also looks for
keys taped under the doormat, meaning passwords and secret keys written
directly into the code.

`codecheck` is that inspector for Node.js apps. Point it at a folder and it
lists each unlocked door with:

- **where it is**: the exact file and line;
- **how bad it is**: critical, high or medium;
- **what kind of weakness it is**: its industry-standard name (CWE and
  OWASP Top 10);
- **how to fix it**.

The second half of this repository answers a harder question: *how do you
know whether an inspector is any good?* An inspector who reports 500 problems
is not necessarily better than one who reports 20. What matters is how many of
the *real* problems they found, and how many false alarms they raised. The
benchmark section explains how that was measured fairly.

### What is in this repository

This repository has two parts:

1. **`codecheck`**: a small, dependency-free SAST scanner for Node.js that you
   can read in a few minutes and run in seconds.
2. **A benchmark method**: how to measure honestly whether a code scanner
   finds the holes that are really there. The method was used to benchmark the
   larger platform this work comes from against Semgrep.

![Code scanning findings for OWASP NodeGoat](screenshots/sast-findings-nodegoat.png)

> Above: the full security platform I built, scanning the public, intentionally
> vulnerable OWASP NodeGoat app. `codecheck` is a small, standalone
> re-implementation of the core idea, not the platform itself.

---

## Quick start

```bash
# 1. Get an intentionally vulnerable target (safe, public)
git clone https://github.com/OWASP/NodeGoat.git

# 2. Scan it
node src/cli.js NodeGoat
```

Output (abridged):

```
codecheck — 27 files scanned, 11 finding(s)
critical: 5  high: 5  medium: 1  low: 0

  CRITICAL  app/data/allocations-dao.js:78  User-controlled value inside a MongoDB $where clause
            CWE-943 · A03:2021 Injection
            $where: `this.userId == ${parsedUserId} && this.stocks > '${threshold}'`

  CRITICAL  app/routes/contributions.js:32  User input passed to eval / Function
            CWE-95 · A03:2021 Injection
            const preTax = eval(req.body.preTax);

  HIGH      app/routes/research.js:16  Server fetches a URL the user controls (SSRF)
            CWE-918 · A10:2021 Server-Side Request Forgery
            return needle.get(url, (error, newResponse, body) => {

  HIGH      server.js:137  Template auto-escaping switched off
            CWE-79 · A03:2021 Injection
            autoescape: false

  MEDIUM    app/routes/index.js:72  Redirect target taken from user input
            CWE-601 · A01:2021 Broken Access Control
            return res.redirect(req.query.url);
```

Each of the 11 findings is one of the holes NodeGoat was built to contain. The full
machine-readable report is in [`demo/nodegoat-report.json`](demo/nodegoat-report.json):

```bash
node src/cli.js NodeGoat --json
```

The process exits non-zero when any critical or high finding is present, so it
can gate a CI pipeline. Run the unit tests with `npm test`.

---

## What it checks

| Rule | CWE | OWASP Top 10 | Needs user input on the line? |
|---|---|---|---|
| Code injection (`eval`, `Function`, string timers) | CWE-95 | A03 Injection | yes |
| NoSQL injection (MongoDB `$where` built from a string) | CWE-943 | A03 Injection | no |
| SQL injection (query built by concatenation / template) | CWE-89 | A03 Injection | no |
| Command injection (`exec`, `spawn`) | CWE-78 | A03 Injection | yes |
| Server-side request forgery | CWE-918 | A10 SSRF | yes |
| Open redirect | CWE-601 | A01 Broken Access Control | yes |
| Hardcoded secret | CWE-798 | A07 Auth Failures | no |
| Weak hashing / cipher (`md5`, `sha1`, `createCipher`) | CWE-327 | A02 Cryptographic Failures | no |
| Template auto-escaping disabled (XSS) | CWE-79 | A03 Injection | no |

### How it decides something is dangerous

A dangerous call is only a vulnerability when an attacker controls what goes
into it. `eval("2 + 2")` is poor style. `eval(req.body.preTax)` lets anyone run
code on the server.

So `codecheck` does light **taint tracking** inside each file:

1. Any line that reads `req.body`, `req.query`, `req.params`, `req.headers` or
   `req.cookies` is tainted.
2. A variable assigned on a tainted line becomes tainted for the rest of the
   file, so `const url = req.query.url + symbol` taints `url`.
3. Rules marked "needs user input" only fire on tainted lines.

### Limits (stated honestly)

- Taint is followed within one file only, not across files or function calls.
- It reads JavaScript / TypeScript line by line, so a call split across lines
  can be missed.
- It cannot find logic holes such as a route with no ownership check. Those
  need an understanding of the app's routes and data model, which the full
  platform has and this lite version does not.

---

## Screenshots: the full platform

From the full security platform I built, scoped to the public OWASP NodeGoat
target.

| | |
|---|---|
| **Code Scanning**: connect a codebase and scan it | ![code scanning](screenshots/code-scanning-nodegoat.png) |
| **Findings**: every result graded by severity and grouped by type | ![findings](screenshots/sast-findings-nodegoat.png) |

The platform generates a full **SAST report** from each scan, with document
control, executive summary, methodology, test coverage and every finding with
its location and fix:

![SAST report](screenshots/sast-report-nodegoat.png)

---

## Benchmarking

The platform's code scanning was benchmarked against
[Semgrep](https://semgrep.dev/), a widely used open-source SAST tool. Both ran
on the same intentionally vulnerable public apps (NodeGoat, OWASP Juice Shop,
PyGoat and others). Each tool was scored against an answer sheet of the real
holes in each app, written independently. Detailed figures are kept out of
this public repository.

### Why an answer sheet

Counting findings says nothing. A scanner that reports 500 issues may have
found 3 real ones, and one that reports 20 may have found all of them. The only
fair yardstick is a fixed list of the holes that really exist, written before
any tool runs. Every tool is then scored against that same list.

### How the answer sheets were built

**Rules**

- The sheet is written and frozen **before** any scanner runs on the app.
- Nothing on the sheet comes from any scanner's output, so no tool is scored
  against its own results.
- A hole goes on the sheet only after it has been traced in the code, from
  where the user's input enters to the dangerous line, and shown to be
  reachable.
- Every entry records its file and line, its weakness class (CWE) and its
  OWASP Top 10 category.
- The sheet also lists things a tool **must stay quiet on**, such as safe code
  that only looks dangerous, test files and example code. These catch false
  alarms. Excluded items are listed too, each with a reason.
- Each tool runs once against the frozen sheet, on the same version of the code,
  with no tool changes in between.

**Sources: all five, every app**

1. **Published findings**: the app author's official list of the
   vulnerabilities built into it.
2. **Reading the code**: every place outside input enters (routes, forms,
   uploads, headers) followed to where it is used (queries, commands, file
   paths, templates, outgoing requests, redirects). Also secrets, cryptography,
   session and cookie settings, sign-in and ownership checks.
3. **Known vulnerabilities in dependencies**: library versions checked against
   published CVEs.
4. **OWASP reference lists**: the OWASP Top 10 and the CWE Top 25, walked item
   by item, asking "does this app have one?"
5. **Confirmation by hand**: every candidate from sources 1–4 is traced end to
   end and marked confirmed, real-but-not-reachable, or false (dropped, with
   the reason).

### How a tool is scored

- **Hit**: the tool reports the hole in the right place (same file and code
  path) with the right kind of weakness.
- **Miss**: a hole on the sheet that the tool did not report.
- **False alarm**: the tool flags something on the must-stay-quiet list, or
  something that a manual check shows is not exploitable.
- Holes are also grouped by **class** (injection, secrets, access control, and
  so on), so the results show *which kinds* of hole a tool can and cannot see,
  not only how many.
- Every miss is recorded with its reason, such as "input crosses two files" or
  "logic hole, no dangerous call". These reasons became the list of things to
  improve next.

---

## Tools

- **Node.js** (≥20): runtime for `codecheck`; zero third-party dependencies
  (uses only `node:fs`, `node:path` and the built-in test runner).
- **OWASP NodeGoat**: the intentionally vulnerable application used as the demo target.
- **Semgrep**: the open-source SAST scanner used as the benchmark baseline.
- **SentinelShield** *(custom-built, my own security platform)*: where the
  screenshots come from. This repository ships a small standalone
  re-implementation of its code-scanning idea, not the platform itself.

---

## Safety

Read [`SECURITY.md`](SECURITY.md). `codecheck` only reads files and never runs
the code it scans. Scan only code you own or are authorised to review.

---

## Why this repository exists

It demonstrates two things: how a static scanner tells a dangerous line from a
harmless one, and how to measure a scanner honestly against ground truth
instead of counting how many alerts it produces. The whole engine fits in two
files: [`src/rules.js`](src/rules.js) and [`src/scan.js`](src/scan.js).
