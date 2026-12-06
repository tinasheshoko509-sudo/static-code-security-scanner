# Security & authorized use

`codecheck` only **reads** source files. It never runs the code it scans, never
installs its dependencies, and sends nothing over the network.

**Only scan code you own or are authorized to review.** The demo target is
[OWASP NodeGoat](https://github.com/OWASP/NodeGoat), an intentionally
vulnerable application built for security training.

Guidance:

- Treat any report this tool produces as sensitive. It lists weaknesses that
  may not be fixed yet, with their exact file and line.
- A secret found by the `hardcoded-secret` rule should be treated as leaked:
  rotate it, don't just delete the line (it stays in git history).
- A clean result does not mean the code is secure. See "Limits" in the README.

## Reporting a vulnerability in this tool

If you find a security issue in `codecheck` itself, please open an issue
describing the problem without including sensitive details, and I will follow up.
