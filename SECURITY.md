# Security Policy

Bulwark is a defensive tool. We hold it to the standard it asks of others.

## Reporting a vulnerability

If you find a security issue in Bulwark itself — a way to make the scanner miss a
malicious package (an evasion / false negative), a way to make it execute scanned
code, or any other flaw — please report it privately:

- Open a [GitHub security advisory](https://github.com/overseek944/bulwark/security/advisories/new) (preferred), or
- Open a regular issue **without** a working exploit if it's low-risk.

Please do **not** attach functional malware. A description, the evasion technique,
and an *inert* proof-of-concept (reserved test endpoints / `.invalid`, the same
standard as our benchmark corpus) are enough for us to reproduce.

We aim to acknowledge reports within a few days.

## Supported versions

Pre-1.0: only the latest `main` is supported. Pin to a commit SHA if you depend on it.

## Our own supply-chain posture

- **Zero runtime dependencies.** A tool that guards your supply chain must not widen it.
- **The scanner never executes scanned code** — it only reads files statically.
- **CI runs with `contents: read` only**, and all benchmark fixtures are inert.
