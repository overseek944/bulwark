# 🛡️ Bulwark

[![CI](https://github.com/overseek944/bulwark/actions/workflows/ci.yml/badge.svg)](https://github.com/overseek944/bulwark/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
![Runtime dependencies: 0](https://img.shields.io/badge/runtime%20deps-0-brightgreen)
![Node](https://img.shields.io/badge/node-%E2%89%A518-339933)

**A dependency supply-chain shield for npm.** Quarantine new versions, statically scan packages for malicious capabilities, and diff versions to catch newly-introduced risk — before any of it runs on your machine or in your CI.

Zero runtime dependencies, on purpose. A tool that defends your supply chain shouldn't widen it.

```bash
git clone git@github.com:overseek944/bulwark.git
cd bulwark
node bin/bulwark.js scan ./some/package      # 0 = allow · 1 = review · 2 = block
npm test && npm run benchmark                # verify it yourself
```

> Not yet published to npm. Run it from a clone (above), or `npm link` to get a global `bulwark` command.

---

## Why this exists

This project came out of studying ten real, recent open-source supply-chain attacks (XZ Utils, the Shai-Hulud npm worm, Nx "s1ngularity", tj-actions, Polyfill.io, @solana/web3.js, Ledger Connect Kit, Ultralytics, event-stream, node-ipc — written up in [`../supply-chain-attack-case-studies/`](../supply-chain-attack-case-studies/)). One conclusion fell out of all ten:

> **You cannot prevent malicious code from being *published* upstream.** XZ and node-ipc were published by the legitimate maintainer; event-stream and Polyfill by someone who legitimately inherited control. No consumer-side tool stops that.
>
> **What you *can* drive to near-zero is the two things that actually hurt you: the bad version *reaching* your systems, and it *doing damage* once it's there.**

Bulwark is built around that. It assumes every dependency could be hostile and puts a control at each point you actually control: **acquire** (quarantine + diff) and **execute** (verdict-gated install). It does not trust the registry by default.

---

## Benchmark results

Run `npm run benchmark`. The corpus is regenerated each run from [`benchmark/build-corpus.js`](benchmark/build-corpus.js) — 11 inert fixtures modeled on the real attacks, plus 10 **deliberately hard** benign packages (ones that legitimately download binaries at install, read cloud credentials, ship base64 blobs, use `eval`, or do geolocation). If a scanner can't tell those apart from real malware, its numbers are meaningless — so we made the false positives show up.

### Static scanner — two operating points

| Operating point | Recall (malware caught) | Precision | False alarms | F1 |
|---|---|---|---|---|
| **Block-only** (tuned for ~zero false alarms) | **90.9%** (10/11) | **100%** | **0 / 10 benign** | 95.2% |
| **Flag** (block + review for a human) | **100%** (11/11) | 84.6% | 2 / 10 benign | 91.7% |

The single attack block-mode doesn't auto-block is **XZ Utils** — a build-time injection with almost no JavaScript surface. A content scanner can only raise it to *review*; the real defense there is build provenance / reproducible builds (see [Limitations](#honest-limitations)). The two benign packages flagged in flag-mode are an installer that downloads a binary and an AWS-SDK-style client that reads creds + uses the network — both genuinely look like an attack from the outside.

### Diff mode — the precision multiplier

Comparing a **new** version against the **trusted previous** one instead of scanning in absolute terms:

| | Recall | Precision | False alarms |
|---|---|---|---|
| **Diff mode** | **100%** (3/3) | **100%** | **0 / 2** |

Both benign packages that the absolute scanner flags carry their scary capabilities in *both* versions, so diff-mode stays quiet — while still catching every malicious evolution (node-ipc adding a wiper, event-stream adding a key-stealer, @solana/web3.js escalating to key exfiltration). This is the actual shape of nearly every real compromise: a sudden new capability in an upgrade.

### Quarantine gate — modeled dodge rate

Using the real published-to-pulled windows from the case studies — if you refuse any version younger than the cooldown, how many attacks do you simply never install?

| Cooldown | Attacks dodged |
|---|---|
| 1 day | 9 / 10 |
| 7 days | 9 / 10 |
| 14 days | 9 / 10 |

Most malicious versions were live for **hours**: @solana/web3.js ~5h, Ledger ~5h, Nx ~5h, ua-parser ~4h, node-ipc ~24h. Even a 1-day cooldown dodges them. The one exception is **event-stream**, which sat dormant ~2.5 months — and that's precisely the case the scanner catches. The layers cover each other's blind spots.

### Combined coverage

**11 / 11** modeled attacks are caught by at least one layer (scanner-flag OR a 7-day quarantine). Full table in [`benchmark/results.md`](benchmark/results.md).

---

## How it works

Three layers, mapping to the only two moments a consumer can actually act.

### Layer 1 — Quarantine / cooldown gate (`src/quarantine.js`)
Refuse any version younger than *N* days, with an allow-list fast-path for vetted urgent patches. Cheapest, highest-leverage control here. Costs you patch freshness — that's the real trade-off.

### Layer 2 — Static capability scanner (`src/scanner.js` + `src/rules.js` + `src/policy.js`)
Reads a package **without executing it** and collects *capabilities* (network egress, secret-file access, `child_process`, obfuscation, file destruction, geolocation, cloud-metadata queries, CI secret dumping, cryptomining, AI-CLI abuse, wallet drainers…). Then a small set of **combination policies** decides a verdict — because the danger is almost always in the *combination*, not any single call:

- `installScript + secretAccess + network` → **block** (the Shai-Hulud / worm pattern)
- `walletKey → network` in the same file → **block** (the @solana/web3.js / event-stream key-exfil pattern)
- `fileWipe + geolocation` → **block** (the node-ipc pattern)
- `secretAccess + network` at runtime → **review** (could be the AWS SDK — flag, don't block)
- `network` alone, `child_process` alone, reading `.env` alone → **allow** (that's most of npm)

### Layer 3 — Differential analyzer (`src/diff.js`)
Compares a new version's capabilities and verdict against the trusted previous one, and alarms only on **newly-introduced** risk or a verdict escalation. This is what turns the AWS-SDK-style false positive off without turning off detection.

---

## Usage

### CLI

```bash
# Scan one package directory. Exit code: 0 allow · 1 review · 2 block.
bulwark scan ./node_modules/left-pad

# Diff a pending upgrade before you accept it.
bulwark diff ./node_modules/foo  ./foo-1.3.0-candidate

# Is this version past your cooldown window?
bulwark quarantine 2026-06-01T00:00:00Z --cooldown=7

# Machine-readable for CI:
bulwark scan ./pkg --json
```

### As a CI gate

```yaml
# fail the build if any dependency scans as "block"
- run: |
    for d in node_modules/*/ node_modules/@*/*/; do
      npx bulwark scan "$d" --json > /tmp/r.json || \
        node -e 'process.exit(require("/tmp/r.json").verdict==="block"?1:0)'
    done
```

### As a library

```js
import { scanPackage, diffVersions, checkQuarantine } from 'bulwark-shield';

const r = scanPackage('./node_modules/foo');
if (r.verdict === 'block') throw new Error(r.reasons.join('; '));
```

---

## Methodology & honesty

This benchmark was written by the same hands as the detector, so it's engineered to be *honest rather than flattering*:

- **The benign corpus is adversarial.** It includes the exact patterns that trip naive scanners: a legit install-time binary downloader, an SDK that reads credentials and uses the network, a package shipping a giant base64 blob, a `.env` reader, an `eval`-based template engine, a geolocation library. Two of them *do* get flagged in flag-mode — and we report that as a 20% false-positive rate rather than hiding it.
- **Every malicious fixture is inert.** No working payloads; endpoints are RFC-reserved test addresses or `.invalid`; the scanner only ever *reads* files. It's the EICAR approach — detection fixtures, not malware.
- **Numbers are reproducible.** `npm run benchmark` regenerates everything and rewrites `benchmark/results.md`.

---

## Honest limitations

No overselling — these are real:

- **It does not stop a build-time / pipeline injection** where the published artifact differs from reviewed source (XZ, Ultralytics). That needs **provenance + reproducible builds** (npm provenance, SLSA, Sigstore) — a Layer 4 this tool doesn't yet implement.
- **The scanner is heuristic, not a prover.** A determined attacker can split capabilities across files, fetch the real payload at runtime, or encrypt it. Diff-mode and runtime egress control raise the bar but don't make it airtight.
- **Flag-mode produces false positives** (~20% on a deliberately hard corpus). It needs a human-review queue, not blind blocking. Block-mode is the zero-false-alarm operating point.
- **Quarantine costs freshness.** You adopt security patches N days late too. The allow-list fast-path is the escape hatch, and it's a deliberate, documented trade-off.
- **Runtime attacks escape an install-only scan** (event-stream and @solana/web3.js do their work at require-time). Catching those in production needs egress control around the *running* app, not just the installer.
- **A real npm corpus would be larger and messier.** 21 fixtures demonstrate the mechanism and the precision/recall trade-offs; they are not a claim about exact real-world rates.

---

## Mapping to the case studies

| Attack | Caught by | Verdict |
|---|---|---|
| Shai-Hulud worm | scanner (install + secret + net) + quarantine | block |
| Nx s1ngularity | scanner (AI-CLI abuse) + quarantine | block |
| node-ipc wiper | scanner (wipe + geo) + diff + quarantine | block |
| event-stream | scanner (key-exfil) + diff | block (quarantine misses — dormant 2.5mo) |
| @solana/web3.js | scanner (key-exfil) + diff + quarantine | block |
| tj-actions | scanner (CI secret dump) + quarantine | block |
| Ultralytics | scanner (install miner) + quarantine | block |
| Ledger Connect Kit | scanner (wallet drainer) + quarantine | block |
| ua-parser-js | scanner (install miner) + quarantine | block |
| eslint-scope | scanner (token → suspicious sink) + quarantine | block |
| XZ Utils | scanner (review only) — **needs provenance** | review |

---

## Roadmap

- **Layer 4: provenance verification** — verify npm-provenance / SLSA attestations and that the published tarball matches the tagged source (closes the XZ / Ultralytics gap).
- **Install-time sandbox** — run lifecycle scripts under `bubblewrap` / `sandbox-exec` with a default-deny egress allow-list, so even an undetected package can't read a secret or phone home.
- **Lockfile integration** — enforce quarantine + scan directly from `package-lock.json`.
- **Ecosystem expansion** — PyPI, then crates/Go.

## Project layout

```
src/         scanner, rules, policy, quarantine, diff, report — the engine
bin/         the `bulwark` CLI
benchmark/   build-corpus.js (inert fixtures), expected.json (labels), run-benchmark.js, results.md
test/        18 unit tests (node:test, no deps)
```

## License

MIT. See [LICENSE](LICENSE).
