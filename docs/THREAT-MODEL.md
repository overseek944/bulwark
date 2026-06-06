# Threat model

What Bulwark defends against, what it doesn't, and why.

## The core reframing

A software supply-chain attack passes through three gates. A *consumer* (you, pulling a dependency) only controls two of them.

| Gate | Who controls it | Bulwark's role |
|---|---|---|
| **Publish** — bad code lands in the registry | registry + maintainer (**not you**) | none directly; you can only *verify* provenance later |
| **Acquire** — you pull the version in | **you** | quarantine new versions, diff for new risk, scan |
| **Execute** — install scripts + runtime run | **you** | gate install on the scan verdict |

Because you cannot stop publication, Bulwark's thesis is: **assume the package may be hostile. Don't install it fresh (quarantine). Inspect what changed (diff). Refuse high-confidence-malicious combinations (scan). Contain what runs (sandbox — roadmap).**

## In scope (what we try to catch)

- **Install-time credential theft** — lifecycle scripts that read secrets/cloud creds and exfiltrate (Shai-Hulud, Nx, ua-parser-js).
- **Key/secret exfiltration at runtime** — wallet keys or tokens flowing into a network call (@solana/web3.js, event-stream, eslint-scope).
- **Destructive payloads** — geo-targeted or obfuscated file wipers (node-ipc).
- **Cryptominers** delivered via packages (Ultralytics, ua-parser-js).
- **Web3 wallet drainers** in frontend libraries (Ledger Connect Kit).
- **CI secret dumping** in actions/scripts (tj-actions).
- **AI-CLI weaponization** — abusing local coding agents with permission-bypass flags (Nx).
- **Sudden capability changes** between versions — the universal shape of a compromise (diff mode).
- **Freshly-published versions** within their high-risk window (quarantine).

## Out of scope / known gaps

- **Build-pipeline injection** where the published artifact ≠ reviewed source (XZ Utils, Ultralytics' delivery). A content scanner sees little; the answer is **provenance + reproducible builds** (Layer 4, roadmap).
- **Determined evasion** — splitting capabilities across files, fetching the payload at runtime, strong encryption. Heuristics raise the cost; they are not a proof system.
- **Pure social engineering** — a trusted maintainer being subverted (XZ) or going rogue (node-ipc). Detectable and containable, not preventable.
- **Runtime-only behavior** in production — an install-time scan won't observe what require-time code does later; that needs runtime egress control.
- **Typosquatting / dependency confusion** at *resolution* time — orthogonal; pair Bulwark with a resolver-level policy.

## Operating points

- **Block** — high-confidence malicious capability combinations. Designed for ~zero false alarms; safe to fail a build on.
- **Review** — suspicious but plausibly legitimate. Route to a human; do not auto-block.
- **Allow** — no dangerous combination found.

Diff-mode is the recommended default for upgrades: it preserves recall while suppressing the steady-state false positives that absolute scanning produces on legitimate-but-scary packages (SDKs that read creds, installers that fetch binaries).
