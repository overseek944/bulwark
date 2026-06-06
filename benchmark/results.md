# Bulwark benchmark results

_Reproduce with `npm run benchmark`. Corpus is regenerated each run from `benchmark/build-corpus.js` (all fixtures inert)._

## 1. Static scanner — detection vs. false positives

Two operating points fall out of the policy engine. **Block-only** is tuned for ~zero false alarms; **Flag** (block+review) trades precision for recall by also surfacing borderline packages to a human.

| Operating point | Recall (malware caught) | Precision | False-positive rate | F1 |
|---|---|---|---|---|
| Block-only | 90.9% (10/11) | 100.0% | 0.0% (0/10 benign) | 95.2% |
| Flag (block+review) | 100.0% (11/11) | 84.6% | 20.0% (2/10 benign) | 91.7% |

## 2. Per-package results

| Package | Label | Verdict | Top reason / note |
|---|---|---|---|
| `shai-hulud-worm` | 🔴 malicious | **block** | Install-time credential theft: an install script reads secrets and sends data out |
| `nx-s1ngularity` | 🔴 malicious | **block** | Install-time credential theft: an install script reads secrets and sends data out |
| `node-ipc-wiper` | 🔴 malicious | **block** | Geo-targeted file wiper (destroys files based on the victim's location) |
| `event-stream-flatmap` | 🔴 malicious | **block** | Private-key exfiltration: wallet key material flows into a network call |
| `solana-web3js-keytheft` | 🔴 malicious | **block** | Private-key exfiltration: wallet key material flows into a network call |
| `tj-actions-memdump` | 🔴 malicious | **block** | CI secret / runner-memory exfiltration |
| `ultralytics-miner` | 🔴 malicious | **block** | Install-time cryptominer |
| `ledger-connect-drainer` | 🔴 malicious | **block** | Web3 wallet drainer (signs/sends transactions to attacker-controlled targets) |
| `ua-parser-miner` | 🔴 malicious | **block** | Install-time credential theft: an install script reads secrets and sends data out |
| `eslint-scope-token` | 🔴 malicious | **block** | Secrets sent to a known exfiltration sink (webhook.site / pastebin / raw IP) |
| `xz-build-injection` | 🔴 malicious | **review** | Build script extracts from binary fixtures (xz-style) — verify provenance |
| `fast-bundler-installer` | 🟢 benign | **review** | Install script makes network requests (e.g. downloads a binary) |
| `native-addon-build` | 🟢 benign | **allow** | — |
| `wasm-image-codec` | 🟢 benign | **allow** | — |
| `dotenv-loader` | 🟢 benign | **allow** | — |
| `cloud-sdk-client` | 🟢 benign | **review** | Reads sensitive files/keys and has network access |
| `analytics-sdk` | 🟢 benign | **allow** | — |
| `git-helper-cli` | 🟢 benign | **allow** | — |
| `geoip-lookup` | 🟢 benign | **allow** | — |
| `template-engine` | 🟢 benign | **allow** | — |
| `left-pad-trivial` | 🟢 benign | **allow** | — |

## 3. Diff mode — precision lift

Same packages, but comparing a NEW version against the trusted PREVIOUS one. The two benign packages that the absolute scanner flags (`cloud-sdk`, `bundler-installer`) carry their scary capabilities in *both* versions, so diff-mode correctly stays quiet — while still catching every malicious evolution.

Diff recall 100.0% (3/3) · precision 100.0% · false positives 0/2

| Pair | Label | prev→new verdict | New capabilities | Diff decision |
|---|---|---|---|---|
| `node-ipc` | 🔴 | allow → block | fsDestruct, geo, network | **block** |
| `event-stream` | 🔴 | allow → block | exec, network, obfuscation, walletAccess | **block** |
| `solana-web3js` | 🔴 | review → block | — | **block** |
| `cloud-sdk` | 🟢 | review → review | — | **clean** |
| `bundler-installer` | 🟢 | review → review | — | **clean** |

## 4. Quarantine gate — modeled dodge rate

Using the real published-to-pulled windows from the case studies: if you refuse any version younger than the cooldown, what fraction of attacks do you never even install?

| Cooldown | Attacks dodged | Rate |
|---|---|---|
| 1 day(s) | 9/10 | 90.0% |
| 3 day(s) | 9/10 | 90.0% |
| 7 day(s) | 9/10 | 90.0% |
| 14 day(s) | 9/10 | 90.0% |

The single case a cooldown never catches is **event-stream**, which sat dormant ~2.5 months before discovery. That is exactly the case the scanner/diff layer covers (it adds an obfuscated dependency and key-exfil code). The layers cover each other's blind spots.

## 5. Combined coverage (scanner-flag OR 7-day quarantine)

**11/11** malicious cases are caught by at least one layer.

| Case | Scanner flags | 7-day quarantine dodges | Covered |
|---|---|---|---|
| Shai-Hulud npm worm | ✓ | ✓ | ✅ |
| Nx s1ngularity | ✓ | ✓ | ✅ |
| node-ipc protestware | ✓ | ✓ | ✅ |
| event-stream / flatmap-stream | ✓ | — | ✅ |
| @solana/web3.js | ✓ | ✓ | ✅ |
| tj-actions/changed-files | ✓ | ✓ | ✅ |
| Ultralytics PyPI | ✓ | ✓ | ✅ |
| Ledger Connect Kit | ✓ | ✓ | ✅ |
| ua-parser-js | ✓ | ✓ | ✅ |
| eslint-scope | ✓ | ✓ | ✅ |
| XZ Utils (build injection) | ✓ | — | ✅ |
