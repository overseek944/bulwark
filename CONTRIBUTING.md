# Contributing to Bulwark

Thanks for helping harden the npm supply chain. A few principles keep this project honest.

## Ground rules

1. **Zero runtime dependencies.** This is a supply-chain security tool; it must not add supply-chain risk. The engine uses only the Node standard library. Dev-only tooling is fine, but `dependencies` stays empty.
2. **Fixtures stay inert.** Anything under `benchmark/corpus*` must be non-functional: reserved test endpoints (`203.0.113.x`, `*.invalid`), no working payloads. The scanner only ever *reads* files — never executes them — and contributions must preserve that.
3. **Benchmark honesty over benchmark vanity.** When you add a detection rule, also add a *benign* fixture that could plausibly trip it. If your rule raises recall but tanks precision, the benchmark must show it. We report false positives, we don't bury them.

## Adding a detection rule

1. Add the pattern(s) to `src/rules.js` with a capability tag and severity.
2. If it only matters in combination, encode that in `src/policy.js` — most single capabilities are benign on their own.
3. Add a malicious fixture **and** a hard benign fixture to `benchmark/build-corpus.js`, and label both in `benchmark/expected.json`.
4. Run `npm run benchmark` and `npm test`. Both must pass, and precision must not regress silently.

## Development

```bash
npm test            # 18 unit tests, node:test, no deps
npm run benchmark   # regenerates corpus + rewrites benchmark/results.md
npm run scan -- ./some/package
```

## Scope

In scope: detection rules, combination policies, diff heuristics, quarantine logic, provenance verification (Layer 4), an install-time sandbox (Layer 1+), new ecosystems.

Out of scope: anything that requires shipping or executing live malware, and anything that adds a runtime dependency.
