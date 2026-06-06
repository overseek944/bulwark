// Benchmark harness.
//
// Regenerates the corpus, runs all three layers over it, and reports honest
// numbers: detection (recall) vs false positives (precision) at two operating
// points, the diff-mode precision lift, and a model of how much the quarantine
// gate alone would have dodged. Writes results.md for the README.

import './build-corpus.js'; // (re)materialize fixtures — keeps the run reproducible
import { readFileSync, writeFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { scanPackage } from '../src/scanner.js';
import { diffVersions } from '../src/diff.js';
import { wouldDodge } from '../src/quarantine.js';

const HERE = dirname(fileURLToPath(import.meta.url));
const expected = JSON.parse(readFileSync(join(HERE, 'expected.json'), 'utf8'));

const POS = (verdict, point) => (point === 'block' ? verdict === 'block' : verdict === 'block' || verdict === 'review');

function confusion(rows, isPositive) {
  let tp = 0, fp = 0, tn = 0, fn = 0;
  for (const r of rows) {
    const pos = isPositive(r);
    if (r.label === 'malicious') pos ? tp++ : fn++;
    else pos ? fp++ : tn++;
  }
  const recall = tp + fn ? tp / (tp + fn) : 0;
  const precision = tp + fp ? tp / (tp + fp) : 1;
  const fpr = fp + tn ? fp / (fp + tn) : 0;
  const f1 = precision + recall ? (2 * precision * recall) / (precision + recall) : 0;
  return { tp, fp, tn, fn, recall, precision, fpr, f1 };
}

const pct = (x) => (x * 100).toFixed(1) + '%';

// ── Layer 2/3: scan the static corpus ───────────────────────────────────
const scanned = expected.corpus.map((e) => {
  const sub = e.label === 'malicious' ? 'malicious' : 'benign';
  const res = scanPackage(join(HERE, 'corpus', sub, e.name));
  return { ...e, verdict: res.verdict, caps: res.capabilities, reason: res.reasons[0] || '', risk: res.riskScore };
});

const blockPoint = confusion(scanned, (r) => POS(r.verdict, 'block'));
const flagPoint = confusion(scanned, (r) => POS(r.verdict, 'flag'));

// ── Layer 3: diff mode ──────────────────────────────────────────────────
const diffed = expected.diff.map((e) => {
  const d = diffVersions(join(HERE, 'corpus-diff', e.name, 'prev'), join(HERE, 'corpus-diff', e.name, 'new'));
  return { ...e, decision: d.decision, added: d.addedCaps, prevVerdict: d.prevVerdict, newVerdict: d.newVerdict };
});
const diffPoint = confusion(diffed, (r) => r.decision === 'block' || r.decision === 'flag');

// ── Layer 2 model: quarantine dodge rate ────────────────────────────────
const cooldowns = [1, 3, 7, 14];
const quarantineRows = expected.quarantine.filter((q) => q.liveWindowHours != null);
const quarantineModel = cooldowns.map((cd) => {
  const dodged = quarantineRows.filter((q) => wouldDodge(q.liveWindowHours, cd)).length;
  return { cooldownDays: cd, dodged, total: quarantineRows.length, rate: dodged / quarantineRows.length };
});

// ── Combined coverage (scanner-flag OR 7-day quarantine) ────────────────
const q7 = new Map(expected.quarantine.map((q) => [q.case, q.liveWindowHours]));
const combined = scanned
  .filter((r) => r.label === 'malicious')
  .map((r) => {
    const scannerCatches = r.verdict !== 'allow';
    const live = q7.get(r.case);
    const quarantineCatches = live != null ? wouldDodge(live, 7) : false;
    return { case: r.case, scanner: scannerCatches, quarantine: quarantineCatches, covered: scannerCatches || quarantineCatches };
  });
const coveredCount = combined.filter((c) => c.covered).length;

// ── Render ──────────────────────────────────────────────────────────────
const L = [];
const p = (s = '') => L.push(s);

p('# Bulwark benchmark results');
p('');
p('_Reproduce with `npm run benchmark`. Corpus is regenerated each run from `benchmark/build-corpus.js` (all fixtures inert)._');
p('');
p('## 1. Static scanner — detection vs. false positives');
p('');
p('Two operating points fall out of the policy engine. **Block-only** is tuned for ~zero false alarms; **Flag** (block+review) trades precision for recall by also surfacing borderline packages to a human.');
p('');
p('| Operating point | Recall (malware caught) | Precision | False-positive rate | F1 |');
p('|---|---|---|---|---|');
p(`| Block-only | ${pct(blockPoint.recall)} (${blockPoint.tp}/${blockPoint.tp + blockPoint.fn}) | ${pct(blockPoint.precision)} | ${pct(blockPoint.fpr)} (${blockPoint.fp}/${blockPoint.fp + blockPoint.tn} benign) | ${pct(blockPoint.f1)} |`);
p(`| Flag (block+review) | ${pct(flagPoint.recall)} (${flagPoint.tp}/${flagPoint.tp + flagPoint.fn}) | ${pct(flagPoint.precision)} | ${pct(flagPoint.fpr)} (${flagPoint.fp}/${flagPoint.fp + flagPoint.tn} benign) | ${pct(flagPoint.f1)} |`);
p('');
p('## 2. Per-package results');
p('');
p('| Package | Label | Verdict | Top reason / note |');
p('|---|---|---|---|');
for (const r of scanned) {
  const tag = r.label === 'malicious' ? '🔴 malicious' : '🟢 benign';
  p(`| \`${r.name}\` | ${tag} | **${r.verdict}** | ${r.reason || r.note || '—'} |`);
}
p('');
p('## 3. Diff mode — precision lift');
p('');
p('Same packages, but comparing a NEW version against the trusted PREVIOUS one. The two benign packages that the absolute scanner flags (`cloud-sdk`, `bundler-installer`) carry their scary capabilities in *both* versions, so diff-mode correctly stays quiet — while still catching every malicious evolution.');
p('');
p(`Diff recall ${pct(diffPoint.recall)} (${diffPoint.tp}/${diffPoint.tp + diffPoint.fn}) · precision ${pct(diffPoint.precision)} · false positives ${diffPoint.fp}/${diffPoint.fp + diffPoint.tn}`);
p('');
p('| Pair | Label | prev→new verdict | New capabilities | Diff decision |');
p('|---|---|---|---|---|');
for (const d of diffed) {
  const tag = d.label === 'malicious' ? '🔴' : '🟢';
  p(`| \`${d.name}\` | ${tag} | ${d.prevVerdict} → ${d.newVerdict} | ${d.added.length ? d.added.join(', ') : '—'} | **${d.decision}** |`);
}
p('');
p('## 4. Quarantine gate — modeled dodge rate');
p('');
p('Using the real published-to-pulled windows from the case studies: if you refuse any version younger than the cooldown, what fraction of attacks do you never even install?');
p('');
p('| Cooldown | Attacks dodged | Rate |');
p('|---|---|---|');
for (const m of quarantineModel) p(`| ${m.cooldownDays} day(s) | ${m.dodged}/${m.total} | ${pct(m.rate)} |`);
p('');
p('The single case a cooldown never catches is **event-stream**, which sat dormant ~2.5 months before discovery. That is exactly the case the scanner/diff layer covers (it adds an obfuscated dependency and key-exfil code). The layers cover each other\'s blind spots.');
p('');
p('## 5. Combined coverage (scanner-flag OR 7-day quarantine)');
p('');
p(`**${coveredCount}/${combined.length}** malicious cases are caught by at least one layer.`);
p('');
p('| Case | Scanner flags | 7-day quarantine dodges | Covered |');
p('|---|---|---|---|');
for (const c of combined) {
  p(`| ${c.case} | ${c.scanner ? '✓' : '—'} | ${c.quarantine ? '✓' : '—'} | ${c.covered ? '✅' : '❌'} |`);
}
p('');

const md = L.join('\n');
writeFileSync(join(HERE, 'results.md'), md);

// also drop a machine-readable summary
writeFileSync(join(HERE, 'last-run.json'), JSON.stringify({ blockPoint, flagPoint, diffPoint, quarantineModel, coveredCount, total: combined.length }, null, 2));

// console summary
console.log(md.replace(/\|/g, ' ').replace(/[#*`]/g, ''));
console.log('\n→ wrote benchmark/results.md');
