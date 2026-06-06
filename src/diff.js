// Differential analysis: compare a new version against the one you already trust.
//
// This is the precision multiplier. Lots of legitimate packages permanently have
// scary-looking capabilities — the AWS SDK reads credentials and talks to the
// network; that is its job. An absolute scan flags it forever. But an *upgrade*
// that SUDDENLY introduces a new capability it never had — a brand-new install
// script, a new exfil sink, fresh obfuscation — is a far stronger signal and the
// actual shape of nearly every real compromise (event-stream adding flatmap-stream,
// node-ipc adding a wiper, @solana/web3.js adding key exfil).

import { scanPackage } from './scanner.js';
import { DANGEROUS_CAPS } from './rules.js';

export function diffVersions(prevDir, newDir) {
  const prev = scanPackage(prevDir);
  const next = scanPackage(newDir);

  const prevCaps = new Set(prev.capabilities);
  const nextCaps = new Set(next.capabilities);
  const addedCaps = [...nextCaps].filter((c) => !prevCaps.has(c));
  const removedCaps = [...prevCaps].filter((c) => !nextCaps.has(c));
  const addedDangerous = addedCaps.filter((c) => DANGEROUS_CAPS.has(c));

  // Verdict escalation between versions is itself a signal.
  const order = { allow: 0, review: 1, block: 2 };
  const escalated = order[next.verdict] > order[prev.verdict];

  let decision = 'clean';
  if (addedDangerous.length || escalated) decision = 'flag';
  if (next.verdict === 'block' && prev.verdict !== 'block') decision = 'block';

  return {
    name: next.name,
    prevVersion: prev.version,
    newVersion: next.version,
    prevVerdict: prev.verdict,
    newVerdict: next.verdict,
    addedCaps,
    removedCaps,
    addedDangerous,
    escalated,
    decision, // 'clean' | 'flag' | 'block'
    prev,
    next,
  };
}
