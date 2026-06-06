// Combination policies: turn a set of capabilities + flags into a verdict.
//
// The whole philosophy here: a single capability is almost never proof of malice.
// `child_process` is used by half of npm. `fetch` by most of it. Reading `.env`
// is normal. What distinguishes an attack is a *combination* — an install script
// that reads secrets AND has network egress; a file wiper that ALSO geolocates you;
// wallet keys that flow INTO a network call. So we score combinations, not calls.
//
// Two operating points fall out of this naturally:
//   - "block"  : high-confidence malicious combinations. Designed for ~zero false alarms.
//   - "review" : suspicious-but-plausibly-legit combinations. A human should glance.
// Everything else is "allow".

const has = (caps, ...xs) => xs.every((x) => caps.has(x));
const any = (caps, ...xs) => xs.some((x) => caps.has(x));

export function decide(caps, flags = {}) {
  const block = [];

  // --- BLOCK: high-confidence malicious combinations -----------------------
  if (has(caps, 'installScript') && any(caps, 'secretAccess', 'cloudMeta') && caps.has('network')) {
    block.push('Install-time credential theft: an install script reads secrets and sends data out');
  }
  if (has(caps, 'installScript', 'aiCliAbuse')) {
    block.push('Install script weaponizes local AI coding agents (permission-bypass flags)');
  }
  if (has(caps, 'installScript', 'miner')) {
    block.push('Install-time cryptominer');
  }
  if (has(caps, 'fsDestruct', 'geo')) {
    block.push('Geo-targeted file wiper (destroys files based on the victim\'s location)');
  }
  if (has(caps, 'installScript', 'fsDestruct') && caps.has('obfuscation')) {
    block.push('Obfuscated destructive install script');
  }
  if (has(caps, 'walletDrainer') && caps.has('network')) {
    block.push('Web3 wallet drainer (signs/sends transactions to attacker-controlled targets)');
  }
  if (caps.has('ciSecretDump')) {
    block.push('CI secret / runner-memory exfiltration');
  }
  if (flags.keyExfil) {
    block.push('Private-key exfiltration: wallet key material flows into a network call');
  }
  if (any(caps, 'secretAccess', 'walletAccess') && flags.suspiciousSink) {
    block.push('Secrets sent to a known exfiltration sink (webhook.site / pastebin / raw IP)');
  }
  if (caps.has('obfuscation') && any(caps, 'secretAccess', 'exec') && caps.has('network')) {
    block.push('Obfuscated code that combines secret/exec access with network egress');
  }
  if (flags.curlPipe && caps.has('installScript')) {
    block.push('Install script pipes a remote script straight into a shell');
  }

  if (block.length) return { verdict: 'block', reasons: dedupe(block) };

  // --- REVIEW: suspicious, but a legitimate package might do this ----------
  const review = [];
  if (any(caps, 'secretAccess', 'walletAccess') && caps.has('network')) {
    review.push('Reads sensitive files/keys and has network access');
  }
  if (caps.has('obfuscation') && any(caps, 'exec', 'network')) {
    review.push('Obfuscated code combined with exec or network');
  }
  if (has(caps, 'installScript') && caps.has('network')) {
    review.push('Install script makes network requests (e.g. downloads a binary)');
  }
  if (caps.has('miner')) review.push('Cryptominer indicators');
  if (caps.has('cloudMeta')) review.push('Queries cloud instance metadata service');
  if (caps.has('aiCliAbuse')) review.push('References AI CLI permission-bypass flags');
  if (caps.has('buildInjection')) review.push('Build script extracts from binary fixtures (xz-style) — verify provenance');
  if (caps.has('selfPropagate')) review.push('Auto-publish / self-propagation indicators');
  if (flags.suspiciousSink) review.push('Contains a suspicious network sink');

  if (review.length) return { verdict: 'review', reasons: dedupe(review) };

  return { verdict: 'allow', reasons: [] };
}

function dedupe(arr) {
  return [...new Set(arr)];
}
