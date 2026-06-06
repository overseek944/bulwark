// Quarantine / cooldown gate.
//
// The single cheapest, highest-leverage control in this whole project. Almost
// every malicious package version in the case studies was caught and pulled
// within HOURS to a DAY. If you simply refuse to install any version younger
// than N days, you nearly always let the community + scanners burn the fire
// down before you ever walk in. You pay for it in patch freshness (you adopt
// fixes N days late too) — which is why an allow-list fast-path matters.

const DAY_MS = 24 * 60 * 60 * 1000;

/**
 * Decide whether a specific version is old enough to install.
 * @param {Date|number|string} publishedAt - when the version was published
 * @param {object} opts
 * @param {number} [opts.cooldownDays=7]
 * @param {Date|number} [opts.now=Date.now()]
 * @param {Set<string>|string[]} [opts.allowlist] - "name@version" fast-path entries
 * @param {string} [opts.id] - "name@version" for allow-list checks
 */
export function checkQuarantine(publishedAt, opts = {}) {
  const cooldownDays = opts.cooldownDays ?? 7;
  const now = opts.now != null ? new Date(opts.now).getTime() : Date.now();
  const published = new Date(publishedAt).getTime();
  const ageMs = now - published;
  const ageDays = ageMs / DAY_MS;
  const allow = toSet(opts.allowlist);

  if (opts.id && allow.has(opts.id)) {
    return { decision: 'allow', reason: 'allow-listed fast-path', ageDays, cooldownDays };
  }
  if (!Number.isFinite(ageDays)) {
    return { decision: 'block', reason: 'unknown publish date', ageDays: null, cooldownDays };
  }
  if (ageDays < cooldownDays) {
    return {
      decision: 'block',
      reason: `version is ${fmt(ageDays)} old; cooldown requires ${cooldownDays}d`,
      ageDays,
      cooldownDays,
    };
  }
  return { decision: 'allow', reason: `version is ${fmt(ageDays)} old (>= ${cooldownDays}d cooldown)`, ageDays, cooldownDays };
}

/**
 * Model whether a cooldown would have dodged an attack, given how long the
 * malicious version stayed live before being pulled. This is a model, not a
 * runtime measurement — it uses the real published-to-pulled windows from the
 * case studies.
 */
export function wouldDodge(liveWindowHours, cooldownDays) {
  if (liveWindowHours == null) return null; // not applicable (e.g. distro-level attacks)
  return liveWindowHours < cooldownDays * 24;
}

function toSet(x) {
  if (!x) return new Set();
  return x instanceof Set ? x : new Set(x);
}

function fmt(days) {
  if (days < 1) return `${Math.round(days * 24)}h`;
  return `${days.toFixed(1)}d`;
}
