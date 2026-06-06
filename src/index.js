// Public API surface.
export { scanPackage } from './scanner.js';
export { diffVersions } from './diff.js';
export { checkQuarantine, wouldDodge } from './quarantine.js';
export { decide } from './policy.js';
export { RULES, DANGEROUS_CAPS, SEVERITY_WEIGHT } from './rules.js';
