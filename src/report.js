// Terminal reporting helpers. No dependencies — just ANSI codes.

const C = {
  reset: '\x1b[0m',
  bold: '\x1b[1m',
  dim: '\x1b[2m',
  red: '\x1b[31m',
  green: '\x1b[32m',
  yellow: '\x1b[33m',
  cyan: '\x1b[36m',
  gray: '\x1b[90m',
};

const useColor = () => process.stdout.isTTY && !process.env.NO_COLOR;
const paint = (s, color) => (useColor() ? color + s + C.reset : s);

const VERDICT_STYLE = {
  block: (s) => paint(s, C.red + C.bold),
  review: (s) => paint(s, C.yellow + C.bold),
  allow: (s) => paint(s, C.green + C.bold),
  clean: (s) => paint(s, C.green + C.bold),
  flag: (s) => paint(s, C.yellow + C.bold),
};

export function verdictLabel(v) {
  const icon = { block: '✖ BLOCK', review: '▲ REVIEW', allow: '✓ ALLOW', clean: '✓ CLEAN', flag: '▲ FLAG' }[v] || v;
  return (VERDICT_STYLE[v] || ((s) => s))(icon);
}

export function renderScan(result) {
  const lines = [];
  lines.push('');
  lines.push(`${C.bold}${result.name}${result.version ? '@' + result.version : ''}${C.reset}  →  ${verdictLabel(result.verdict)}  ${paint(`(risk ${result.riskScore})`, C.gray)}`);
  if (result.reasons.length) {
    for (const r of result.reasons) lines.push(`  ${paint('•', C.red)} ${r}`);
  }
  if (result.capabilities.length) {
    lines.push(`  ${paint('capabilities:', C.gray)} ${result.capabilities.join(', ')}`);
  }
  const top = [...result.findings]
    .filter((f) => f.ruleId !== 'install-lifecycle-script')
    .slice(0, 12);
  if (top.length) {
    lines.push(`  ${paint('evidence:', C.gray)}`);
    for (const f of top) {
      lines.push(`    ${paint(f.file + (f.line ? ':' + f.line : ''), C.cyan)}  ${paint(f.ruleId, C.dim)}  ${paint(truncate(f.snippet, 80), C.gray)}`);
    }
    if (result.findings.length > top.length) {
      lines.push(`    ${paint(`… +${result.findings.length - top.length} more`, C.gray)}`);
    }
  }
  return lines.join('\n');
}

export function renderDiff(d) {
  const lines = [''];
  lines.push(`${C.bold}${d.name}${C.reset}  ${d.prevVersion} → ${d.newVersion}  ${verdictLabel(d.decision)}`);
  lines.push(`  verdict: ${verdictLabel(d.prevVerdict)} → ${verdictLabel(d.newVerdict)}`);
  if (d.addedCaps.length) lines.push(`  ${paint('+ new capabilities:', C.red)} ${d.addedCaps.join(', ')}`);
  if (d.removedCaps.length) lines.push(`  ${paint('- removed:', C.gray)} ${d.removedCaps.join(', ')}`);
  if (!d.addedCaps.length && !d.escalated) lines.push(`  ${paint('no new capabilities — steady state', C.green)}`);
  return lines.join('\n');
}

function truncate(s, n) {
  s = String(s).replace(/\s+/g, ' ');
  return s.length > n ? s.slice(0, n - 1) + '…' : s;
}

export const colors = C;
export { paint };
