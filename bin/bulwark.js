#!/usr/bin/env node
// Bulwark CLI — scan a package, diff two versions, or check quarantine age.

import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { scanPackage } from '../src/scanner.js';
import { diffVersions } from '../src/diff.js';
import { checkQuarantine } from '../src/quarantine.js';
import { renderScan, renderDiff, verdictLabel } from '../src/report.js';

const EXIT = { allow: 0, review: 1, block: 2, clean: 0, flag: 1 };

const argv = process.argv.slice(2);
const cmd = argv[0];
const rest = argv.slice(1);
const flags = parseFlags(rest);

function parseFlags(args) {
  const f = { _: [] };
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a.startsWith('--')) {
      const [k, v] = a.slice(2).split('=');
      f[k] = v === undefined ? true : v;
    } else f._.push(a);
  }
  return f;
}

function asJson(obj) {
  process.stdout.write(JSON.stringify(obj, null, 2) + '\n');
}

switch (cmd) {
  case 'scan': {
    const dir = resolve(flags._[0] || '.');
    const result = scanPackage(dir);
    if (flags.json) asJson(result);
    else process.stdout.write(renderScan(result) + '\n');
    process.exit(flags['no-fail'] ? 0 : EXIT[result.verdict] ?? 0);
    break;
  }
  case 'diff': {
    const [prev, next] = flags._;
    if (!prev || !next) fail('usage: bulwark diff <prev-dir> <new-dir>');
    const d = diffVersions(resolve(prev), resolve(next));
    if (flags.json) asJson(d);
    else process.stdout.write(renderDiff(d) + '\n');
    process.exit(flags['no-fail'] ? 0 : EXIT[d.decision] ?? 0);
    break;
  }
  case 'quarantine': {
    // bulwark quarantine <publishedISO> [--cooldown=7]
    const published = flags._[0];
    if (!published) fail('usage: bulwark quarantine <published-ISO-date> [--cooldown=7] [--id=name@version]');
    const q = checkQuarantine(published, {
      cooldownDays: Number(flags.cooldown ?? 7),
      id: flags.id,
    });
    if (flags.json) asJson(q);
    else process.stdout.write(`${verdictLabel(q.decision === 'allow' ? 'allow' : 'block')}  ${q.reason}\n`);
    process.exit(q.decision === 'allow' ? 0 : 2);
    break;
  }
  case 'version':
  case '--version': {
    const pkg = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8'));
    process.stdout.write(pkg.version + '\n');
    break;
  }
  default:
    process.stdout.write(
      [
        'Bulwark — a dependency supply-chain shield for npm',
        '',
        'Usage:',
        '  bulwark scan <package-dir>            Statically scan a package for malicious capabilities',
        '  bulwark diff <prev-dir> <new-dir>    Diff two versions; flag newly-introduced risk',
        '  bulwark quarantine <iso-date>        Check whether a version is past the cooldown window',
        '  bulwark version                      Print version',
        '',
        'Flags:',
        '  --json         Machine-readable output',
        '  --no-fail      Always exit 0 (report only)',
        '  --cooldown=N   Quarantine window in days (default 7)',
        '',
        'Exit codes: 0 allow/clean · 1 review/flag · 2 block',
      ].join('\n') + '\n'
    );
}

function fail(msg) {
  process.stderr.write(msg + '\n');
  process.exit(64);
}
