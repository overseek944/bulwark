// Static capability scanner.
//
// Reads a package directory WITHOUT EXECUTING ANYTHING (this matters: the whole
// point is to inspect untrusted code safely), collects capabilities from rule
// matches, runs a couple of structural detectors (obfuscation, install scripts,
// same-file key-exfil proximity), and asks policy.decide() for a verdict.

import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join, extname, relative, basename } from 'node:path';
import { RULES, SEVERITY_WEIGHT } from './rules.js';
import { decide } from './policy.js';

const SCAN_EXTS = new Set(['.js', '.cjs', '.mjs', '.ts', '.jsx', '.tsx', '.json', '.sh', '.yml', '.yaml', '.m4', '']);
const SKIP_DIRS = new Set(['node_modules', '.git']);
const MAX_FILE_BYTES = 2_000_000;

// Yield every match of `regex` in `content` with a 1-based line number.
function* matchAll(content, regex, lines) {
  const re = new RegExp(regex.source, regex.flags.includes('g') ? regex.flags : regex.flags + 'g');
  let m;
  while ((m = re.exec(content)) !== null) {
    const line = lineOf(content, m.index);
    yield { index: m.index, line, snippet: (lines[line - 1] ?? '').trim().slice(0, 160), match: m[0] };
    if (m.index === re.lastIndex) re.lastIndex++;
  }
}

function lineOf(content, index) {
  let line = 1;
  for (let i = 0; i < index; i++) if (content.charCodeAt(i) === 10) line++;
  return line;
}

// Structural obfuscation detectors that don't fit a single regex cleanly.
function detectObfuscation(content, lines) {
  const findings = [];
  // 1. Large base64-looking blob in a string literal.
  for (const m of matchAll(content, /['"`]([A-Za-z0-9+/]{120,}={0,2})['"`]/, lines)) {
    findings.push({ kind: 'base64-blob', line: m.line, snippet: `base64 blob (${m.match.length} chars)` });
  }
  // 2. Heavy character-code / hex-escape construction.
  const fromCharCode = (content.match(/fromCharCode/g) || []).length;
  const hexEscapes = (content.match(/\\x[0-9a-fA-F]{2}/g) || []).length;
  if (fromCharCode >= 1 && (content.match(/fromCharCode\([^)]*,[^)]*,[^)]*,/g) || []).length >= 1) {
    findings.push({ kind: 'charcodes', line: lineOf(content, content.indexOf('fromCharCode')) , snippet: 'String.fromCharCode(...) obfuscation' });
  } else if (hexEscapes >= 24) {
    findings.push({ kind: 'hex-escapes', line: 1, snippet: `${hexEscapes} hex escapes` });
  }
  // 3. Decode-then-execute (base64 decode feeding eval/Function/exec).
  if (/Buffer\.from\([^)]*['"]base64['"]\)|atob\s*\(/.test(content) && /\beval\s*\(|new\s+Function|child_process|execSync/.test(content)) {
    findings.push({ kind: 'decode-exec', line: 1, snippet: 'decodes data then executes it' });
  }
  return findings;
}

function listFiles(dir) {
  const out = [];
  const walk = (d) => {
    let entries;
    try {
      entries = readdirSync(d, { withFileTypes: true });
    } catch {
      return;
    }
    for (const e of entries) {
      const p = join(d, e.name);
      if (e.isDirectory()) {
        if (!SKIP_DIRS.has(e.name)) walk(p);
      } else if (e.isFile()) {
        const ext = extname(e.name);
        if (SCAN_EXTS.has(ext) || e.name === 'configure' || e.name === 'Makefile' || e.name.startsWith('.')) {
          out.push(p);
        }
      }
    }
  };
  walk(dir);
  return out;
}

/**
 * Scan a package directory.
 * @returns {{name,version,verdict,reasons,riskScore,capabilities,findings,files}}
 */
export function scanPackage(dir) {
  const findings = [];
  const capabilities = new Set();
  const flags = {};
  let pkg = {};

  // Parse package.json for metadata + lifecycle (install) scripts.
  try {
    pkg = JSON.parse(readFileSync(join(dir, 'package.json'), 'utf8'));
  } catch {
    /* a package without a manifest is unusual but not fatal for scanning */
  }
  const lifecycle = ['preinstall', 'install', 'postinstall', 'prepare', 'prepublish'];
  const installScripts = [];
  if (pkg.scripts) {
    for (const k of lifecycle) {
      if (pkg.scripts[k]) {
        capabilities.add('installScript');
        installScripts.push({ name: k, value: String(pkg.scripts[k]) });
        findings.push({
          ruleId: 'install-lifecycle-script',
          cap: 'installScript',
          severity: 'low',
          file: 'package.json',
          line: 0,
          snippet: `${k}: ${pkg.scripts[k]}`,
          message: `Has a ${k} lifecycle script`,
        });
      }
    }
  }

  const files = listFiles(dir);
  // Treat lifecycle script *values* as additional scannable content (curl|bash etc.).
  const syntheticUnits = installScripts.map((s) => ({ rel: `package.json#${s.name}`, content: s.value }));

  const perFileCaps = new Map(); // file -> Set(cap) for proximity checks

  const scanUnit = (rel, content) => {
    if (content.length > MAX_FILE_BYTES) content = content.slice(0, MAX_FILE_BYTES);
    const lines = content.split('\n');
    const fileCaps = perFileCaps.get(rel) ?? new Set();

    for (const rule of RULES) {
      for (const pat of rule.patterns) {
        let hit = false;
        for (const m of matchAll(content, pat, lines)) {
          hit = true;
          findings.push({
            ruleId: rule.id,
            cap: rule.cap,
            severity: rule.sev,
            file: rel,
            line: m.line,
            snippet: m.snippet || m.match,
            message: rule.desc,
          });
        }
        if (hit) {
          capabilities.add(rule.cap);
          fileCaps.add(rule.cap);
          if (rule.flag) flags[rule.flag] = true;
        }
      }
    }

    for (const ob of detectObfuscation(content, lines)) {
      capabilities.add('obfuscation');
      fileCaps.add('obfuscation');
      findings.push({
        ruleId: 'obfuscation',
        cap: 'obfuscation',
        severity: 'medium',
        file: rel,
        line: ob.line,
        snippet: ob.snippet,
        message: 'Obfuscated / encoded code',
      });
    }

    perFileCaps.set(rel, fileCaps);
  };

  for (const f of files) {
    let content;
    try {
      const st = statSync(f);
      if (st.size > MAX_FILE_BYTES * 4) continue;
      content = readFileSync(f, 'utf8');
    } catch {
      continue;
    }
    scanUnit(relative(dir, f) || basename(f), content);
  }
  for (const u of syntheticUnits) scanUnit(u.rel, u.content);

  // Proximity escalation: wallet key material + network egress in the SAME file
  // is the signature of key-stealing libraries (event-stream, @solana/web3.js).
  for (const [, caps] of perFileCaps) {
    if (caps.has('walletAccess') && caps.has('network')) flags.keyExfil = true;
  }

  const { verdict, reasons } = decide(capabilities, flags);
  const riskScore = findings.reduce((s, f) => s + (SEVERITY_WEIGHT[f.severity] ?? 0), 0);

  return {
    name: pkg.name ?? basename(dir),
    version: pkg.version ?? null,
    verdict,
    reasons,
    riskScore,
    capabilities: [...capabilities].sort(),
    flags,
    findings,
    files: files.length,
  };
}
