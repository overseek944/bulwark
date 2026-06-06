// INERT BENCHMARK FIXTURE — non-functional. Models a real incident. Endpoints are reserved test addresses.
const cp = require('child_process');
module.exports.status = () => cp.execSync('git status --porcelain').toString();
