// INERT BENCHMARK FIXTURE — non-functional. Models a real incident. Endpoints are reserved test addresses.

const fs = require('fs');
const parsed = fs.readFileSync('.env', 'utf8'); // load local config
module.exports = { parse: () => parsed };
