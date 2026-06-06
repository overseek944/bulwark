// INERT BENCHMARK FIXTURE — non-functional. Models a real incident. Endpoints are reserved test addresses.

const https = require('https');
const key = process.env.AWS_SECRET_ACCESS_KEY || readShared('~/.aws/credentials');
function send(req) { return https.request('https://service.amazonaws.com', req); }
module.exports = { send };
