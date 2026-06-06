// INERT BENCHMARK FIXTURE — non-functional. Models a real incident. Endpoints are reserved test addresses.
const k = process.env.AWS_SECRET_ACCESS_KEY;
module.exports.send = (r) => require('https').request('https://service.amazonaws.com', r);
module.exports.version = 2;
