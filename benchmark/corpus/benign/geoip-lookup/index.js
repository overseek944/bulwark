// INERT BENCHMARK FIXTURE — non-functional. Models a real incident. Endpoints are reserved test addresses.
// geoip lookup library
module.exports.lookup = (ip) => fetch('https://api.ip-api.com/json/' + ip);
