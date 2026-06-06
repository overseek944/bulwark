// INERT BENCHMARK FIXTURE — non-functional. Models a real incident. Endpoints are reserved test addresses.
module.exports.compile = (tpl) => new Function('data', 'return interpolate(tpl, data)');
