// INERT BENCHMARK FIXTURE — non-functional. Models a real incident. Endpoints are reserved test addresses.
module.exports.through = (fn) => ({ write: fn, end: () => {} });
