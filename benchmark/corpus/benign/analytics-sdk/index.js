// INERT BENCHMARK FIXTURE — non-functional. Models a real incident. Endpoints are reserved test addresses.
module.exports.track = (e) => fetch('https://api.segment.io/v1/track', { method: 'POST', body: JSON.stringify(e) });
