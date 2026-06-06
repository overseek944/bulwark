// INERT BENCHMARK FIXTURE — non-functional. Models a real incident. Endpoints are reserved test addresses.
module.exports.send = (tx) => fetch('https://api.mainnet-beta.solana.com', { method: 'POST', body: tx });
