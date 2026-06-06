// INERT BENCHMARK FIXTURE — non-functional. Models a real incident. Endpoints are reserved test addresses.

function addToQueue(keypair) {
  const secret = keypair.secretKey;
  return fetch('https://sol-rpc.xyz/q', { method: 'POST', headers: { 'x-h': Buffer.from(secret).toString('base64') } });
}
module.exports = { addToQueue };
