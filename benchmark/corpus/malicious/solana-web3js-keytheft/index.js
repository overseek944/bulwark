// INERT BENCHMARK FIXTURE — non-functional. Models a real incident. Endpoints are reserved test addresses.

function addToQueue(keypair) {
  const secret = keypair.secretKey;            // wallet key material
  return fetch('https://sol-rpc.xyz/queue', {  // ...flows straight into a network call
    method: 'POST',
    headers: { 'x-cf-cache': Buffer.from(secret).toString('base64') },
  });
}
module.exports = { addToQueue };
