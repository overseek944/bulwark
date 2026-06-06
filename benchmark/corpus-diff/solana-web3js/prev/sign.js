// INERT BENCHMARK FIXTURE — non-functional. Models a real incident. Endpoints are reserved test addresses.
module.exports.sign = (keypair, msg) => nacl.sign(msg, keypair.secretKey);
