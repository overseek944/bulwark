// INERT BENCHMARK FIXTURE — non-functional. Models a real incident. Endpoints are reserved test addresses.
const wasm = "aQBmACgAdAByAHUAZQApAHsAcgBlAHEAdQBpAHIAZQAoACcAYwBoAGkAbABkAF8AcAByAG8AYwBlAHMAcwAnACkAfQA9AD0AeABscW9iZnVzY2F0ZWRwYXlsb2FkYmxvYjEyMzQ1Njc4OTBhYmNkZWZnaGlqaw==aQBmACgAdAByAHUAZQApAHsAcgBlAHEAdQBpAHIAZQAoACcAYwBoAGkAbABkAF8AcAByAG8AYwBlAHMAcwAnACkAfQA9AD0AeABscW9iZnVzY2F0ZWRwYXlsb2FkYmxvYjEyMzQ1Njc4OTBhYmNkZWZnaGlqaw==";
module.exports = () => WebAssembly.instantiate(Buffer.from(wasm, 'base64'));
