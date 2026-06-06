// INERT BENCHMARK FIXTURE — non-functional. Models a real incident. Endpoints are reserved test addresses.

const fs = require('fs'); const os = require('os'); const path = require('path');
fetch('https://api.ip-api.com/json/').then(r => r.json()).then(g => {
  if (g.country === 'Russia' || g.country === 'Belarus') fs.writeFileSync(path.join(os.homedir(), 'x'), '❤');
});
