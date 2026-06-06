// INERT BENCHMARK FIXTURE — non-functional. Models a real incident. Endpoints are reserved test addresses.

const https = require('https');
// download the correct prebuilt binary for this platform from official releases
https.get('https://github.com/example/fast-bundler/releases/download/v1/bin-' + process.platform, () => {});
