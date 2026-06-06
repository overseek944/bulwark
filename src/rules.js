// Detection rules for the Bulwark static capability scanner.
//
// Each rule maps source-code indicators to a *capability* — a thing the package
// can do that is interesting from a supply-chain-attack standpoint. The scanner
// collects capabilities, then a small set of combination policies (see policy.js)
// turns a set of capabilities into a verdict. We deliberately separate
// "what can this code do" (rules) from "is that combination dangerous" (policy),
// because the danger is almost always in the *combination*, not any single call.

export const SEVERITY_WEIGHT = { info: 0, low: 1, medium: 3, high: 6, critical: 10 };

// Pattern-based rules. `cap` is the capability tag the match contributes.
// `flag` (optional) raises a named boolean flag used by combination policies.
export const RULES = [
  {
    id: 'secret-ssh-key',
    cap: 'secretAccess',
    sev: 'high',
    desc: 'Accesses SSH private keys',
    patterns: [/id_rsa/, /\.ssh[\/\\]/, /BEGIN (?:RSA|OPENSSH|EC|DSA) PRIVATE KEY/],
  },
  {
    id: 'secret-npm-token',
    cap: 'secretAccess',
    sev: 'high',
    desc: 'Accesses npm auth tokens',
    patterns: [/\.npmrc/, /_authToken/, /NPM_TOKEN/i, /\bnpm_[A-Za-z0-9]{20,}\b/],
  },
  {
    id: 'secret-cloud-cred',
    cap: 'secretAccess',
    sev: 'high',
    desc: 'Accesses cloud provider credentials',
    patterns: [
      /\.aws[\/\\]credentials/,
      /AWS_SECRET_ACCESS_KEY/,
      /aws_secret_access_key/i,
      /gcloud[\/\\]/,
      /service[_-]?account[^\n'"]{0,30}\.json/i,
      /AZURE_CLIENT_SECRET/i,
    ],
  },
  {
    id: 'secret-env-file',
    cap: 'envAccess',
    sev: 'low',
    desc: 'Reads .env files (common and often legitimate)',
    // Match the FILE ".env" in a string, not the ubiquitous and benign process.env.
    patterns: [/['"`][^'"`\n]{0,40}\.env(?![A-Za-z0-9_])/],
  },
  {
    id: 'wallet-access',
    cap: 'walletAccess',
    sev: 'high',
    desc: 'Accesses crypto wallet keys / seed material',
    patterns: [
      /\bsecretKey\b/,
      /\bprivateKey\b/,
      /mnemonic/i,
      /seed\s?phrase/i,
      /metamask/i,
      /\bexodus\b/i,
      /electrum/i,
      /keystore/i,
      /wallet\.dat/i,
      /solflare/i,
    ],
  },
  {
    id: 'network-suspicious-sink',
    cap: 'network',
    sev: 'high',
    flag: 'suspiciousSink',
    desc: 'Sends data to a known exfiltration / anonymous sink',
    patterns: [
      /webhook\.site/i,
      /pastebin\.com/i,
      /hastebin/i,
      /transfer\.sh/i,
      /ngrok\.io/i,
      /\bdnslog\b/i,
      /burpcollaborator/i,
      /requestbin/i,
      /oast\.(?:live|site|fun|pro|me)/i,
      /https?:\/\/\d{1,3}(?:\.\d{1,3}){3}/, // hardcoded IP endpoint
    ],
  },
  {
    id: 'network-generic',
    cap: 'network',
    sev: 'low',
    desc: 'Makes outbound network requests',
    patterns: [
      /require\(\s*['"](?:https?|node-fetch|axios|got|request|undici)['"]\s*\)/,
      /from\s+['"](?:node-fetch|axios|got|undici)['"]/,
      /\bfetch\s*\(/,
      /XMLHttpRequest/,
      /\bhttps?\.request\s*\(/,
      /\bhttps?\.get\s*\(/,
    ],
  },
  {
    id: 'cloud-metadata',
    cap: 'cloudMeta',
    sev: 'high',
    desc: 'Queries cloud instance metadata service (a credential-theft tell)',
    patterns: [/169\.254\.169\.254/, /metadata\.google\.internal/, /\/latest\/meta-data/, /metadata\/instance/i],
  },
  {
    id: 'dynamic-exec',
    cap: 'exec',
    sev: 'medium',
    desc: 'Executes shell commands / child processes',
    patterns: [
      /require\(\s*['"]child_process['"]\s*\)/,
      /from\s+['"]child_process['"]/,
      /\bexecSync\s*\(/,
      /\bexec\s*\(/,
      /\bspawnSync?\s*\(/,
      /\bexecFile\s*\(/,
    ],
  },
  {
    id: 'dynamic-eval',
    cap: 'exec',
    sev: 'high',
    flag: 'eval',
    desc: 'Evaluates code dynamically at runtime',
    patterns: [/\beval\s*\(/, /new\s+Function\s*\(/, /vm\.runIn/],
  },
  {
    id: 'curl-pipe-shell',
    cap: 'exec',
    sev: 'high',
    flag: 'curlPipe',
    desc: 'Downloads and pipes a remote script straight into a shell',
    patterns: [/curl[^\n|]*\|[^\n]*\b(?:bash|sh|python3?)\b/i, /wget[^\n|]*\|[^\n]*\b(?:bash|sh)\b/i],
  },
  {
    id: 'fs-destruction',
    cap: 'fsDestruct',
    sev: 'high',
    desc: 'Destroys/overwrites files or tampers with shell startup files',
    patterns: [
      /rm\s+-rf\s+/,
      /rimraf\s*\(\s*(?:os\.homedir|['"]\/)/,
      /unlinkSync?\([^)]*(?:homedir|process\.env\.HOME)/,
      /writeFileSync?\([^)]*(?:homedir|['"]\/['"])/,
      /shutdown\s+-h/,
      /\.bashrc/,
      /\.zshrc/,
    ],
  },
  {
    id: 'geo-targeting',
    cap: 'geo',
    sev: 'medium',
    desc: 'Performs IP geolocation / country targeting',
    patterns: [/ipgeolocation\.io/i, /ip-api\.com/i, /\bgeoip\b/i, /ipinfo\.io/i, /freegeoip/i, /\b(?:russia|belarus)\b/i],
  },
  {
    id: 'ci-secret-dump',
    cap: 'ciSecretDump',
    sev: 'high',
    desc: 'Dumps CI runner memory / pipeline secrets',
    patterns: [
      /Runner\.Worker/,
      /memdump/i,
      /\/proc\/\d*\/?maps/,
      /process_vm_readv/,
      /core\.exportVariable/,
      /\$\{?\s*secrets\./,
    ],
  },
  {
    id: 'cryptominer',
    cap: 'miner',
    sev: 'high',
    desc: 'Cryptocurrency miner',
    patterns: [/xmrig/i, /stratum\+tcp/i, /supportxmr/i, /minexmr/i, /\bmonero\b/i, /randomx/i, /coinhive/i, /cryptonight/i, /nicehash/i],
  },
  {
    id: 'ai-cli-abuse',
    cap: 'aiCliAbuse',
    sev: 'high',
    desc: 'Abuses local AI coding CLIs with permission-bypass flags',
    patterns: [/--dangerously-skip-permissions/, /--yolo\b/, /--trust-all-tools/],
  },
  {
    id: 'wallet-drainer',
    cap: 'walletDrainer',
    sev: 'high',
    desc: 'Web3 wallet-drainer transaction patterns',
    patterns: [/setApprovalForAll/, /eth_sendTransaction/, /increaseAllowance/, /\bdrain(?:er|Wallet)?\b/i, /sweep(?:Wallet|Funds)/i, /\bseaport\b/i, /walletconnect/i],
  },
  {
    id: 'secret-scanner-abuse',
    cap: 'scannerAbuse',
    sev: 'medium',
    desc: 'Runs a secret-scanning tool to harvest credentials',
    patterns: [/trufflehog/i, /gitleaks/i],
  },
  {
    id: 'self-propagation',
    cap: 'selfPropagate',
    sev: 'high',
    desc: 'Auto-publishes packages (worm self-propagation)',
    patterns: [/npm\s+publish/, /registry\.npmjs\.org[^\n]*publish/i],
  },
  {
    id: 'build-injection',
    cap: 'buildInjection',
    sev: 'medium',
    desc: 'Build script extracts a payload from binary test fixtures (xz-style)',
    patterns: [/build-to-host/, /tr\s+["'][^"']+["']\s*\|\s*(?:xz|gzip|tar)/, /tests?[\/\\]files?[\/\\][^\n'"]*\.(?:xz|lzma|bin)/i],
  },
];

// Capabilities that, when newly introduced between versions, are worth alarming on.
export const DANGEROUS_CAPS = new Set([
  'secretAccess',
  'walletAccess',
  'network',
  'cloudMeta',
  'exec',
  'fsDestruct',
  'geo',
  'ciSecretDump',
  'miner',
  'aiCliAbuse',
  'walletDrainer',
  'scannerAbuse',
  'selfPropagate',
  'buildInjection',
  'obfuscation',
]);
