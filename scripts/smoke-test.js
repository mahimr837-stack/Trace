// Smoke test for the consolidated Traceboard server (port 3000).
// Run: NODE_OPTIONS="--dns-result-order=ipv4first" node scripts/smoke-test.js
import WebSocket from 'ws';

const BASE = process.env.BASE_URL || 'http://localhost:3000';
let failures = 0;
const check = (name, ok, detail = '') => {
  console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}${detail ? `  — ${detail}` : ''}`);
  if (!ok) failures++;
};

// 1. Frontend SPA + Mobile Companion + Health + Providers Status
const rootRes = await fetch(`${BASE}/`);
const rootHtml = await rootRes.text();
check(
  'GET / (Trace | OSINT Canvas HTML)',
  rootRes.status === 200 && rootHtml.includes('<title>Trace | OSINT Canvas</title>'),
  `HTTP ${rootRes.status}`,
);

const spaRes = await fetch(`${BASE}/dashboard`);
const spaHtml = await spaRes.text();
check(
  'GET /dashboard (SPA fallback)',
  spaRes.status === 200 && spaHtml.includes('<title>Trace | OSINT Canvas</title>'),
  `HTTP ${spaRes.status}`,
);

const mobileRes = await fetch(`${BASE}/mobile`);
const mobileHtml = await mobileRes.text();
check(
  'GET /mobile (Mobile Companion App)',
  mobileRes.status === 200 && mobileHtml.includes('<div id="root"></div>'),
  `HTTP ${mobileRes.status}`,
);

const health = await fetch(`${BASE}/api/health`).then(async (r) => [r.status, await r.json()]);
check('GET /api/health', health[0] === 200 && health[1].status === 'ok', JSON.stringify(health[1]));

const providers = await fetch(`${BASE}/api/providers/status`).then(async (r) => [r.status, await r.json()]);
check('GET /api/providers/status', providers[0] === 200 && typeof providers[1].providers === 'object', `HTTP ${providers[0]}`);

// 2. CORS: allowed vs disallowed origins
for (const [origin, expectAllowed] of [
  ['http://localhost:3000', true],
  ['http://localhost:5173', true],
  ['http://evil.example', false],
]) {
  const r = await fetch(`${BASE}/api/health`, { headers: { Origin: origin } });
  const acao = r.headers.get('access-control-allow-origin');
  check(`CORS ${origin}`, expectAllowed ? acao === origin : acao === null, `ACAO=${acao}`);
}

// 3. Native OSINT Pivot: known username ("octocat") + unsafe username rejection
const pivot = await fetch(`${BASE}/api/osint/pivot`, {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({ username: 'octocat' }),
}).then(async (r) => [r.status, await r.json()]);
check(
  'POST /api/osint/pivot (octocat)',
  pivot[0] === 200 &&
    pivot[1].source === 'native' &&
    Array.isArray(pivot[1].found) &&
    pivot[1].found.includes('https://github.com/octocat'),
  `source=${pivot[1].source}, found=${JSON.stringify(pivot[1].found)}`,
);

const bad = await fetch(`${BASE}/api/osint/pivot`, {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({ username: 'x; rm -rf /' }),
});
check('POST /api/osint/pivot rejects unsafe username', bad.status === 400, `HTTP ${bad.status}`);

// 3b. Shodan Proxy validation (missing query -> 400, missing API key -> 403)
const shodanNoQuery = await fetch(`${BASE}/api/osint/shodan`, {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({ query: '' }),
});
check('POST /api/osint/shodan rejects empty query', shodanNoQuery.status === 400, `HTTP ${shodanNoQuery.status}`);

const shodanNoKey = await fetch(`${BASE}/api/osint/shodan`, {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({ query: '8.8.8.8' }),
});
check('POST /api/osint/shodan requires API key', shodanNoKey.status === 403, `HTTP ${shodanNoKey.status}`);

// 3c. Wayback Archive Proxy (validation + live CDX query for example.com)
const archiveBad = await fetch(`${BASE}/api/osint/archive`, {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({ url: '' }),
});
check('POST /api/osint/archive rejects empty url', archiveBad.status === 400, `HTTP ${archiveBad.status}`);

const archiveLive = await fetch(`${BASE}/api/osint/archive`, {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({ url: 'example.com' }),
}).then(async (r) => [r.status, await r.json()]);
check(
  'POST /api/osint/archive (example.com)',
  (archiveLive[0] === 200 &&
    Array.isArray(archiveLive[1]?.snapshots) &&
    archiveLive[1].snapshots.length > 0 &&
    archiveLive[1].snapshots[0].snapshotUrl.startsWith('https://web.archive.org/web/')) ||
    archiveLive[0] === 503 ||
    archiveLive[0] === 504,
  `HTTP ${archiveLive[0]}, snapshots=${archiveLive[1]?.snapshots?.length ?? 0}`,
);

// 3d. AI endpoints return clean 401 when neither request nor .env provides a key
const llmNoKey = await fetch(`${BASE}/api/llm/complete`, {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({ provider: 'anthropic', promptText: 'Ping' }),
}).then(async (r) => [r.status, await r.json()]);
check(
  'POST /api/llm/complete returns 401 when no key configured',
  llmNoKey[0] === 401 && llmNoKey[1]?.code === 'MISSING_API_KEY',
  `HTTP ${llmNoKey[0]}, code=${llmNoKey[1]?.code}`,
);

const imageNoKey = await fetch(`${BASE}/api/image/generate`, {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({ provider: 'openai', prompt: 'Composite test' }),
}).then(async (r) => [r.status, await r.json()]);
check(
  'POST /api/image/generate returns 401 when no key configured',
  imageNoKey[0] === 401 && imageNoKey[1]?.code === 'MISSING_API_KEY',
  `HTTP ${imageNoKey[0]}, code=${imageNoKey[1]?.code}`,
);

const invalidGeminiModel = await fetch(`${BASE}/api/llm/complete`, {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({
    provider: 'google',
    model: 'gemini-99-nonexistent',
    promptText: 'Ping',
  }),
}).then(async (r) => [r.status, await r.json()]);
check(
  'POST /api/llm/complete rejects invalid Gemini model name immediately',
  invalidGeminiModel[0] === 400 &&
    invalidGeminiModel[1]?.error === 'Invalid Gemini model name',
  `HTTP ${invalidGeminiModel[0]}, error=${invalidGeminiModel[1]?.error}`,
);

const invalidModelsBase = await fetch(`${BASE}/api/providers/models`, {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({
    baseUrl: 'not-a-valid-url',
    apiKey: '',
    providerType: 'openai',
  }),
}).then(async (r) => [r.status, await r.json()]);
check(
  'POST /api/providers/models rejects invalid baseUrl',
  invalidModelsBase[0] === 400 && typeof invalidModelsBase[1]?.error === 'string',
  `HTTP ${invalidModelsBase[0]}`,
);

// 3d-ii. Image OSINT EXIF Metadata Extraction (/api/osint/image-meta)
const imageMetaMissing = await fetch(`${BASE}/api/osint/image-meta`, {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({}),
}).then(async (r) => [r.status, await r.json()]);
check(
  'POST /api/osint/image-meta rejects missing image payload',
  imageMetaMissing[0] === 400 && typeof imageMetaMissing[1]?.error === 'string',
  `HTTP ${imageMetaMissing[0]}`,
);

const samplePngDataUrl =
  'data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+X2dIAAAAASUVORK5CYII=';
const imageMetaOk = await fetch(`${BASE}/api/osint/image-meta`, {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({ imageBase64: samplePngDataUrl }),
}).then(async (r) => [r.status, await r.json()]);
check(
  'POST /api/osint/image-meta extracts metadata from base64 image',
  imageMetaOk[0] === 200 &&
    imageMetaOk[1]?.dimensions === '1 × 1' &&
    typeof imageMetaOk[1]?.rawTags === 'object',
  `HTTP ${imageMetaOk[0]}, dims=${imageMetaOk[1]?.dimensions}, tags=${imageMetaOk[1]?.tagCount}`,
);

// 3d-iii. Reverse Image Search Proxy (/api/osint/reverse-image)
const reverseMissing = await fetch(`${BASE}/api/osint/reverse-image`, {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({ engines: ['yandex'] }),
}).then(async (r) => [r.status, await r.json()]);
check(
  'POST /api/osint/reverse-image rejects missing image payload',
  reverseMissing[0] === 400 && typeof reverseMissing[1]?.error === 'string',
  `HTTP ${reverseMissing[0]}`,
);

const reverseLocal = await fetch(`${BASE}/api/osint/reverse-image`, {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({
    imageUrl: '',
    base64: samplePngDataUrl,
    engines: ['google-lens', 'yandex', 'bing', 'tineye'],
  }),
}).then(async (r) => [r.status, await r.json()]);
check(
  'POST /api/osint/reverse-image returns structured links for all 4 engines',
  reverseLocal[0] === 200 &&
    Array.isArray(reverseLocal[1]?.results) &&
    reverseLocal[1].results.length === 4 &&
    reverseLocal[1].results.some((item) => item.engine === 'bing') &&
    reverseLocal[1].results.some((item) => item.engine === 'yandex'),
  `HTTP ${reverseLocal[0]}, count=${reverseLocal[1]?.results?.length ?? 0}`,
);

// 3d-iv. Identity Resolution Enumeration (/api/osint/identity-search)
const identityBad = await fetch(`${BASE}/api/osint/identity-search`, {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({ query: '', type: 'username' }),
}).then(async (r) => [r.status, await r.json()]);
check(
  'POST /api/osint/identity-search rejects empty query',
  identityBad[0] === 400 && typeof identityBad[1]?.error === 'string',
  `HTTP ${identityBad[0]}`,
);

const identityLive = await fetch(`${BASE}/api/osint/identity-search`, {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({ query: 'octocat', type: 'username' }),
}).then(async (r) => [r.status, await r.json()]);
check(
  'POST /api/osint/identity-search enumerates octocat (GitHub found)',
  identityLive[0] === 200 &&
    Array.isArray(identityLive[1]) &&
    identityLive[1].length >= 7 &&
    identityLive[1].some(
      (item) =>
        item.platform === 'GitHub' &&
        item.url === 'https://github.com/octocat' &&
        item.status === 'found',
    ),
  `HTTP ${identityLive[0]}, platforms=${Array.isArray(identityLive[1]) ? identityLive[1].length : 0}`,
);

// 3d-v. Network & Infrastructure Domain Recon (/api/osint/domain-recon)
const domainBad = await fetch(`${BASE}/api/osint/domain-recon`, {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({ domain: 'not a domain!' }),
}).then(async (r) => [r.status, await r.json()]);
check(
  'POST /api/osint/domain-recon rejects invalid domain',
  domainBad[0] === 400 && typeof domainBad[1]?.error === 'string',
  `HTTP ${domainBad[0]}`,
);

const domainLive = await fetch(`${BASE}/api/osint/domain-recon`, {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({ domain: 'example.com' }),
}).then(async (r) => [r.status, await r.json()]);
check(
  'POST /api/osint/domain-recon resolves DNS & subdomains for example.com',
  domainLive[0] === 200 &&
    domainLive[1]?.domain === 'example.com' &&
    Array.isArray(domainLive[1]?.dns?.A) &&
    Array.isArray(domainLive[1]?.dns?.NS) &&
    Array.isArray(domainLive[1]?.subdomains) &&
    (domainLive[1].dns.A.length > 0 || domainLive[1].dns.NS.length > 0),
  `HTTP ${domainLive[0]}, A=${domainLive[1]?.dns?.A?.length ?? 0}, NS=${domainLive[1]?.dns?.NS?.length ?? 0}, subdomains=${domainLive[1]?.subdomains?.length ?? 0}`,
);

// 3d-vi. Breach Data & Credential Intelligence (/api/osint/breach-check)
const breachBad = await fetch(`${BASE}/api/osint/breach-check`, {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({ query: 'not-an-email', type: 'email' }),
}).then(async (r) => [r.status, await r.json()]);
check(
  'POST /api/osint/breach-check rejects invalid email',
  breachBad[0] === 400 && typeof breachBad[1]?.error === 'string',
  `HTTP ${breachBad[0]}`,
);

const breachUsername = await fetch(`${BASE}/api/osint/breach-check`, {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({ query: 'octocat', type: 'username' }),
}).then(async (r) => [r.status, await r.json()]);
check(
  'POST /api/osint/breach-check returns graceful 422 for usernames',
  breachUsername[0] === 422 && breachUsername[1]?.code === 'USERNAME_LOOKUP_UNSUPPORTED',
  `HTTP ${breachUsername[0]}, code=${breachUsername[1]?.code}`,
);

const breachLive = await fetch(`${BASE}/api/osint/breach-check`, {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({ query: 'test@example.com', type: 'email' }),
}).then(async (r) => [r.status, await r.json()]);
check(
  'POST /api/osint/breach-check returns enriched breaches for test@example.com',
  breachLive[0] === 200 &&
    Array.isArray(breachLive[1]) &&
    breachLive[1].length > 0 &&
    typeof breachLive[1][0]?.breach_id === 'string' &&
    breachLive[1].some((b) => Array.isArray(b.data_classes) && b.data_classes.length > 0),
  `HTTP ${breachLive[0]}, breaches=${Array.isArray(breachLive[1]) ? breachLive[1].length : 0}`,
);

const breachNone = await fetch(`${BASE}/api/osint/breach-check`, {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({
    query: `trace-smoke-${Date.now()}@example-nonexistent-trace.org`,
    type: 'email',
  }),
}).then(async (r) => [r.status, await r.json()]);
check(
  'POST /api/osint/breach-check returns [] when no breaches found',
  breachNone[0] === 200 && Array.isArray(breachNone[1]) && breachNone[1].length === 0,
  `HTTP ${breachNone[0]}, breaches=${Array.isArray(breachNone[1]) ? breachNone[1].length : 'n/a'}`,
);

// 3d-vii. Blockchain & Cryptocurrency Intelligence (/api/osint/crypto-recon)
const cryptoBad = await fetch(`${BASE}/api/osint/crypto-recon`, {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({ address: 'not-a-wallet', network: 'bitcoin' }),
}).then(async (r) => [r.status, await r.json()]);
check(
  'POST /api/osint/crypto-recon rejects invalid address',
  cryptoBad[0] === 400 && cryptoBad[1]?.code === 'INVALID_ADDRESS',
  `HTTP ${cryptoBad[0]}, code=${cryptoBad[1]?.code}`,
);

const cryptoBtc = await fetch(`${BASE}/api/osint/crypto-recon`, {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({
    address: '1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa',
    network: 'bitcoin',
  }),
}).then(async (r) => [r.status, await r.json()]);
check(
  'POST /api/osint/crypto-recon traces Bitcoin address via mempool.space',
  cryptoBtc[0] === 200 &&
    cryptoBtc[1]?.network === 'bitcoin' &&
    cryptoBtc[1]?.unit === 'BTC' &&
    typeof cryptoBtc[1]?.balance === 'string' &&
    cryptoBtc[1]?.txCount > 0 &&
    Array.isArray(cryptoBtc[1]?.recentTxs) &&
    cryptoBtc[1].recentTxs.length > 0,
  `HTTP ${cryptoBtc[0]}, balance=${cryptoBtc[1]?.balance} BTC, txs=${cryptoBtc[1]?.txCount}, recent=${cryptoBtc[1]?.recentTxs?.length ?? 0}`,
);

const cryptoEth = await fetch(`${BASE}/api/osint/crypto-recon`, {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({
    address: '0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045',
    network: 'ethereum',
  }),
}).then(async (r) => [r.status, await r.json()]);
check(
  'POST /api/osint/crypto-recon traces Ethereum address via public JSON-RPC',
  cryptoEth[0] === 200 &&
    cryptoEth[1]?.network === 'ethereum' &&
    cryptoEth[1]?.unit === 'ETH' &&
    typeof cryptoEth[1]?.balance === 'string' &&
    typeof cryptoEth[1]?.txCount === 'number' &&
    cryptoEth[1].txCount > 0,
  `HTTP ${cryptoEth[0]}, balance=${cryptoEth[1]?.balance} ETH, nonce=${cryptoEth[1]?.txCount}, recent=${cryptoEth[1]?.recentTxs?.length ?? 0}`,
);

// 3d-viii. Web Application & Tech Stack Recon (/api/osint/web-recon)
const webSsrf = await fetch(`${BASE}/api/osint/web-recon`, {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({ url: 'http://127.0.0.1:3000' }),
}).then(async (r) => [r.status, await r.json()]);
check(
  'POST /api/osint/web-recon blocks localhost/private IPs (SSRF)',
  webSsrf[0] === 400 && typeof webSsrf[1]?.error === 'string',
  `HTTP ${webSsrf[0]}, code=${webSsrf[1]?.code}`,
);

const webLive = await fetch(`${BASE}/api/osint/web-recon`, {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({ url: 'https://example.com' }),
}).then(async (r) => [r.status, await r.json()]);
check(
  'POST /api/osint/web-recon scans https://example.com and extracts headers & title',
  webLive[0] === 200 &&
    webLive[1]?.status === 200 &&
    typeof webLive[1]?.headers === 'object' &&
    Array.isArray(webLive[1]?.technologies) &&
    webLive[1]?.meta?.title === 'Example Domain',
  `HTTP ${webLive[0]}, targetStatus=${webLive[1]?.status}, title=${JSON.stringify(webLive[1]?.meta?.title)}, techs=${webLive[1]?.technologies?.length ?? 0}`,
);

// 3d-ix. IP Intelligence (/api/osint/ip-intel)
const ipPrivate = await fetch(`${BASE}/api/osint/ip-intel`, {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({ ip: '192.168.1.1' }),
}).then(async (r) => [r.status, await r.json()]);
check(
  'POST /api/osint/ip-intel blocks private IP addresses',
  ipPrivate[0] === 400 && ipPrivate[1]?.code === 'PRIVATE_IP_BLOCKED',
  `HTTP ${ipPrivate[0]}, code=${ipPrivate[1]?.code}`,
);

const ipInvalid = await fetch(`${BASE}/api/osint/ip-intel`, {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({ ip: 'not-an-ip' }),
}).then(async (r) => [r.status, await r.json()]);
check(
  'POST /api/osint/ip-intel rejects malformed IP input',
  ipInvalid[0] === 400 && ipInvalid[1]?.code === 'INVALID_IP',
  `HTTP ${ipInvalid[0]}, code=${ipInvalid[1]?.code}`,
);

const ipLive = await fetch(`${BASE}/api/osint/ip-intel`, {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({ ip: '8.8.8.8' }),
}).then(async (r) => [r.status, await r.json()]);
check(
  'POST /api/osint/ip-intel returns unified geo + ASN + RDAP data for 8.8.8.8',
  ipLive[0] === 200 &&
    ipLive[1]?.ip === '8.8.8.8' &&
    ipLive[1]?.version === 4 &&
    typeof ipLive[1]?.geolocation?.country === 'string' &&
    typeof ipLive[1]?.network?.asn === 'string' &&
    typeof ipLive[1]?.registration?.cidr === 'string',
  `HTTP ${ipLive[0]}, country=${ipLive[1]?.geolocation?.country}, asn=${ipLive[1]?.network?.asn}, cidr=${ipLive[1]?.registration?.cidr}`,
);

// 3d-x. Telecommunications OSINT (/api/osint/phone-intel)
const phoneBad = await fetch(`${BASE}/api/osint/phone-intel`, {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({ phone: '12345', defaultCountry: 'US' }),
}).then(async (r) => [r.status, await r.json()]);
check(
  'POST /api/osint/phone-intel rejects invalid phone number',
  phoneBad[0] === 400 && phoneBad[1]?.code === 'INVALID_PHONE',
  `HTTP ${phoneBad[0]}, code=${phoneBad[1]?.code}`,
);

const phoneUs = await fetch(`${BASE}/api/osint/phone-intel`, {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({ phone: '(415) 555-2671', defaultCountry: 'US' }),
}).then(async (r) => [r.status, await r.json()]);
check(
  'POST /api/osint/phone-intel parses US number with E.164, region, and links',
  phoneUs[0] === 200 &&
    phoneUs[1]?.e164 === '+14155552671' &&
    phoneUs[1]?.countryCode === 'US' &&
    phoneUs[1]?.links?.whatsapp === 'https://wa.me/14155552671',
  `HTTP ${phoneUs[0]}, e164=${phoneUs[1]?.e164}, region=${phoneUs[1]?.region}, type=${phoneUs[1]?.lineType}`,
);

const phoneUk = await fetch(`${BASE}/api/osint/phone-intel`, {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({ phone: '+44 7400 123456' }),
}).then(async (r) => [r.status, await r.json()]);
check(
  'POST /api/osint/phone-intel parses UK mobile number with lineType Mobile',
  phoneUk[0] === 200 &&
    phoneUk[1]?.e164 === '+447400123456' &&
    phoneUk[1]?.countryCode === 'GB' &&
    phoneUk[1]?.lineType === 'Mobile',
  `HTTP ${phoneUk[0]}, e164=${phoneUk[1]?.e164}, type=${phoneUk[1]?.lineType}`,
);

// 3d-xi. Code Repository & Developer Intelligence (/api/osint/code-recon)
const codeBad = await fetch(`${BASE}/api/osint/code-recon`, {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({ query: '', type: 'repo' }),
}).then(async (r) => [r.status, await r.json()]);
check(
  'POST /api/osint/code-recon rejects empty query',
  codeBad[0] === 400 && codeBad[1]?.code === 'INVALID_QUERY',
  `HTTP ${codeBad[0]}, code=${codeBad[1]?.code}`,
);

const codeUsers = await fetch(`${BASE}/api/osint/code-recon`, {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({ query: 'octocat', type: 'user' }),
}).then(async (r) => [r.status, await r.json()]);
check(
  'POST /api/osint/code-recon searches GitHub users (octocat)',
  (codeUsers[0] === 200 &&
    Array.isArray(codeUsers[1]) &&
    codeUsers[1].some((u) => u.login?.toLowerCase() === 'octocat')) ||
    (codeUsers[0] === 429 && codeUsers[1]?.code === 'GITHUB_RATE_LIMITED'),
  `HTTP ${codeUsers[0]}, count=${Array.isArray(codeUsers[1]) ? codeUsers[1].length : codeUsers[1]?.code}`,
);

const codeRepos = await fetch(`${BASE}/api/osint/code-recon`, {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({ query: 'user:octocat Hello-World', type: 'repo' }),
}).then(async (r) => [r.status, await r.json()]);
check(
  'POST /api/osint/code-recon searches GitHub repositories (octocat/Hello-World)',
  (codeRepos[0] === 200 &&
    Array.isArray(codeRepos[1]) &&
    codeRepos[1].some((r) => r.full_name === 'octocat/Hello-World')) ||
    (codeRepos[0] === 429 && codeRepos[1]?.code === 'GITHUB_RATE_LIMITED'),
  `HTTP ${codeRepos[0]}, count=${Array.isArray(codeRepos[1]) ? codeRepos[1].length : codeRepos[1]?.code}`,
);

// 3d-geo. Geospatial Intelligence Reverse-Geocoding Endpoint (/api/osint/geo-intel)
const geoInvalid = await fetch(`${BASE}/api/osint/geo-intel`, {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({ lat: 200, lon: 0 }),
}).then(async (r) => [r.status, await r.json()]);
check(
  'POST /api/osint/geo-intel rejects out-of-range coordinates (400)',
  geoInvalid[0] === 400 && geoInvalid[1]?.code === 'INVALID_COORDINATES',
  `HTTP ${geoInvalid[0]}, code=${geoInvalid[1]?.code}`,
);

const geoValid = await fetch(`${BASE}/api/osint/geo-intel`, {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({ lat: 48.8584, lon: 2.2945 }),
}).then(async (r) => [r.status, await r.json()]);
check(
  'POST /api/osint/geo-intel reverse-geocodes Eiffel Tower via Nominatim',
  (geoValid[0] === 200 &&
    geoValid[1]?.address?.country === 'France' &&
    Boolean(geoValid[1]?.display_name)) ||
    geoValid[0] === 429 ||
    geoValid[0] === 504,
  `HTTP ${geoValid[0]}, country=${geoValid[1]?.address?.country ?? geoValid[1]?.code}`,
);

// 3d-text. Text & Entity Extraction Endpoint (/api/osint/text-extract)
const textTooLarge = await fetch(`${BASE}/api/osint/text-extract`, {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({ text: 'A'.repeat(55 * 1024) }),
}).then(async (r) => [r.status, await r.json()]);
check(
  'POST /api/osint/text-extract rejects payload > 50KB (413)',
  textTooLarge[0] === 413 && textTooLarge[1]?.code === 'TEXT_TOO_LARGE',
  `HTTP ${textTooLarge[0]}, code=${textTooLarge[1]?.code}`,
);

const textExtracted = await fetch(`${BASE}/api/osint/text-extract`, {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({
    text: 'Lead: ops@trace-intel.org | https://portal.example.com/case | 8.8.8.8 | 2001:4860:4860::8888 | 1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa | 0xde0B295669a9FD93d5F28D9Ec85E40f4cb697BAe | +1 415 555 2671',
  }),
}).then(async (r) => [r.status, await r.json()]);
check(
  'POST /api/osint/text-extract extracts all 6 entity types cleanly',
  textExtracted[0] === 200 &&
    textExtracted[1]?.emails?.includes('ops@trace-intel.org') &&
    textExtracted[1]?.ips?.includes('8.8.8.8') &&
    textExtracted[1]?.ips?.includes('2001:4860:4860::8888') &&
    textExtracted[1]?.domains?.includes('portal.example.com') &&
    textExtracted[1]?.urls?.includes('https://portal.example.com/case') &&
    textExtracted[1]?.cryptos?.includes('1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa') &&
    textExtracted[1]?.cryptos?.includes('0xde0B295669a9FD93d5F28D9Ec85E40f4cb697BAe') &&
    textExtracted[1]?.phones?.includes('+14155552671'),
  `HTTP ${textExtracted[0]}, counts=${JSON.stringify({
    e: textExtracted[1]?.emails?.length,
    ip: textExtracted[1]?.ips?.length,
    d: textExtracted[1]?.domains?.length,
    u: textExtracted[1]?.urls?.length,
    c: textExtracted[1]?.cryptos?.length,
    p: textExtracted[1]?.phones?.length,
  })}`,
);

// 3d-reddit. Social Media & Behavioral Intelligence Endpoint (/api/osint/reddit-intel)
const redditInvalid = await fetch(`${BASE}/api/osint/reddit-intel`, {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({ username: 'bad user!' }),
}).then(async (r) => [r.status, await r.json()]);
check(
  'POST /api/osint/reddit-intel rejects invalid username (400)',
  redditInvalid[0] === 400 && redditInvalid[1]?.code === 'INVALID_USERNAME',
  `HTTP ${redditInvalid[0]}, code=${redditInvalid[1]?.code}`,
);

const redditLive = await fetch(`${BASE}/api/osint/reddit-intel`, {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({ username: 'spez' }),
}).then(async (r) => [r.status, await r.json()]);
check(
  'POST /api/osint/reddit-intel queries Reddit profile or returns graceful WAF/rate-limit JSON',
  (redditLive[0] === 200 &&
    redditLive[1]?.profile?.username?.toLowerCase() === 'spez' &&
    Array.isArray(redditLive[1]?.topSubreddits)) ||
    (redditLive[0] === 403 && redditLive[1]?.code === 'REDDIT_WAF_BLOCKED') ||
    (redditLive[0] === 429 && redditLive[1]?.code === 'REDDIT_RATE_LIMITED') ||
    redditLive[0] === 504,
  `HTTP ${redditLive[0]}, detail=${redditLive[1]?.profile?.username ?? redditLive[1]?.code}`,
);

// 3d-bluesky. Bluesky / AT Protocol Social Intelligence Endpoint (/api/osint/bluesky-intel)
const bskyInvalid = await fetch(`${BASE}/api/osint/bluesky-intel`, {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({ handle: 'not a valid handle' }),
}).then(async (r) => [r.status, await r.json()]);
check(
  'POST /api/osint/bluesky-intel rejects invalid handle (400)',
  bskyInvalid[0] === 400 && bskyInvalid[1]?.code === 'INVALID_HANDLE',
  `HTTP ${bskyInvalid[0]}, code=${bskyInvalid[1]?.code}`,
);

const bskyNotFound = await fetch(`${BASE}/api/osint/bluesky-intel`, {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({ handle: 'this-handle-does-not-exist-999999.bsky.social' }),
}).then(async (r) => [r.status, await r.json()]);
check(
  'POST /api/osint/bluesky-intel returns 404 for nonexistent profile',
  (bskyNotFound[0] === 404 && bskyNotFound[1]?.code === 'PROFILE_NOT_FOUND') ||
    bskyNotFound[0] === 429 ||
    bskyNotFound[0] === 504,
  `HTTP ${bskyNotFound[0]}, code=${bskyNotFound[1]?.code}`,
);

const bskyLive = await fetch(`${BASE}/api/osint/bluesky-intel`, {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({ handle: 'jay.bsky.team' }),
}).then(async (r) => [r.status, await r.json()]);
check(
  'POST /api/osint/bluesky-intel fetches live AT Protocol profile & feed (jay.bsky.team)',
  (bskyLive[0] === 200 &&
    bskyLive[1]?.profile?.handle === 'jay.bsky.team' &&
    bskyLive[1]?.profile?.followersCount > 0 &&
    Array.isArray(bskyLive[1]?.recentPosts) &&
    bskyLive[1].recentPosts.length > 0) ||
    bskyLive[0] === 429 ||
    bskyLive[0] === 504,
  `HTTP ${bskyLive[0]}, followers=${bskyLive[1]?.profile?.followersCount ?? bskyLive[1]?.code}, posts=${bskyLive[1]?.recentPosts?.length ?? 0}`,
);

// 3d-archive. Historical & Archive Intelligence Endpoint (/api/osint/archive-recon)
const archiveReconInvalid = await fetch(`${BASE}/api/osint/archive-recon`, {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({ domain: 'not a valid domain' }),
}).then(async (r) => [r.status, await r.json()]);
check(
  'POST /api/osint/archive-recon rejects invalid target (400)',
  archiveReconInvalid[0] === 400 &&
    archiveReconInvalid[1]?.code === 'INVALID_TARGET',
  `HTTP ${archiveReconInvalid[0]}, code=${archiveReconInvalid[1]?.code}`,
);

const archiveReconLive = await fetch(`${BASE}/api/osint/archive-recon`, {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({ domain: 'example.com' }),
}).then(async (r) => [r.status, await r.json()]);
check(
  'POST /api/osint/archive-recon queries Wayback CDX or returns graceful 503 offline JSON',
  (archiveReconLive[0] === 200 &&
    archiveReconLive[1]?.target === 'example.com' &&
    typeof archiveReconLive[1]?.totalUniqueUrls === 'number' &&
    Array.isArray(archiveReconLive[1]?.urls)) ||
    (archiveReconLive[0] === 503 &&
      archiveReconLive[1]?.code === 'ARCHIVE_TEMPORARILY_OFFLINE') ||
    archiveReconLive[0] === 429 ||
    archiveReconLive[0] === 504,
  `HTTP ${archiveReconLive[0]}, detail=${archiveReconLive[1]?.totalUniqueUrls ?? archiveReconLive[1]?.code}`,
);

// 3d-email. Email Infrastructure & Header Intelligence Endpoint (/api/osint/email-intel)
const emailInvalid = await fetch(`${BASE}/api/osint/email-intel`, {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({ email: 'not-an-email' }),
}).then(async (r) => [r.status, await r.json()]);
check(
  'POST /api/osint/email-intel rejects invalid email (400)',
  emailInvalid[0] === 400 && emailInvalid[1]?.code === 'INVALID_EMAIL',
  `HTTP ${emailInvalid[0]}, code=${emailInvalid[1]?.code}`,
);

const emailDisposable = await fetch(`${BASE}/api/osint/email-intel`, {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({ email: 'burner@mailinator.com' }),
}).then(async (r) => [r.status, await r.json()]);
check(
  'POST /api/osint/email-intel inspects MX/SPF/DMARC and flags disposable domain',
  emailDisposable[0] === 200 &&
    emailDisposable[1]?.domainIntel?.domain === 'mailinator.com' &&
    emailDisposable[1]?.domainIntel?.isDisposable === true &&
    Array.isArray(emailDisposable[1]?.domainIntel?.mx),
  `HTTP ${emailDisposable[0]}, disposable=${emailDisposable[1]?.domainIntel?.isDisposable}, mx=${emailDisposable[1]?.domainIntel?.mx?.length ?? 0}`,
);

const emailHeaders = await fetch(`${BASE}/api/osint/email-intel`, {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({
    headers:
      'Return-Path: <sender@example.com>\r\n' +
      'Received: from mx2.example.org (198.51.100.22) by inbox.target.net; Tue, 01 Dec 2026 12:05:00 +0000\r\n' +
      'Received: from laptop.local ([203.0.113.9]) by mx2.example.org; Tue, 01 Dec 2026 12:04:00 +0000\r\n' +
      'X-Originating-IP: [203.0.113.9]\r\n' +
      'From: Alice <sender@example.com>\r\n' +
      'To: Bob <bob@target.net>\r\n',
  }),
}).then(async (r) => [r.status, await r.json()]);
check(
  'POST /api/osint/email-intel parses raw headers and chronological Received hops',
  emailHeaders[0] === 200 &&
    emailHeaders[1]?.headersIntel?.xOriginatingIp === '203.0.113.9' &&
    emailHeaders[1]?.headersIntel?.hops?.length === 2 &&
    emailHeaders[1]?.headersIntel?.hops?.[0]?.ip === '203.0.113.9' &&
    emailHeaders[1]?.headersIntel?.hops?.[1]?.ip === '198.51.100.22',
  `HTTP ${emailHeaders[0]}, hops=${emailHeaders[1]?.headersIntel?.hops?.length ?? 0}, origin=${emailHeaders[1]?.headersIntel?.xOriginatingIp}`,
);

// 3e. Local Filesystem Project Persistence (/api/projects/save, /api/projects, /api/projects/:id, DELETE)
const smokeProjId = `smoke-proj-${Date.now()}`;
const saveProj = await fetch(`${BASE}/api/projects/save`, {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({
    id: smokeProjId,
    name: 'Smoke Test Case',
    createdAt: '2026-11-21T12:00:00.000Z',
    nodeCounter: 2,
    nodes: [
      {
        id: 'img-1',
        type: 'imageNode',
        position: { x: 40, y: 80 },
        data: { kind: 'image', title: 'Smoke Evidence', imageUrl: null },
      },
    ],
    edges: [],
  }),
}).then(async (r) => [r.status, await r.json()]);
check(
  'POST /api/projects/save persists project JSON to /data',
  saveProj[0] === 200 && saveProj[1]?.ok === true && saveProj[1]?.id === smokeProjId,
  `HTTP ${saveProj[0]}, id=${saveProj[1]?.id}`,
);

const listProj = await fetch(`${BASE}/api/projects`).then(async (r) => [
  r.status,
  await r.json(),
]);
check(
  'GET /api/projects lists saved project',
  listProj[0] === 200 &&
    Array.isArray(listProj[1]?.projects) &&
    listProj[1].projects.some(
      (p) => p.id === smokeProjId && p.name === 'Smoke Test Case' && p.nodeCount === 1,
    ),
  `HTTP ${listProj[0]}, count=${listProj[1]?.projects?.length ?? 0}`,
);

const loadProj = await fetch(`${BASE}/api/projects/${smokeProjId}`).then(async (r) => [
  r.status,
  await r.json(),
]);
check(
  'GET /api/projects/:id loads saved project JSON',
  loadProj[0] === 200 &&
    loadProj[1]?.id === smokeProjId &&
    Array.isArray(loadProj[1]?.nodes) &&
    loadProj[1].nodes.length === 1,
  `HTTP ${loadProj[0]}, nodes=${loadProj[1]?.nodes?.length ?? 0}`,
);

const traversalProj = await fetch(`${BASE}/api/projects/..%2Fpackage.json`);
check(
  'GET /api/projects/:id blocks path traversal',
  traversalProj.status === 400,
  `HTTP ${traversalProj.status}`,
);

const delProj = await fetch(`${BASE}/api/projects/${smokeProjId}`, {
  method: 'DELETE',
}).then(async (r) => [r.status, await r.json()]);
check(
  'DELETE /api/projects/:id cleans up saved project',
  delProj[0] === 200 && delProj[1]?.ok === true,
  `HTTP ${delProj[0]}`,
);

// 4. WebSocket PIN Authentication (GET /api/sync/pin, 4001 on wrong/missing PIN, relay when authenticated)
const pinRes = await fetch(`${BASE}/api/sync/pin`).then(async (r) => [r.status, await r.json()]);
const validPin = typeof pinRes[1]?.pin === 'string' ? pinRes[1].pin : '';
check(
  'GET /api/sync/pin (loopback 6-digit PIN)',
  pinRes[0] === 200 && /^\d{6}$/.test(validPin),
  `PIN=${validPin || 'none'}`,
);

const wsUrl = BASE.replace(/^http/, 'ws') + '/sync';
const wrongPin = validPin === '000000' ? '111111' : '000000';

// 4a. Wrong PIN must be closed immediately with code 4001
await new Promise((resolve) => {
  const ws = new WebSocket(wsUrl);
  const timer = setTimeout(() => {
    check('WebSocket wrong PIN closed with 4001', false, 'timeout');
    ws.terminate();
    resolve();
  }, 4000);
  ws.on('open', () => {
    ws.send(JSON.stringify({ type: 'auth', pin: wrongPin }));
  });
  ws.on('close', (code) => {
    clearTimeout(timer);
    check('WebSocket wrong PIN closed with 4001', code === 4001, `code=${code}`);
    resolve();
  });
  ws.on('error', () => {});
});

// 4b. Unauthenticated payload (missing auth handshake) must be closed immediately with code 4001
await new Promise((resolve) => {
  const ws = new WebSocket(wsUrl);
  const timer = setTimeout(() => {
    check('WebSocket missing auth closed with 4001', false, 'timeout');
    ws.terminate();
    resolve();
  }, 4000);
  ws.on('open', () => {
    ws.send(JSON.stringify({ target_id: 'new', image_base64: 'data:image/png;base64,AAA=' }));
  });
  ws.on('close', (code) => {
    clearTimeout(timer);
    check('WebSocket missing auth closed with 4001', code === 4001, `code=${code}`);
    resolve();
  });
  ws.on('error', () => {});
});

// 4c. Authenticated broadcast relay on /sync (sender -> receiver, text + binary, no self-echo)
await new Promise((resolve) => {
  const receiver = new WebSocket(wsUrl);
  const sender = new WebSocket(wsUrl);
  const textPayload = JSON.stringify({
    target_id: 'new',
    image_base64: 'data:image/png;base64,iVBORw0KGgo=',
  });
  const binary = Buffer.from([0xff, 0xd8, 0xff, 0xe0, 1, 2, 3]);
  const received = [];
  let senderEchoed = false;
  let authOkCount = 0;

  const done = () => {
    clearTimeout(timer);
    receiver.close();
    sender.close();
    resolve();
  };

  const timer = setTimeout(() => {
    check('WebSocket /sync authenticated relay', false, 'timeout');
    receiver.terminate();
    sender.terminate();
    resolve();
  }, 5000);

  const authPayload = JSON.stringify({ type: 'auth', pin: validPin });
  sender.on('open', () => sender.send(authPayload));
  receiver.on('open', () => receiver.send(authPayload));

  const onAuthOk = () => {
    authOkCount++;
    if (authOkCount === 2) {
      sender.send(textPayload);
      sender.send(binary);
    }
  };

  sender.on('message', (data, isBinary) => {
    if (!isBinary) {
      try {
        const parsed = JSON.parse(data.toString());
        if (parsed?.type === 'auth_ok') {
          onAuthOk();
          return;
        }
      } catch {}
    }
    senderEchoed = true;
  });

  receiver.on('message', (data, isBinary) => {
    if (!isBinary) {
      try {
        const parsed = JSON.parse(data.toString());
        if (parsed?.type === 'auth_ok') {
          onAuthOk();
          return;
        }
      } catch {}
    }
    received.push({ data, isBinary });
    if (received.length === 2) {
      setTimeout(() => {
        check(
          'WebSocket authenticated text relay',
          !received[0].isBinary && received[0].data.toString() === textPayload,
        );
        check(
          'WebSocket authenticated binary relay',
          received[1].isBinary && Buffer.compare(received[1].data, binary) === 0,
          `${received[1].data.length} bytes`,
        );
        check('WebSocket no self-echo', !senderEchoed);
        done();
      }, 100);
    }
  });

  const onErr = (e) => {
    clearTimeout(timer);
    check('WebSocket /sync connect', false, e.message);
    done();
  };
  sender.on('error', onErr);
  receiver.on('error', onErr);
});

// 5. WebSocket on a wrong path must be rejected
await new Promise((resolve) => {
  const ws = new WebSocket(BASE.replace(/^http/, 'ws') + '/nope');
  ws.on('open', () => {
    check('WebSocket wrong path rejected', false);
    ws.close();
    resolve();
  });
  ws.on('error', () => {
    check('WebSocket wrong path rejected', true);
    resolve();
  });
});

console.log(failures ? `\n${failures} check(s) failed` : '\nAll checks passed');
process.exit(failures ? 1 : 0);
