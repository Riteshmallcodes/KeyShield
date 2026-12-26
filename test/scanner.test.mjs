import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  scanText, scanFiles, summarize, buildReport, SAMPLE_CODE,
  looksLikeRealSecret, isWordLike, isTestFile,
} from '../src/lib/scanner.js';

const ids = (findings) => findings.map((f) => f.ruleId);

// All keys below are fake. They are assembled at runtime from fragments
// so no complete key-shaped string exists in this file — otherwise
// GitHub secret scanning blocks the push of this very tool.
const fake = (...parts) => parts.join('');

const OPENAI_KEY = fake('sk-', 'proj-', 'Ab3dEf6h', 'IjKlMnOp', 'QrStUvWx', 'Yz012345', '6789abcd');
const ANTHROPIC_KEY = fake('sk-', 'ant-', 'api03-', 'Ab3dEf6h', 'IjKlMnOp', 'QrStUvWx', 'Yz012345', '6789');
const GOOGLE_KEY = fake('AIza', 'SyAb3dEf', '6hIjKlMn', 'OpQrStUv', 'WxYz0123', '456');
const AWS_KEY = fake('AKIA', 'IOSFODNN', '7REALKE1');
const GITHUB_TOKEN = fake('ghp_', 'Ab3dEf6h', 'IjKlMnOp', 'QrStUvWx', 'Yz012345', '6789');
const STRIPE_SECRET = fake('sk_', 'live_', '51H7qwer', 'tyuiopas', 'dfghjklz', 'xcvbnm1234');
const SLACK_TOKEN = fake('xoxb-', '98765432', '1098-', 'Ab3dEf6h', 'IjKlMnOp', 'QrSt');
const NPM_TOKEN = fake('npm_', 'Ab3dEf6h', 'IjKlMnOp', 'QrStUvWx', 'Yz012345', '6789');
const SUPABASE_SECRET = fake('sb_', 'secret_', 'Ab3dEf6h', 'IjKlMnOp', 'QrStUv');
const VITE_OPENAI_KEY = fake('sk-', 'proj-', 'Zx9Yw8Vu', '7Ts6Rq5P', 'o4Nm3Lk2', 'Ji1Hg0Fe', 'DcBa9876');
const DATABASE_URL = fake('postgres://', 'admin:', 'Super', 'Secret123', '@db.host.com:5432/app');
const PRIVATE_KEY_HEADER = fake('-----BEGIN ', 'RSA ', 'PRIVATE KEY-----');
const GENERIC_SECRET = fake('Ab3dEf6h', 'IjKlMnOp', 'QrStUvWx');

test('detects OpenAI project key', () => {
  const f = scanText(`const k = "${OPENAI_KEY}";`);
  assert.ok(ids(f).includes('openai-key'));
  assert.equal(f[0].severity, 'critical');
});

test('detects Anthropic, Google, AWS, GitHub, Stripe, Slack, npm keys', () => {
  const code = [
    `a="${ANTHROPIC_KEY}"`,
    `b="${GOOGLE_KEY}"`,
    `c="${AWS_KEY}"`,
    `d="${GITHUB_TOKEN}"`,
    `e="${STRIPE_SECRET}"`,
    `f="${SLACK_TOKEN}"`,
    `g="${NPM_TOKEN}"`,
  ].join('\n');
  const found = ids(scanText(code));
  for (const id of ['anthropic-key', 'google-api-key', 'aws-access-key', 'github-token', 'stripe-secret', 'slack-token', 'npm-token']) {
    assert.ok(found.includes(id), `missing ${id}`);
  }
});

test('detects private key block and database URL password', () => {
  const code = `${PRIVATE_KEY_HEADER}\nDATABASE_URL=${DATABASE_URL}`;
  const found = ids(scanText(code));
  assert.ok(found.includes('private-key'));
  assert.ok(found.includes('database-url'));
});

test('detects Supabase secret and service_role JWT, ignores anon JWT', () => {
  const b64 = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');
  const signature = fake('Ab3dEf6h', 'IjKlMnOp', 'QrStUvWx', 'Yz012345', '6789abcd');
  const service = `${b64({ alg: 'HS256', typ: 'JWT' })}.${b64({ role: 'service_role', iss: 'supabase' })}.${signature}`;
  const anon = `${b64({ alg: 'HS256', typ: 'JWT' })}.${b64({ role: 'anon', iss: 'supabase' })}.${signature}`;
  const f1 = scanText(`key="${service}"\n${SUPABASE_SECRET}`);
  assert.ok(f1.some((f) => f.name.includes('service_role') && f.severity === 'critical'));
  assert.ok(ids(f1).includes('supabase-secret'));
  assert.equal(scanText(`key="${anon}"`).length, 0);
});

test('frontend trap: VITE_ and NEXT_PUBLIC_ secrets are critical', () => {
  const f = scanText(`VITE_OPENAI_API_KEY=${VITE_OPENAI_KEY}\nNEXT_PUBLIC_STRIPE_SECRET_KEY=${STRIPE_SECRET}`);
  assert.ok(f.filter((x) => x.ruleId === 'frontend-secret').length >= 2);
});

test('safe public keys and placeholders are ignored', () => {
  const code = [
    `VITE_STRIPE_KEY=${fake('pk_', 'live_', '51H7qwer', 'tyuiopas', 'dfghjklz', 'xcvbnm1234')}`,
    `NEXT_PUBLIC_SUPABASE_KEY=${fake('sb_', 'publishable_', 'Ab3dEf6h', 'IjKlMnOp', 'QrStUv')}`,
    'const apiKey = "your-api-key-here";',
    `const token = "${fake('ghp_', 'x'.repeat(36))}";`,
    `RAZORPAY_KEY_ID=${fake('rzp_', 'live_', 'Ab3dEf6h', 'IjKlMn')}`,
  ].join('\n');
  assert.equal(scanText(code).length, 0);
});

test('clean code gives no findings and clean status', () => {
  const f = scanText('function add(a, b) { return a + b; }\nconst name = "Ritesh";');
  assert.equal(f.length, 0);
  assert.equal(summarize(f).status, 'clean');
});

test('generic hard-coded secret assignment is flagged', () => {
  const f = scanText(`const config = { api_key: "${GENERIC_SECRET}" };`);
  assert.ok(ids(f).includes('generic-secret'));
});

test('Razorpay key secret assignment is flagged', () => {
  const f = scanText(`RAZORPAY_KEY_SECRET=${GENERIC_SECRET}`);
  assert.ok(ids(f).includes('razorpay-secret'));
});

test('.env file is flagged, .env.example is not', () => {
  const f = scanFiles([
    { name: '.env', text: 'FOO=bar' },
    { name: '.env.example', text: 'FOO=' },
  ]);
  assert.equal(f.filter((x) => x.ruleId === 'env-file').length, 1);
});

test('findings are masked and report never contains the full key', () => {
  const f = scanText(`k="${OPENAI_KEY}"`);
  assert.ok(!f[0].masked.includes(OPENAI_KEY.slice(10, 30)));
  assert.ok(!buildReport(f).includes(OPENAI_KEY));
});

test('sample code produces critical findings', () => {
  const f = scanText(SAMPLE_CODE);
  const s = summarize(f);
  assert.equal(s.status, 'danger');
  assert.ok(s.counts.critical >= 3);
});

// --- False-positive regression suite -------------------------------------
// A real user scan once reported 27 findings that were all dummy strings
// in test files ("expired-signature", "saved-wallet", "other-wallet")
// repeated across three duplicate folders. None of that may ever come
// back: word-like dummies are not secrets, and duplicates count once.

test('regression: dummy strings in duplicated test folders give zero findings', () => {
  const gemini = [
    'const apiKey = "expired-signature";',
    'const secret_key = "expired-signature";',
    'const authToken = "expired-signature";',
  ].join('\n');
  const heygen = [
    'const apiKey = "saved-wallet";',
    'const apiSecret = "other-wallet";',
    'const access_token = "saved-wallet";',
  ].join('\n');
  const files = [];
  for (const dir of ['.agents', '.claude', 'agent']) {
    files.push({ name: `${dir}/gemini-pipeline.test.mjs`, text: gemini });
    files.push({ name: `${dir}/heygen.test.mjs`, text: heygen });
  }
  const f = scanFiles(files);
  assert.equal(f.length, 0);
  assert.equal(summarize(f).status, 'clean');
});

test('word-like and dummy generic values are ignored even in production code', () => {
  const dummies = [
    'expired-signature', 'saved-wallet', 'other-wallet',
    'primary-secret-value', 'production-key-1', 'HelloWorldSecret',
    'correcthorsebatterystaple', 'test-api-key-123', 'dummy-value-here-123',
    'changeme123456', 'token-abcdef123456', 'your-api-key-here',
  ];
  for (const value of dummies) {
    const f = scanText(`const api_key = "${value}";`, 'src/config.js');
    assert.equal(f.length, 0, `should ignore ${value}`);
    assert.equal(looksLikeRealSecret(value), false, `looksLikeRealSecret(${value})`);
  }
  assert.ok(isWordLike('expired-signature'));
  assert.ok(isWordLike('saved-wallet'));
  assert.equal(isWordLike(GENERIC_SECRET), false);
});

test('real-looking generic secrets are still flagged', () => {
  assert.ok(looksLikeRealSecret(GENERIC_SECRET));
  const cases = [
    `const api_key = "${GENERIC_SECRET}";`,
    `API_KEY=${GENERIC_SECRET}`,
    `"api_key": "${GENERIC_SECRET}"`,
    'const api_key = "9f8e7d6c5b4a3210fedcba98";', // hex token
    'const api_key = "550e8400-e29b-41d4-a716-446655440000";', // UUID key
  ];
  for (const code of cases) {
    const f = scanText(code, 'src/config.js');
    assert.ok(ids(f).includes('generic-secret'), `should flag: ${code}`);
    assert.equal(f.find((x) => x.ruleId === 'generic-secret').severity, 'high');
  }
});

test('generic secret in a test file is medium, provider key stays critical', () => {
  const generic = scanText(`const api_key = "${GENERIC_SECRET}";`, 'src/config.test.js');
  assert.equal(generic.length, 1);
  assert.equal(generic[0].severity, 'medium');
  assert.match(generic[0].name, /likely a dummy value, verify manually/);

  const provider = scanText(`const k = "${OPENAI_KEY}";`, 'src/config.test.js');
  assert.ok(provider.some((f) => f.ruleId === 'openai-key' && f.severity === 'critical'));

  assert.ok(isTestFile('gemini-pipeline.test.mjs'));
  assert.ok(isTestFile('src/__tests__/auth.js'));
  assert.ok(isTestFile('tests/test_auth.py'));
  assert.equal(isTestFile('src/config.js'), false);
});

test('duplicate findings across folders merge into one with all locations', () => {
  const code = `const api_key = "${GENERIC_SECRET}";`;
  const f = scanFiles([
    { name: '.agents/src/config.js', text: code },
    { name: '.claude/src/config.js', text: code },
    { name: 'agent/src/config.js', text: code },
  ]);
  assert.equal(f.length, 1);
  assert.equal(f[0].occurrences, 3);
  assert.equal(f[0].locations.length, 3);
  const report = buildReport(f);
  assert.match(report, /found in 3 places/);
  assert.match(report, /\.agents\/src\/config\.js:1/);
  assert.match(report, /agent\/src\/config\.js:1/);
});

test('same secret in test and production merges at the higher severity', () => {
  const code = `const api_key = "${GENERIC_SECRET}";`;
  const f = scanFiles([
    { name: 'src/config.test.js', text: code },
    { name: 'src/config.js', text: code },
  ]);
  assert.equal(f.length, 1);
  assert.equal(f[0].severity, 'high');
  assert.equal(f[0].occurrences, 2);
});

test('frontend trap ignores dummy values but flags real ones', () => {
  assert.equal(scanText('VITE_API_KEY=expired-signature', '.env').length, 0);
  assert.equal(scanText('NEXT_PUBLIC_API_KEY=saved-wallet', '.env').length, 0);
  const real = scanText(`VITE_API_KEY=${GENERIC_SECRET}`, '.env');
  assert.ok(real.some((f) => f.ruleId === 'frontend-secret' && f.severity === 'critical'));
});

test('dummy database URLs are ignored, real ones flagged', () => {
  assert.equal(
    scanText('DATABASE_URL=postgres://user:password@localhost:5432/app', 'src/db.js').length, 0);
  assert.equal(
    scanText('DATABASE_URL=postgres://postgres:postgres@db:5432/app', 'src/db.js').length, 0);
  const real = scanText(`DATABASE_URL=${DATABASE_URL}`, 'src/db.js');
  assert.ok(ids(real).includes('database-url'));
});
