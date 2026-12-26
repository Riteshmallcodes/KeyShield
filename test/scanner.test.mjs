import { test } from 'node:test';
import assert from 'node:assert/strict';
import { scanText, scanFiles, summarize, buildReport, SAMPLE_CODE } from '../src/lib/scanner.js';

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
