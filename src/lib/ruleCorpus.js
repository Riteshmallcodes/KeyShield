// KeyShield rule test corpus.
//
// Inspired by PHPUnit data providers: every rule ships with named
// positive and negative examples, each reported separately, so a rule
// change that starts crying wolf (or goes blind) is caught by tests —
// and users can paste their own line into "test this rule" in the UI.
//
// All example keys are fake and assembled at runtime from fragments,
// so this repository never contains a complete key-shaped string.

import { ALL_RULES, scanText, scanOneFile } from './scanner.js';

const frag = (...parts) => parts.join('');
const RANDOM = frag('Ab3dEf6h', 'IjKlMnOp', 'QrStUvWx', 'Yz012345', '6789abcd');

export const RULE_CORPUS = [
  {
    ruleId: 'private-key',
    positive: frag('-----BEGIN ', 'RSA ', 'PRIVATE KEY-----'),
    negative: '-----BEGIN PUBLIC KEY-----',
    note: 'Private key blocks are critical; public keys are meant to be shared.',
  },
  {
    ruleId: 'openai-key',
    positive: `const key = "${frag('sk-', 'proj-', RANDOM)}";`,
    negative: 'const key = "your-openai-api-key-here";',
    note: 'Known OpenAI format vs placeholder text.',
  },
  {
    ruleId: 'anthropic-key',
    positive: `const key = "${frag('sk-', 'ant-', RANDOM)}";`,
    negative: 'const model = "claude-sonnet";',
    note: 'Known Anthropic format vs a plain model name.',
  },
  {
    ruleId: 'google-api-key',
    positive: `const key = "${frag('AIza', 'Ab3dEf6h', 'IjKlMnOp', 'QrStUvWx', 'Yz012345', '678')}";`,
    negative: 'const key = "AIza-example";',
    note: 'Full-length Google key vs a short example string.',
  },
  {
    ruleId: 'aws-access-key',
    positive: `aws_access_key_id = ${frag('AKIA', 'IOSFODNN', '7REALKE1')}`,
    negative: 'aws_region = ap-south-1',
    note: 'AWS access key ID format vs a region name.',
  },
  {
    ruleId: 'github-token',
    positive: `const token = "${frag('ghp_', RANDOM, 'wxyz')}";`,
    negative: 'const repo = "https://github.com/example/project";',
    note: 'GitHub token format vs a public repo URL.',
  },
  {
    ruleId: 'stripe-secret',
    positive: `const stripe = "${frag('sk_', 'live_', '51H7qwer', 'tyuiopas', 'dfghjklz', 'xcvbnm1234')}";`,
    negative: `const stripe = "${frag('pk_', 'live_', '51H7qwer', 'tyuiopas', 'dfghjklz', 'xcvbnm1234')}";`,
    note: 'Secret key is critical; the publishable pk_ key belongs in frontend code.',
  },
  {
    ruleId: 'stripe-webhook',
    positive: `const secret = "${frag('whsec_', RANDOM)}";`,
    negative: 'const event = "checkout.session.completed";',
    note: 'Webhook signing secret vs an event name.',
  },
  {
    ruleId: 'razorpay-secret',
    positive: `RAZORPAY_KEY_SECRET=${frag('Ab3dEf6h', 'IjKlMnOp', 'QrStUvWx')}`,
    negative: `RAZORPAY_KEY_ID=${frag('rzp_', 'live_', 'Ab3dEf6hIjKlMn')}`,
    note: 'Key secret is critical; the rzp_ key ID is public.',
  },
  {
    ruleId: 'supabase-secret',
    positive: `const key = "${frag('sb_', 'secret_', RANDOM)}";`,
    negative: `const key = "${frag('sb_', 'publishable_', RANDOM)}";`,
    note: 'Secret key bypasses RLS; publishable key is frontend-safe with RLS on.',
  },
  {
    ruleId: 'slack-token',
    positive: `const token = "${frag('xoxb-', '9182736450', '-', 'Ab3dEf6hIjKl')}";`,
    negative: 'const channel = "#general";',
    note: 'Slack bot token format vs a channel name.',
  },
  {
    ruleId: 'sendgrid-key',
    positive: `const key = "${frag('SG.', 'Ab3dEf6hIjKlMnOpQrStUv', '.', 'WxYz0123456789abcdE', 'Ab3dEf6hIjKlMnOpQrStUvWx')}";`,
    negative: 'const from = "hello@example.com";',
    note: 'SendGrid key format vs an email address.',
  },
  {
    ruleId: 'npm-token',
    positive: `//registry.npmjs.org/:_authToken=${frag('npm_', 'Ab3dEf6h', 'IjKlMnOp', 'QrStUvWx', 'Yz012345', '6789')}`,
    negative: 'registry=https://registry.npmjs.org/',
    note: 'npm token vs a plain registry URL.',
  },
  {
    ruleId: 'database-url',
    positive: `DATABASE_URL=${frag('postgres://', 'admin:', 'Super', 'Secret123', '@db.internal:5432/app')}`,
    negative: 'DATABASE_URL=postgres://user:password@localhost:5432/app',
    note: 'Real-looking password vs local-dev dummy credentials.',
  },
  {
    ruleId: 'jwt',
    positive: `const key = "${frag('eyJ', 'hbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9', '.', 'eyJ', 'yb2xlIjoic2VydmljZV9yb2xlIn0', '.', 'Ab3dEf6hIjKlMnOpQrStUvWx')}";`,
    negative: 'const role = "service_role"; // just a word, not a token',
    note: 'A service_role JWT is critical; the plain word is not a token.',
  },
  {
    ruleId: 'generic-secret',
    positive: `const api_key = "${frag('Ab3dEf6h', 'IjKlMnOp', 'QrStUvWx')}";`,
    negative: 'const api_key = "expired-signature";',
    note: 'Random-looking value vs word-like dummy from a test fixture.',
  },
  {
    ruleId: 'frontend-secret',
    positive: `VITE_OPENAI_API_KEY=${frag('sk-', 'proj-', RANDOM)}`,
    negative: `VITE_STRIPE_PUBLISHABLE_KEY=${frag('pk_', 'live_', '51H7qwer', 'tyuiopas', 'dfghjklz', 'xcvbnm1234')}`,
    note: 'Secret behind a frontend prefix vs a publishable key.',
  },
  {
    ruleId: 'env-file',
    positive: '.env',
    negative: '.env.example',
    note: 'A real env file vs the example template (file-name check).',
  },
];

/**
 * Run one rule against one line of text — the UI "test this rule" box
 * and the corpus tests share this exact path.
 */
export function testRule(ruleId, line) {
  if (!ALL_RULES.some((r) => r.id === ruleId)) {
    return { ruleId, matched: false, findings: [], error: `Unknown rule "${ruleId}".` };
  }
  const findings = ruleId === 'env-file'
    ? scanOneFile(String(line || '').trim(), '', { enabledRules: ['env-file'] })
    : scanText(String(line || ''), 'rule-test', { enabledRules: [ruleId] });
  return { ruleId, matched: findings.length > 0, findings };
}

/** Run the whole corpus; each named case reported separately. */
export function runCorpus() {
  return RULE_CORPUS.map((entry) => ({
    ruleId: entry.ruleId,
    note: entry.note,
    positiveMatched: testRule(entry.ruleId, entry.positive).matched,
    negativeMatched: testRule(entry.ruleId, entry.negative).matched,
  }));
}
