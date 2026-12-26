// KeyShield scanner — pure functions, no DOM, unit-testable.
// Patterns follow the public formats used by gitleaks / TruffleHog style
// secret scanners. Everything runs locally in the browser.

const PLACEHOLDER = /(example|placeholder|your[_-]?|xxxx|1234567890|abcdefgh|test[_-]?key|dummy|sample|changeme|insert|replace|todo|<[^>]+>|\$\{[^}]+\})/i;

export function isPlaceholder(value) {
  if (!value) return true;
  if (PLACEHOLDER.test(value)) return true;
  // A run of one repeated character after the prefix
  const tail = value.replace(/^[a-z_]+/i, '');
  if (tail.length >= 8 && new Set(tail).size <= 2) return true;
  return false;
}

export function mask(value) {
  if (!value || value.length <= 8) return '••••';
  return `${value.slice(0, 4)}••••${value.slice(-4)}`;
}

export function shannonEntropy(str) {
  const freq = {};
  for (const ch of str) freq[ch] = (freq[ch] || 0) + 1;
  let h = 0;
  for (const ch in freq) {
    const p = freq[ch] / str.length;
    h -= p * Math.log2(p);
  }
  return h;
}

// Each rule: id, name, severity, regex (global), why, fix
export const RULES = [
  {
    id: 'private-key', name: 'Private key block', severity: 'critical',
    regex: /-----BEGIN (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----/g,
    why: 'A private key gives full access to whatever it protects — server, signing, or encryption.',
    fix: 'Remove it from code, rotate the key pair, and load it from a server-side secret store.',
  },
  {
    id: 'openai-key', name: 'OpenAI API key', severity: 'critical',
    regex: /\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,}\b/g,
    why: 'Anyone with this key can spend your OpenAI balance.',
    fix: 'Revoke it in the OpenAI dashboard, create a new key, and call the API from your server only.',
  },
  {
    id: 'anthropic-key', name: 'Anthropic API key', severity: 'critical',
    regex: /\bsk-ant-[A-Za-z0-9_-]{20,}\b/g,
    why: 'Anyone with this key can spend your Anthropic balance.',
    fix: 'Revoke it in the Anthropic console and keep the new key on your server.',
  },
  {
    id: 'google-api-key', name: 'Google / Gemini / Firebase API key', severity: 'high',
    regex: /\bAIza[0-9A-Za-z_-]{35}\b/g,
    why: 'An unrestricted Google key can be abused for Maps, Gemini, or Firebase quota billed to you.',
    fix: 'Restrict the key by website/app and API in Google Cloud Console, or rotate it if it was unrestricted.',
  },
  {
    id: 'aws-access-key', name: 'AWS access key ID', severity: 'critical',
    regex: /\b(?:AKIA|ASIA|AGPA|AIDA|AROA)[0-9A-Z]{16}\b/g,
    why: 'With its secret pair, this can open your AWS account and run up a huge bill.',
    fix: 'Deactivate the key in IAM now, create a new one, and never ship AWS keys to the browser.',
  },
  {
    id: 'github-token', name: 'GitHub token', severity: 'critical',
    regex: /\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,})\b/g,
    why: 'This token can read or write your repositories, depending on its scopes.',
    fix: 'Revoke it in GitHub Settings → Developer settings, then create a fine-grained token with minimum access.',
  },
  {
    id: 'stripe-secret', name: 'Stripe secret key', severity: 'critical',
    regex: /\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b/g,
    why: 'A Stripe secret key can create charges, refunds, and read customer data.',
    fix: 'Roll the key in the Stripe Dashboard. Only the publishable key (pk_) belongs in frontend code.',
  },
  {
    id: 'stripe-webhook', name: 'Stripe webhook secret', severity: 'high',
    regex: /\bwhsec_[A-Za-z0-9]{16,}\b/g,
    why: 'This secret verifies Stripe webhooks; leaked, it lets attackers fake payment events.',
    fix: 'Roll the webhook secret in the Stripe Dashboard and keep it server-side.',
  },
  {
    id: 'razorpay-secret', name: 'Razorpay key secret', severity: 'critical',
    regex: /\b(?:razorpay[_-]?key[_-]?secret|key[_-]?secret)\s*[:=]\s*["']?([A-Za-z0-9]{16,})["']?/gi,
    why: 'The Razorpay key secret can create orders and refunds on your account. The key ID (rzp_) is public; the secret is not.',
    fix: 'Generate a new key pair in Razorpay Dashboard → Account & Settings → API Keys. Keep the secret on your server.',
  },
  {
    id: 'supabase-secret', name: 'Supabase secret / service_role key', severity: 'critical',
    regex: /\bsb_secret_[A-Za-z0-9_-]{10,}\b/g,
    why: 'This key bypasses Row Level Security — full read/write/delete on your database.',
    fix: 'Delete the secret key in Supabase project settings. Frontend code should use the publishable/anon key with RLS on.',
  },
  {
    id: 'slack-token', name: 'Slack token', severity: 'high',
    regex: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g,
    why: 'This token can read or post in your Slack workspace.',
    fix: 'Revoke the token in your Slack app settings and issue a new one.',
  },
  {
    id: 'sendgrid-key', name: 'SendGrid API key', severity: 'high',
    regex: /\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b/g,
    why: 'This key can send email as you — spam and phishing in your name.',
    fix: 'Delete the key in SendGrid settings and create a restricted one.',
  },
  {
    id: 'npm-token', name: 'npm access token', severity: 'high',
    regex: /\bnpm_[A-Za-z0-9]{36}\b/g,
    why: 'This token can publish packages under your npm account.',
    fix: 'Revoke it on npmjs.com → Access Tokens.',
  },
  {
    id: 'database-url', name: 'Database URL with password', severity: 'critical',
    regex: /\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp):\/\/[^\s"'/@:]+:([^\s"'/@]{3,})@[^\s"']+/gi,
    why: 'The password is inside this connection string — anyone can connect to your database.',
    fix: 'Change the database password, then keep the URL in a server-only environment variable.',
  },
  {
    id: 'jwt', name: 'JSON Web Token (JWT)', severity: 'medium',
    regex: /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g,
    why: 'A JWT may carry a live session or a Supabase service_role claim. Check what role it holds.',
    fix: 'If this is a service_role or long-lived token, rotate it. Short-lived user tokens should not be hard-coded.',
  },
  {
    id: 'generic-secret', name: 'Hard-coded secret assignment', severity: 'high',
    regex: /\b(?:api[_-]?key|api[_-]?secret|secret[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|password|passwd)\s*[:=]\s*["']([^"'\s]{12,})["']/gi,
    why: 'A secret-looking value is written directly in code. Anyone who gets the code gets the secret.',
    fix: 'Move it to a server-side environment variable and rotate the value if the code was shared.',
  },
];

const FRONTEND_PREFIX = /\b(VITE_|NEXT_PUBLIC_|REACT_APP_|EXPO_PUBLIC_)([A-Z0-9_]*)\s*=\s*["']?([^\s"']{8,})["']?/g;
const SECRET_WORDS = /(SECRET|PRIVATE|PASSWORD|PASSWD|TOKEN|API_KEY|ACCESS_KEY|SERVICE_ROLE)/;
const SAFE_PUBLIC = /^(pk_(live|test)_|sb_publishable_|rzp_(live|test)_)/;

// Precompute line-start offsets once per file so finding the line of
// each match stays fast even in large files with many matches.
function makeLineLookup(text) {
  const starts = [0];
  for (let i = 0; i < text.length; i += 1) {
    if (text[i] === '\n') starts.push(i + 1);
  }
  return (index) => {
    let lo = 0;
    let hi = starts.length - 1;
    while (lo < hi) {
      const mid = Math.ceil((lo + hi) / 2);
      if (starts[mid] <= index) lo = mid;
      else hi = mid - 1;
    }
    return lo + 1;
  };
}

function decodeJwtPayload(token) {
  try {
    const part = token.split('.')[1].replace(/-/g, '+').replace(/_/g, '/');
    return JSON.parse(atob(part.padEnd(Math.ceil(part.length / 4) * 4, '=')));
  } catch {
    return null;
  }
}

/**
 * Scan one text blob. Returns findings sorted critical → medium.
 * Each finding: { ruleId, name, severity, masked, line, why, fix, file }
 */
export function scanText(text, fileName = 'pasted code') {
  if (!text) return [];
  const findings = [];
  const seen = new Set();
  const lineOf = makeLineLookup(text);

  const push = (f) => {
    const key = `${f.ruleId}|${f.masked}|${f.line}|${f.file}`;
    if (!seen.has(key)) { seen.add(key); findings.push(f); }
  };

  for (const rule of RULES) {
    rule.regex.lastIndex = 0;
    let m;
    while ((m = rule.regex.exec(text)) !== null) {
      const value = m[1] && rule.id !== 'database-url' ? m[1] : m[0];
      const checkValue = rule.id === 'database-url' ? m[1] : value;
      if (isPlaceholder(checkValue)) continue;
      if (rule.id === 'generic-secret' && shannonEntropy(value) < 3.0) continue;

      let severity = rule.severity;
      let name = rule.name;
      if (rule.id === 'jwt') {
        const payload = decodeJwtPayload(m[0]);
        if (payload && payload.role === 'service_role') {
          severity = 'critical';
          name = 'Supabase service_role key (JWT)';
        } else if (payload && payload.role === 'anon') {
          continue; // anon key is public by design when RLS is on
        }
      }
      push({
        ruleId: rule.id, name, severity,
        masked: mask(value), line: lineOf(m.index),
        why: rule.why, fix: rule.fix, file: fileName,
      });
    }
  }

  // Frontend-secret trap: VITE_ / NEXT_PUBLIC_ values ship to every browser.
  FRONTEND_PREFIX.lastIndex = 0;
  let fm;
  while ((fm = FRONTEND_PREFIX.exec(text)) !== null) {
    const [, prefix, rest, value] = fm;
    if (isPlaceholder(value) || SAFE_PUBLIC.test(value)) continue;
    const looksSecretName = SECRET_WORDS.test(rest);
    const looksSecretValue = /^(sk-|sk_|rk_|ghp_|AKIA|AIza|sb_secret_|whsec_)/.test(value);
    if (!looksSecretName && !looksSecretValue) continue;
    push({
      ruleId: 'frontend-secret',
      name: `Secret in ${prefix} variable (ships to browser)`,
      severity: 'critical',
      masked: mask(value), line: lineOf(fm.index),
      why: `${prefix} variables are copied into the JavaScript bundle at build time. Anyone can read this value in DevTools.`,
      fix: 'Remove the prefix, read the value only in server code, and rotate the secret — the deployed bundle already exposed it.',
      file: fileName,
    });
  }

  const order = { critical: 0, high: 1, medium: 2 };
  return findings.sort((a, b) => order[a.severity] - order[b.severity] || a.line - b.line);
}

/**
 * Scan one named file: the .env-file warning plus all secret patterns.
 * Used for loose files, folder uploads and zip entries alike.
 */
export function scanOneFile(name, text) {
  const findings = [];
  if (/(^|\/)\.env(\.|$)/.test(name) && !/example|sample|template/.test(name)) {
    findings.push({
      ruleId: 'env-file', name: '.env file included', severity: 'high',
      masked: name, line: 1,
      why: 'A real .env file usually holds live secrets. If this file reaches GitHub, every value in it is public.',
      fix: 'Add .env to .gitignore, commit only .env.example with empty values, and rotate anything already pushed.',
      file: name,
    });
  }
  findings.push(...scanText(text, name));
  return findings;
}

export function scanFiles(files) {
  // files: [{ name, text }]
  const all = [];
  for (const f of files) all.push(...scanOneFile(f.name, f.text));
  const order = { critical: 0, high: 1, medium: 2 };
  return all.sort((a, b) => order[a.severity] - order[b.severity]);
}

export function summarize(findings) {
  const counts = { critical: 0, high: 0, medium: 0 };
  for (const f of findings) counts[f.severity] += 1;
  const status = counts.critical > 0 ? 'danger' : findings.length > 0 ? 'warning' : 'clean';
  return { counts, total: findings.length, status };
}

export function buildReport(findings, meta = {}) {
  const { counts, total } = summarize(findings);
  const lines = [
    '# KeyShield scan report',
    '',
  ];
  if (meta.source) lines.push(`Source: ${meta.source}`);
  if (typeof meta.scannedFiles === 'number') {
    lines.push(`Files scanned: ${meta.scannedFiles}${typeof meta.skippedFiles === 'number' ? ` · Files skipped: ${meta.skippedFiles}` : ''}`);
  }
  lines.push(
    `Findings: ${total} (Critical ${counts.critical}, High ${counts.high}, Medium ${counts.medium})`,
    '',
  );
  for (const f of findings) {
    lines.push(`[${f.severity.toUpperCase()}] ${f.name} — ${f.file}:${f.line} — ${f.masked}`);
    lines.push(`  Why: ${f.why}`);
    lines.push(`  Fix: ${f.fix}`);
  }
  if (total === 0) lines.push('No common secret patterns found. This is not a guarantee of safety.');
  lines.push('', 'Scanned locally in the browser with KeyShield. Values are masked.');
  return lines.join('\n');
}

// Demo keys are fake. They are assembled at runtime from fragments so
// this repository never contains a complete key-shaped string — that
// keeps GitHub secret scanning from blocking pushes of this very tool.
const frag = (...parts) => parts.join('');

export const SAMPLE_CODE = [
  '// my-app/src/config.js  (sample with fake keys)',
  `const openaiKey = "${frag('sk-', 'proj-', 'Ab3dEf6h', 'IjKlMnOp', 'QrStUvWx', 'Yz012345', '6789abcd')}";`,
  `const stripeKey = "${frag('sk_', 'live_', '51H7qwer', 'tyuiopas', 'dfghjklz', 'xcvbnm1234')}";`,
  `const awsKey = "${frag('AKIA', 'IOSFODNN', '7REALKE1')}";`,
  '',
  '# .env',
  `VITE_OPENAI_API_KEY=${frag('sk-', 'proj-', 'Zx9Yw8Vu', '7Ts6Rq5P', 'o4Nm3Lk2', 'Ji1Hg0Fe', 'DcBa9876')}`,
  `DATABASE_URL=${frag('postgres://', 'admin:', 'Super', 'Secret123', '@db.example.com:5432/app')}`,
  'const apiKey = "your-api-key-here"; // placeholder, should be ignored',
  '',
].join('\n');
