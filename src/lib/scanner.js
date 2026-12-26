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

// --- False-positive control for the generic rule ---------------------------
// Provider patterns (sk-, AIza, AKIA…) have a known format, so a match is
// almost certainly a real key. The generic "api_key = …" rule has no known
// format, so it must judge the value itself. Real secrets are random:
// mixed character classes, high entropy, no readable words. Dummy values
// in tests and docs are the opposite — readable words like
// "expired-signature" or "saved-wallet", placeholder markers, keyboard
// sequences. Those must never be reported as leaks.

const DUMMY_SEGMENTS = new Set([
  'test', 'testing', 'dummy', 'fake', 'example', 'sample', 'expired',
  'saved', 'other', 'placeholder', 'changeme', 'your', 'xxx', 'xxxx',
  'mock', 'mocked', 'fixture', 'stub', 'demo', 'default', 'invalid',
  'unknown', 'none', 'null', 'undefined', 'missing', 'redacted',
  'hidden', 'masked', 'removed', 'revoked', 'empty', 'blank', 'insert',
  'replace', 'todo', 'localhost',
]);

const DUMMY_PHRASE = /(12345|123456|qwerty|abc123|password|letmein|changeme|admin123|welcome123|x{3,})/i;

function segmentsOf(value) {
  return value
    .replace(/([a-z0-9])([A-Z])/g, '$1-$2')
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .filter(Boolean);
}

function hasDummyMarker(value) {
  if (DUMMY_PHRASE.test(value)) return true;
  return segmentsOf(value).some((s) => DUMMY_SEGMENTS.has(s));
}

/**
 * True when the value reads as words, not randomness: "expired-signature",
 * "saved-wallet", "primary-secret-value", "HelloWorldSecret",
 * "correcthorsebatterystaple", "production-key-1". A random letters-only
 * token ("xKqPmZwRtYvNb") has constant case flips and is NOT word-like.
 */
export function isWordLike(value) {
  if (!value) return true;
  // A trailing "-123" does not make a phrase random.
  const core = value.replace(/[-_]\d{1,6}$/, '');
  if (!/^[A-Za-z]+(?:[-_./ ][A-Za-z]+)*$/.test(core)) return false;
  const parts = core.split(/[-_./ ]+/).filter(Boolean);
  if (parts.length >= 2) {
    const wordShaped = (s) =>
      s === s.toLowerCase() || s === s.toUpperCase() ||
      (s[0] === s[0].toUpperCase() && s.slice(1) === s.slice(1).toLowerCase());
    return parts.every(wordShaped);
  }
  const single = parts[0];
  if (single === single.toLowerCase() || single === single.toUpperCase()) return true;
  // CamelCase words: humps of 3+ letters ("SuperSecretValue").
  const humps = single.match(/[A-Z]+(?![a-z])|[A-Z][a-z]+|[a-z]+/g) || [];
  return humps.length >= 2 && humps.every((h) => h.length >= 3);
}

function characterClasses(value) {
  return {
    lower: /[a-z]/.test(value),
    upper: /[A-Z]/.test(value),
    digit: /[0-9]/.test(value),
    symbol: /[^A-Za-z0-9]/.test(value),
  };
}

// Longest ascending/descending run inside letters or digits:
// "abcdef", "123456", "zyxwvu" — keyboard/sequence filler, not randomness.
function hasSequentialRun(value, minRun = 6) {
  const runs = value.toLowerCase().match(/[a-z]+|[0-9]+/g) || [];
  for (const run of runs) {
    let asc = 1;
    let desc = 1;
    for (let i = 1; i < run.length; i += 1) {
      const diff = run.charCodeAt(i) - run.charCodeAt(i - 1);
      asc = diff === 1 ? asc + 1 : 1;
      desc = diff === -1 ? desc + 1 : 1;
      if (asc >= minRun || desc >= minRun) return true;
    }
  }
  return false;
}

/**
 * Judge whether a generic assigned value looks like a real secret.
 * `password: true` uses a lower entropy bar (human passwords are less
 * random than API keys) but the same dummy/word-like rejection.
 */
export function looksLikeRealSecret(value, { password = false } = {}) {
  if (!value || value.length < 12) return false;
  if (value.startsWith('${')) return false; // template interpolation, not a literal
  if (value.includes('://')) return false; // a URL, not a secret
  if (/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(value)) return false; // an email
  if (isWordLike(value)) return false;

  const cls = characterClasses(value);
  const classCount = Object.values(cls).filter(Boolean).length;
  if (classCount < 2) return false;

  const entropy = shannonEntropy(value);
  // Clearly random tail: a dummy-looking prefix ("test_…") does not save
  // a long, high-entropy value — that is a hard-coded key, test-mode or not.
  const strongRandom = value.length >= 20 && entropy >= 4.0 && classCount >= 3;
  // Pure hex tokens get a longer leash: "fedcba" inside a hex string is
  // chance, while "0123456789…" is still filler.
  const isHex = /^[0-9a-f]+$/i.test(value);
  if (hasSequentialRun(value, isHex ? 8 : 6) && !strongRandom) return false;
  if (hasDummyMarker(value) && !strongRandom) return false;
  if (isPlaceholder(value) && !strongRandom) return false;

  if (password) return entropy >= 3.2;
  if (/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(value)) return true; // UUID key
  if (/^[0-9a-f]+$/i.test(value) && value.length >= 16) return true; // hex token
  if (!cls.digit && !cls.symbol && !(cls.lower && cls.upper)) return false;
  const threshold = value.length >= 20 ? 3.6 : value.length >= 16 ? 3.65 : 3.5;
  return entropy >= threshold;
}

/** Test/spec/fixture files: generic values there are usually dummies. */
export function isTestFile(path) {
  if (!path) return false;
  const p = path.replace(/\\/g, '/');
  if (/(^|\/)(__tests__|__mocks__|__fixtures__|tests?|specs?|fixtures?|testdata|e2e)(\/|$)/i.test(p)) return true;
  if (/\.(test|spec|e2e)\.[a-z]+$/i.test(p)) return true;
  if (/(_test|_spec|Test|Spec)\.[a-z]+$/i.test(p)) return true;
  if (/(^|\/)test_[^/]+\.[a-z]+$/i.test(p)) return true;
  return false;
}

function isExampleFile(path) {
  return /(example|sample|template)/i.test(path || '');
}

const SEVERITY_ORDER = { critical: 0, high: 1, medium: 2 };

export function sortFindings(findings) {
  return findings.sort((a, b) =>
    SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity] ||
    String(a.file).localeCompare(String(b.file)) || a.line - b.line);
}

/**
 * Merge duplicate findings: the same secret (same rule + masked value)
 * found in several places — e.g. the same test file copied into
 * .agents/, .claude/ and agent/ — becomes ONE finding that lists every
 * location, instead of inflating the count. The highest severity wins.
 */
export function dedupeFindings(findings) {
  const byKey = new Map();
  for (const f of findings) {
    const key = f.ruleId === 'env-file'
      ? 'env-file|.env'
      : `${f.ruleId}|${f.masked}`;
    const locations = f.locations && f.locations.length
      ? f.locations
      : [{ file: f.file, line: f.line }];
    const existing = byKey.get(key);
    if (!existing) {
      byKey.set(key, { ...f, locations: [...locations], occurrences: locations.length });
      continue;
    }
    for (const loc of locations) {
      if (!existing.locations.some((l) => l.file === loc.file && l.line === loc.line)) {
        existing.locations.push(loc);
      }
    }
    existing.occurrences = existing.locations.length;
    if (SEVERITY_ORDER[f.severity] < SEVERITY_ORDER[existing.severity]) {
      const merged = { ...f, locations: existing.locations, occurrences: existing.occurrences };
      byKey.set(key, merged);
    }
  }
  return sortFindings([...byKey.values()]);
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
    // Capture 1 = variable name, capture 2 = quoted value,
    // capture 3 = unquoted value (.env style). The value is then judged
    // by looksLikeRealSecret() — word-like dummies never become findings.
    id: 'generic-secret', name: 'Hard-coded secret assignment', severity: 'high',
    regex: /\b(api[_-]?key|api[_-]?secret|secret[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|password|passwd)["']?\s*[:=]\s*(?:["']([^"'\s]{12,})["']|([A-Za-z0-9][A-Za-z0-9_\-./+=]{15,})(?!\s*\())/gi,
    why: 'A secret-looking value is written directly in code. Anyone who gets the code gets the secret.',
    fix: 'Move it to a server-side environment variable and rotate the value if the code was shared.',
  },
];

// Rule packs (inspired by grouped test suites / collections in tools
// like PHPUnit and Hoppscotch): every rule belongs to one pack so users
// can switch a whole family on or off, and every finding can explain
// which signals matched and how confident the match is.
export const RULE_GROUPS = [
  'AI keys', 'Cloud & platforms', 'Payments', 'Database', 'Generic', 'Frontend & env',
];

const RULE_META = {
  'private-key': { group: 'Cloud & platforms', provider: 'Generic', fixSnippet: 'const key = fs.readFileSync(process.env.PRIVATE_KEY_PATH, "utf8"); // server only' },
  'openai-key': { group: 'AI keys', provider: 'OpenAI', fixSnippet: 'const openai = new OpenAI({ apiKey: process.env.OPENAI_API_KEY }); // server only' },
  'anthropic-key': { group: 'AI keys', provider: 'Anthropic', fixSnippet: 'const anthropic = new Anthropic({ apiKey: process.env.ANTHROPIC_API_KEY }); // server only' },
  'google-api-key': { group: 'AI keys', provider: 'Google', fixSnippet: 'const apiKey = process.env.GOOGLE_API_KEY; // plus API + referrer restrictions in Google Cloud Console' },
  'aws-access-key': { group: 'Cloud & platforms', provider: 'AWS', fixSnippet: '// Prefer an IAM role. If a key is unavoidable, read it from the server environment only.' },
  'github-token': { group: 'Cloud & platforms', provider: 'GitHub', fixSnippet: 'const token = process.env.GITHUB_TOKEN; // fine-grained, minimum scopes, server/CI only' },
  'stripe-secret': { group: 'Payments', provider: 'Stripe', fixSnippet: 'const stripe = new Stripe(process.env.STRIPE_SECRET_KEY); // server only; pk_ key stays in frontend' },
  'stripe-webhook': { group: 'Payments', provider: 'Stripe', fixSnippet: 'const event = stripe.webhooks.constructEvent(body, sig, process.env.STRIPE_WEBHOOK_SECRET);' },
  'razorpay-secret': { group: 'Payments', provider: 'Razorpay', fixSnippet: 'const razorpay = new Razorpay({ key_id: process.env.RAZORPAY_KEY_ID, key_secret: process.env.RAZORPAY_KEY_SECRET });' },
  'supabase-secret': { group: 'Database', provider: 'Supabase', fixSnippet: '// Frontend: publishable/anon key + Row Level Security. Secret key: server only, if at all.' },
  'slack-token': { group: 'Cloud & platforms', provider: 'Slack', fixSnippet: 'const slack = new WebClient(process.env.SLACK_BOT_TOKEN); // server only' },
  'sendgrid-key': { group: 'Cloud & platforms', provider: 'SendGrid', fixSnippet: 'sgMail.setApiKey(process.env.SENDGRID_API_KEY); // server only, restricted key' },
  'npm-token': { group: 'Cloud & platforms', provider: 'npm', fixSnippet: '// .npmrc: //registry.npmjs.org/:_authToken=${NPM_TOKEN}  (value from CI secrets)' },
  'database-url': { group: 'Database', provider: 'Database', fixSnippet: 'const db = connect(process.env.DATABASE_URL); // server only, rotate the password first' },
  'jwt': { group: 'Generic', provider: 'JWT', fixSnippet: '// Never hard-code tokens. Fetch short-lived tokens at runtime; rotate long-lived ones.' },
  'generic-secret': { group: 'Generic', provider: 'Generic', fixSnippet: 'const apiKey = process.env.API_KEY; // server only; document the name in .env.example' },
  'frontend-secret': { group: 'Frontend & env', provider: 'Frontend env', fixSnippet: '// Remove the VITE_/NEXT_PUBLIC_ prefix and call your own backend route instead.' },
  'env-file': { group: 'Frontend & env', provider: 'Env file', fixSnippet: '# .gitignore\n.env\n.env.*\n!.env.example' },
};

for (const rule of RULES) Object.assign(rule, RULE_META[rule.id]);

// Rules that are not simple regexes but still belong to packs and can
// be switched off through config.
export const EXTRA_RULES = [
  {
    id: 'frontend-secret', name: 'Secret in frontend env variable (ships to browser)',
    severity: 'critical', ...RULE_META['frontend-secret'],
    why: 'Frontend-prefixed variables are copied into the JavaScript bundle at build time.',
    fix: 'Remove the prefix, read the value only in server code, and rotate the secret.',
  },
  {
    id: 'env-file', name: '.env file included', severity: 'high', ...RULE_META['env-file'],
    why: 'A real .env file usually holds live secrets.',
    fix: 'Add .env to .gitignore and commit only .env.example with empty values.',
  },
];

export const ALL_RULES = [...RULES, ...EXTRA_RULES];
export const RULE_BY_ID = Object.fromEntries(ALL_RULES.map((r) => [r.id, r]));

// Stable, masked fingerprints (Bruno-style local identity): the same
// secret keeps the same fingerprint across scans, so ignore lists and
// baselines keep working even when line numbers move. The fingerprint
// is a hash of rule + masked value — never of the full secret.
export function fingerprintOf(ruleId, masked) {
  const input = `${ruleId}|${masked}`;
  let h1 = 0x811c9dc5;
  let h2 = 0x01000193;
  for (let i = 0; i < input.length; i += 1) {
    h1 = Math.imul(h1 ^ input.charCodeAt(i), 0x01000193) >>> 0;
    h2 = Math.imul(h2 + input.charCodeAt(i), 0x85ebca6b) >>> 0;
  }
  return `${ruleId}:${h1.toString(16).padStart(8, '0')}${h2.toString(16).padStart(8, '0')}`;
}

function withEvidence(finding, { signals, confidence }) {
  const meta = RULE_META[finding.ruleId] || {};
  return {
    ...finding,
    group: meta.group || 'Generic',
    provider: meta.provider || 'Generic',
    fixSnippet: meta.fixSnippet || '',
    signals,
    confidence,
    fingerprint: fingerprintOf(finding.ruleId, finding.masked),
  };
}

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

const DEV_DB_PASSWORDS = new Set([
  'postgres', 'mysql', 'mariadb', 'admin', 'root', 'user', 'secret',
  'password', 'changeme', 'test', 'dev', 'local', 'docker', 'example',
]);

/**
 * Scan one text blob. Returns findings sorted critical → medium,
 * duplicates merged (see dedupeFindings).
 * Each finding: { ruleId, name, severity, masked, line, why, fix, file,
 *                 locations, occurrences }
 */
export function ruleEnabled(ruleId, options = {}) {
  const group = (RULE_META[ruleId] || {}).group;
  if (options.enabledRules && !options.enabledRules.includes(ruleId)) return false;
  if (options.disabledRules && options.disabledRules.includes(ruleId)) return false;
  if (options.enabledGroups && group && !options.enabledGroups.includes(group)) return false;
  if (options.disabledGroups && group && options.disabledGroups.includes(group)) return false;
  return true;
}

export function severityAtLeast(severity, minSeverity) {
  if (!minSeverity) return true;
  return SEVERITY_ORDER[severity] <= SEVERITY_ORDER[minSeverity];
}

export function scanText(text, fileName = 'pasted code', options = {}) {
  if (!text) return [];
  const findings = [];
  const lineOf = makeLineLookup(text);
  const inTestFile = isTestFile(fileName);
  const inExampleFile = isExampleFile(fileName);

  for (const rule of RULES) {
    if (!ruleEnabled(rule.id, options)) continue;
    rule.regex.lastIndex = 0;
    let m;
    while ((m = rule.regex.exec(text)) !== null) {
      let value;
      let severity = rule.severity;
      let name = rule.name;
      let why = rule.why;

      if (rule.id === 'generic-secret') {
        const varName = m[1];
        value = m[2] || m[3];
        // Unquoted member expression: apiKey = config.apiKey / process.env.X
        if (m[3] && /^[A-Za-z_$][\w$]*(\.[A-Za-z_$][\w$]*)+$/.test(value)) continue;
        if (!looksLikeRealSecret(value, { password: /pass/i.test(varName) })) continue;
        if (inTestFile || inExampleFile) {
          // A random-looking value in a test/example file is usually a
          // fixture. Report it softly instead of crying leak — but a
          // provider-format key (other rules) stays critical even here.
          // Backend-strict profile keeps it high instead of softening.
          severity = options.strictTestFiles ? 'high' : 'medium';
          name = inTestFile
            ? 'Hard-coded secret assignment (in test file — likely a dummy value, verify manually)'
            : 'Hard-coded secret assignment (in example file — likely a dummy value, verify manually)';
          why = 'This value looks random, but it sits in a test/example file, where dummy fixtures are normal. Verify manually: if it is a real secret, move it to a server-side environment variable and rotate it.';
        }
      } else if (rule.id === 'database-url') {
        value = m[0];
        const password = m[1];
        if (isPlaceholder(password) || hasDummyMarker(password) ||
            DEV_DB_PASSWORDS.has(password.toLowerCase()) || isWordLike(password)) {
          continue; // local-dev / dummy connection string
        }
      } else if (rule.id === 'razorpay-secret') {
        value = m[1];
        if (isPlaceholder(value) || hasDummyMarker(value) || isWordLike(value)) continue;
      } else {
        value = m[1] || m[0];
        if (isPlaceholder(value)) continue;
      }

      if (rule.id === 'jwt') {
        const payload = decodeJwtPayload(m[0]);
        if (payload && payload.role === 'service_role') {
          severity = 'critical';
          name = 'Supabase service_role key (JWT)';
        } else if (payload && payload.role === 'anon') {
          continue; // anon key is public by design when RLS is on
        }
      }
      if (!severityAtLeast(severity, options.minSeverity)) continue;
      const line = lineOf(m.index);
      // Evidence panel data (Playwright trace-style): why this matched.
      let signals;
      let confidence = 'high';
      if (rule.id === 'generic-secret') {
        signals = [
          'Secret-looking variable name with a hard-coded value',
          `Value looks random (entropy ${shannonEntropy(value).toFixed(1)}, mixed character classes, not word-like)`,
        ];
        confidence = (inTestFile || inExampleFile) ? 'uncertain' : 'medium';
        if (inTestFile || inExampleFile) signals.push('Sits in a test/example file, where dummy fixtures are normal');
      } else if (rule.id === 'database-url') {
        signals = ['Connection string contains a non-dummy password'];
      } else if (rule.id === 'jwt') {
        const payload = decodeJwtPayload(m[0]);
        signals = [payload && payload.role
          ? `JWT payload decoded locally: role = ${payload.role}`
          : 'JWT-shaped token (three base64 parts); role could not be confirmed'];
        confidence = payload && payload.role === 'service_role' ? 'high' : 'uncertain';
      } else {
        signals = [`Matches the known ${rule.provider || rule.name} key format`, 'Not a placeholder or publishable key'];
        if (inTestFile) signals.push('Found in a test file, but provider-format keys stay critical — fixtures should use fakes');
      }
      findings.push(withEvidence({
        ruleId: rule.id, name, severity,
        masked: mask(value), line,
        why, fix: rule.fix, file: fileName,
        locations: [{ file: fileName, line }], occurrences: 1,
        ...(inTestFile ? { inTestFile: true } : {}),
      }, { signals, confidence }));
    }
  }

  // Frontend-secret trap: VITE_ / NEXT_PUBLIC_ values ship to every browser.
  if (!ruleEnabled('frontend-secret', options) || !severityAtLeast('critical', options.minSeverity)) {
    return dedupeFindings(findings);
  }
  FRONTEND_PREFIX.lastIndex = 0;
  let fm;
  while ((fm = FRONTEND_PREFIX.exec(text)) !== null) {
    const [, prefix, rest, value] = fm;
    if (SAFE_PUBLIC.test(value)) continue;
    const looksSecretName = SECRET_WORDS.test(rest);
    const looksSecretValue = /^(sk-|sk_|rk_|ghp_|AKIA|AIza|sb_secret_|whsec_)/.test(value);
    if (!looksSecretName && !looksSecretValue) continue;
    // Name alone is not enough: VITE_API_KEY=expired-signature is a dummy,
    // not a leak. A provider-format value is always reported.
    if (!looksSecretValue && !looksLikeRealSecret(value)) continue;
    if (looksSecretValue && isPlaceholder(value)) continue;
    const line = lineOf(fm.index);
    findings.push(withEvidence({
      ruleId: 'frontend-secret',
      name: `Secret in ${prefix} variable (ships to browser)`,
      severity: 'critical',
      masked: mask(value), line,
      why: `${prefix} variables are copied into the JavaScript bundle at build time. Anyone can read this value in DevTools.`,
      fix: 'Remove the prefix, read the value only in server code, and rotate the secret — the deployed bundle already exposed it.',
      file: fileName,
      locations: [{ file: fileName, line }], occurrences: 1,
      ...(inTestFile ? { inTestFile: true } : {}),
    }, {
      signals: [
        `${prefix} prefix means the value is copied into the public JavaScript bundle`,
        looksSecretValue ? 'Value matches a known secret key format' : 'Variable name and random-looking value both look secret',
      ],
      confidence: 'high',
    }));
  }

  return dedupeFindings(findings);
}

/**
 * Scan one named file: the .env-file warning plus all secret patterns.
 * Used for loose files, folder uploads and zip entries alike.
 */
export function scanOneFile(name, text, options = {}) {
  const findings = [];
  if (ruleEnabled('env-file', options) && severityAtLeast('high', options.minSeverity) &&
      /(^|\/)\.env(\.|$)/.test(name) && !/example|sample|template/.test(name)) {
    findings.push(withEvidence({
      ruleId: 'env-file', name: '.env file included', severity: 'high',
      masked: name, line: 1,
      why: 'A real .env file usually holds live secrets. If this file reaches GitHub, every value in it is public.',
      fix: 'Add .env to .gitignore, commit only .env.example with empty values, and rotate anything already pushed.',
      file: name,
      locations: [{ file: name, line: 1 }], occurrences: 1,
    }, {
      signals: ['A real .env file (not .env.example) was included in the scan'],
      confidence: 'medium',
    }));
  }
  findings.push(...scanText(text, name, options));
  return findings;
}

export function scanFiles(files, options = {}) {
  // files: [{ name, text }] — duplicates across files/folders are merged.
  const all = [];
  for (const f of files) all.push(...scanOneFile(f.name, f.text, options));
  return dedupeFindings(all);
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
  if (meta.verdict) lines.push(`Verdict: ${meta.verdict}`);
  if (typeof meta.incompleteFiles === 'number' && meta.incompleteFiles > 0) {
    lines.push(`Files that could not be read (incomplete): ${meta.incompleteFiles}`);
  }
  lines.push(
    `Findings: ${total} (Critical ${counts.critical}, High ${counts.high}, Medium ${counts.medium})`,
    'Values are masked on purpose. KeyShield never exports full secret values — masking is the protection.',
    '',
  );
  for (const f of findings) {
    const places = f.occurrences > 1 ? ` — found in ${f.occurrences} places` : '';
    lines.push(`[${f.severity.toUpperCase()}] ${f.name} — ${f.file}:${f.line} — ${f.masked}${places}`);
    if (f.occurrences > 1 && f.locations) {
      for (const loc of f.locations) lines.push(`  - ${loc.file}:${loc.line}`);
    }
    lines.push(`  Why: ${f.why}`);
    if (f.signals && f.signals.length) lines.push(`  Evidence (${f.confidence || 'medium'} confidence): ${f.signals.join('; ')}`);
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
