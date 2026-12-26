import { test } from 'node:test';
import assert from 'node:assert/strict';
import { scanText, scanOneFile } from '../src/lib/scanner.js';
import { buildFixPrompt, MAX_PROMPT_FINDINGS } from '../src/lib/fixPrompt.js';

// Fake keys assembled from fragments, same pattern as scanner.test.mjs,
// so no complete key-shaped string exists in this file.
const fake = (...parts) => parts.join('');
const OPENAI_KEY = fake('sk-', 'proj-', 'Ab3dEf6h', 'IjKlMnOp', 'QrStUvWx', 'Yz012345', '6789abcd');
const VITE_KEY = fake('sk-', 'proj-', 'Zx9Yw8Vu', '7Ts6Rq5P', 'o4Nm3Lk2', 'Ji1Hg0Fe', 'DcBa9876');

test('fix prompt lists findings with file, line, severity and masked value', () => {
  const findings = scanText(`const a = 1;\nconst k = "${OPENAI_KEY}";`, 'src/config.js');
  const prompt = buildFixPrompt(findings, { source: 'my-app.zip' });
  assert.match(prompt, /\[CRITICAL\] OpenAI API key — src\/config\.js:2/);
  assert.match(prompt, /masked value: sk-p••••abcd/);
  assert.match(prompt, /Scan source: my-app\.zip/);
  assert.match(prompt, /1 finding \(Critical 1, High 0, Medium 0\)/);
});

test('fix prompt never contains the full secret value', () => {
  const findings = scanText(`const k = "${OPENAI_KEY}";\nVITE_OPENAI_API_KEY=${VITE_KEY}`);
  const prompt = buildFixPrompt(findings);
  assert.ok(!prompt.includes(OPENAI_KEY), 'full OpenAI key leaked into prompt');
  assert.ok(!prompt.includes(VITE_KEY), 'full frontend key leaked into prompt');
});

test('fix prompt covers rotate, env vars, gitignore, frontend, history, verify', () => {
  const findings = scanText(`VITE_OPENAI_API_KEY=${VITE_KEY}`);
  const prompt = buildFixPrompt(findings);
  for (const needle of [
    'Rotate first',
    'environment variable',
    '.env.example',
    '.gitignore',
    'VITE_',
    'NEXT_PUBLIC_',
    'git filter-repo',
    'Verify',
    'Do NOT ask me to paste the real',
  ]) {
    assert.ok(prompt.includes(needle), `missing instruction: ${needle}`);
  }
  // Frontend finding gets the stronger, specific instruction.
  assert.match(prompt, /deployed bundle already exposed them/);
});

test('env file finding adds git rm --cached instruction', () => {
  const findings = scanOneFile('.env', `OPENAI_API_KEY=${OPENAI_KEY}`);
  const prompt = buildFixPrompt(findings);
  assert.match(prompt, /git rm --cached \.env/);
});

test('clean scan returns a hardening prompt, not an empty string', () => {
  const prompt = buildFixPrompt([]);
  assert.match(prompt, /no common leaked secrets/);
  assert.match(prompt, /\.gitignore/);
  assert.match(prompt, /gitleaks/);
});

test('very long finding lists are capped with a pointer to the report', () => {
  const finding = {
    ruleId: 'openai-key', name: 'OpenAI API key', severity: 'critical',
    masked: 'sk-p••••abcd', line: 1, why: 'w', fix: 'f', file: 'a.js',
  };
  const findings = Array.from({ length: MAX_PROMPT_FINDINGS + 5 }, (_, i) => ({ ...finding, line: i + 1 }));
  const prompt = buildFixPrompt(findings);
  assert.match(prompt, /and 5 more findings/);
  assert.ok(!prompt.includes(`a.js:${MAX_PROMPT_FINDINGS + 1} `), 'cap not applied');
});
