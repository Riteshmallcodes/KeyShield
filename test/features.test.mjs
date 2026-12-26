import { test } from 'node:test';
import assert from 'node:assert/strict';

import { scanText, ALL_RULES, RULE_GROUPS, fingerprintOf } from '../src/lib/scanner.js';
import {
  DEFAULT_CONFIG, PROFILES, validateConfig, parseConfig,
  serializeConfig, resolveScanOptions,
} from '../src/lib/config.js';
import {
  parseIgnoreFile, serializeIgnoreFile, applyIgnoreList,
  createBaseline, parseBaseline, applyBaseline,
} from '../src/lib/ignore.js';
import {
  buildJsonReport, buildHtmlReport, buildMarkdownReport,
  computeVerdict, computeCoverage, filterFindings, MASKING_NOTE,
} from '../src/lib/reports.js';
import { RULE_CORPUS, runCorpus, testRule } from '../src/lib/ruleCorpus.js';
import { buildFixPrompt } from '../src/lib/fixPrompt.js';

const frag = (...parts) => parts.join('');
const OPENAI_KEY = frag('sk-', 'proj-', 'Ab3dEf6h', 'IjKlMnOp', 'QrStUvWx', 'Yz012345', '6789abcd');
const GENERIC = frag('Ab3dEf6h', 'IjKlMnOp', 'QrStUvWx');
const CODE = `const k = "${OPENAI_KEY}";\nconst api_key = "${GENERIC}";`;

test('every rule belongs to a pack and findings carry evidence', () => {
  for (const rule of ALL_RULES) {
    assert.ok(RULE_GROUPS.includes(rule.group), `${rule.id} has a group`);
    assert.ok(rule.provider && rule.fixSnippet, `${rule.id} has provider + snippet`);
  }
  const [f] = scanText(CODE, 'src/config.js');
  assert.equal(f.group, 'AI keys');
  assert.equal(f.confidence, 'high');
  assert.ok(f.signals.length >= 1);
  assert.ok(f.fixSnippet.includes('process.env'));
  assert.equal(f.fingerprint, fingerprintOf(f.ruleId, f.masked));
  // Fingerprint is stable across files/lines for the same secret.
  const [g] = scanText(`\n\nconst k = "${OPENAI_KEY}";`, 'other/file.js');
  assert.equal(g.fingerprint, f.fingerprint);
});

test('config validation accepts good config and explains bad config', () => {
  const good = validateConfig({ version: 1, profile: 'quick', minSeverity: 'critical', disabledGroups: ['Generic'], disabledRules: ['jwt'] });
  assert.equal(good.ok, true);
  assert.equal(good.config.profile, 'quick');

  const bad = parseConfig('{"profile":"nope","minSeverity":"low","disabledRules":["nope"],"extra":1}');
  assert.equal(bad.ok, false);
  assert.ok(bad.errors.length >= 4);
  assert.match(bad.errors.join(' '), /Unknown profile/);
  assert.match(bad.errors.join(' '), /Unknown setting/);

  assert.equal(parseConfig('not json').ok, false);
  const roundTrip = parseConfig(serializeConfig(DEFAULT_CONFIG));
  assert.equal(roundTrip.ok, true);
  assert.deepEqual(roundTrip.config, DEFAULT_CONFIG);
});

test('profiles change strictness: quick is critical-only, frontend focuses packs', () => {
  const quick = resolveScanOptions({ ...DEFAULT_CONFIG, profile: 'quick', minSeverity: 'critical' });
  const quickFindings = scanText(CODE, 'src/config.js', quick);
  assert.ok(quickFindings.length >= 1);
  assert.ok(quickFindings.every((f) => f.severity === 'critical'));

  const frontend = resolveScanOptions({ ...DEFAULT_CONFIG, profile: 'frontend', minSeverity: 'high' });
  assert.ok(frontend.enabledGroups.includes('Frontend & env'));
  assert.ok(!frontend.enabledGroups.includes('Cloud & platforms'));

  const strict = resolveScanOptions({ ...DEFAULT_CONFIG, profile: 'backend-strict' });
  const strictFindings = scanText(`const api_key = "${GENERIC}";`, 'src/config.test.js', strict);
  assert.equal(strictFindings[0].severity, 'high');

  for (const id of Object.keys(PROFILES)) {
    assert.ok(PROFILES[id].label && PROFILES[id].description);
  }
});

test('disabled groups and rules switch scanning off', () => {
  const noAi = resolveScanOptions({ ...DEFAULT_CONFIG, disabledGroups: ['AI keys'] });
  assert.ok(!scanText(CODE, 'src/config.js', noAi).some((f) => f.ruleId === 'openai-key'));

  const noGeneric = resolveScanOptions({ ...DEFAULT_CONFIG, disabledRules: ['generic-secret'] });
  assert.ok(!scanText(CODE, 'src/config.js', noGeneric).some((f) => f.ruleId === 'generic-secret'));
});

test('ignore list: parse, serialize, apply, expiry brings finding back', () => {
  const findings = scanText(CODE, 'src/config.js');
  const target = findings[0];
  const text = serializeIgnoreFile([
    { fingerprint: target.fingerprint, reason: 'dummy fixture', expires: '2027-01-01' },
  ]);
  assert.ok(!text.includes(OPENAI_KEY));
  const parsed = parseIgnoreFile(text);
  assert.deepEqual(parsed.errors, []);
  assert.equal(parsed.entries[0].reason, 'dummy fixture');

  const applied = applyIgnoreList(findings, parsed.entries, { today: '2026-12-26' });
  assert.equal(applied.ignored.length, 1);
  assert.ok(!applied.shown.some((f) => f.fingerprint === target.fingerprint));

  const expired = applyIgnoreList(findings, parsed.entries, { today: '2027-06-01' });
  assert.equal(expired.expired.length, 1);
  assert.ok(expired.shown.some((f) => f.fingerprint === target.fingerprint));

  assert.equal(parseIgnoreFile('not-a-fingerprint # reason: x').errors.length, 1);
});

test('baseline: next scan only shows new findings', () => {
  const first = scanText(CODE, 'src/config.js');
  const baseline = createBaseline(first, { createdAt: '2026-12-26' });
  assert.ok(!JSON.stringify(baseline).includes(OPENAI_KEY));

  const parsed = parseBaseline(JSON.stringify(baseline));
  assert.equal(parsed.ok, true);
  assert.equal(parseBaseline('{"kind":"other","fingerprints":[]}').ok, false);
  assert.equal(parseBaseline('nope').ok, false);

  const same = applyBaseline(first, parsed.baseline);
  assert.equal(same.fresh.length, 0);
  assert.equal(same.known.length, first.length);

  const withNew = scanText(`${CODE}\nconst t = "${frag('ghp_', 'Ab3dEf6h', 'IjKlMnOp', 'QrStUvWx', 'Yz012345', '6789abcd', 'wxyz')}";`, 'src/config.js');
  const next = applyBaseline(withNew, parsed.baseline);
  assert.equal(next.fresh.length, 1);
  assert.equal(next.fresh[0].ruleId, 'github-token');
});

test('reports: JSON, HTML and Markdown from one result, always masked', () => {
  const findings = scanText(CODE, 'src/<config>.js');
  const meta = { source: 'proj.zip', scannedFiles: 8, skippedFiles: 2, incompleteFiles: 0 };

  const json = JSON.parse(buildJsonReport(findings, meta));
  assert.equal(json.verdict, 'FAIL');
  assert.equal(json.coverage.scannedPercent, 80);
  assert.equal(json.findings.length, findings.length);
  assert.ok(json.findings[0].signals.length >= 1);
  assert.ok(!JSON.stringify(json).includes(OPENAI_KEY));

  const html = buildHtmlReport(findings, meta);
  assert.match(html, /<!doctype html>/);
  assert.match(html, /FAIL/);
  assert.ok(html.includes('&lt;config&gt;'), 'file names are escaped');
  assert.ok(!html.includes(OPENAI_KEY));

  const md = buildMarkdownReport(findings, meta);
  assert.match(md, /Verdict: FAIL/);
  assert.ok(md.includes(MASKING_NOTE));
  assert.ok(!md.includes(OPENAI_KEY));

  const prompt = buildFixPrompt(findings, meta);
  assert.ok(!prompt.includes(OPENAI_KEY));
});

test('critical-only filter, verdict and coverage are honest', () => {
  const findings = scanText(CODE, 'src/config.js');
  const critical = filterFindings(findings, { criticalOnly: true });
  assert.ok(critical.every((f) => f.severity === 'critical'));
  assert.ok(critical.length < findings.length);

  assert.equal(computeVerdict(findings, {}), 'FAIL');
  assert.equal(computeVerdict([], {}), 'PASS');
  assert.equal(computeVerdict([], { incompleteFiles: 1 }), 'WARN');
  const mediumOnly = findings.filter((f) => f.severity !== 'critical');
  assert.equal(computeVerdict(mediumOnly, {}), 'WARN');

  assert.deepEqual(
    computeCoverage({ scannedFiles: 3, skippedFiles: 1, incompleteFiles: 1 }),
    { scannedFiles: 3, skippedFiles: 1, incompleteFiles: 1, totalFiles: 5, scannedPercent: 60 },
  );
});

test('rule corpus: every rule flags its positive and ignores its negative', () => {
  assert.equal(RULE_CORPUS.length, ALL_RULES.length);
  for (const result of runCorpus()) {
    assert.equal(result.positiveMatched, true, `${result.ruleId} positive`);
    assert.equal(result.negativeMatched, false, `${result.ruleId} negative`);
  }
});

test('template interpolation is not a leaked literal', () => {
  const code = 'const env = `VITE_OPENAI_API_KEY=${SOME_VALUE}`;';
  assert.equal(scanText(code, 'test/example.test.mjs').length, 0);
});

test('test this rule: one line, one rule, clear answer', () => {
  assert.equal(testRule('generic-secret', 'const api_key = "expired-signature";').matched, false);
  assert.equal(testRule('generic-secret', `const api_key = "${GENERIC}";`).matched, true);
  assert.equal(testRule('env-file', '.env').matched, true);
  assert.equal(testRule('env-file', '.env.example').matched, false);
  assert.ok(testRule('nope', 'x').error);
});
