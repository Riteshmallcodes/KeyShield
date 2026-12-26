import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, mkdir, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';

import { runCli, parseArgs } from '../cli/keyshield.mjs';
import { scanText } from '../src/lib/scanner.js';
import { createBaseline } from '../src/lib/ignore.js';
import { serializeIgnoreFile } from '../src/lib/ignore.js';

const frag = (...parts) => parts.join('');
const OPENAI_KEY = frag('sk-', 'proj-', 'Ab3dEf6h', 'IjKlMnOp', 'QrStUvWx', 'Yz012345', '6789abcd');

async function makeProject() {
  const dir = await mkdtemp(path.join(tmpdir(), 'keyshield-cli-'));
  await mkdir(path.join(dir, 'src'));
  await mkdir(path.join(dir, 'node_modules', 'pkg'), { recursive: true });
  await writeFile(path.join(dir, 'src', 'config.js'), `const k = "${OPENAI_KEY}";\n`);
  await writeFile(path.join(dir, 'src', 'clean.js'), 'export const name = "Ritesh";\n');
  await writeFile(path.join(dir, 'node_modules', 'pkg', 'index.js'), `const k = "${OPENAI_KEY}";\n`);
  return dir;
}

function capture() {
  const out = [];
  const err = [];
  return {
    out, err,
    stdout: (s) => out.push(String(s)),
    stderr: (s) => err.push(String(s)),
  };
}

test('CLI: findings exit 1, JSON report masked, node_modules skipped', async () => {
  const dir = await makeProject();
  const io = capture();
  const code = await runCli([dir, '--json'], io);
  assert.equal(code, 1);
  const report = JSON.parse(io.out.join('\n'));
  assert.equal(report.verdict, 'FAIL');
  assert.equal(report.findings.length, 1);
  assert.equal(report.findings[0].ruleId, 'openai-key');
  assert.ok(!io.out.join('\n').includes(OPENAI_KEY));
});

test('CLI: clean folder exits 0, bad usage/config exits 2', async () => {
  const dir = await mkdtemp(path.join(tmpdir(), 'keyshield-clean-'));
  await writeFile(path.join(dir, 'app.js'), 'console.log("hello");\n');
  const io = capture();
  assert.equal(await runCli([dir], io), 0);
  assert.match(io.err.join('\n'), /PASS/);

  assert.equal(await runCli([], capture()), 2);
  assert.equal(await runCli([dir, '--profile', 'nope'], capture()), 2);
  assert.equal(await runCli([dir, '--wat'], capture()), 2);

  const badConfig = path.join(dir, 'keyshield.config.json');
  await writeFile(badConfig, '{"profile":"nope"}');
  const io2 = capture();
  assert.equal(await runCli([dir, '--config', badConfig], io2), 2);
  assert.match(io2.err.join('\n'), /Unknown profile/);
});

test('CLI: config, ignore and baseline files are honoured', async () => {
  const dir = await makeProject();
  const findings = scanText(`const k = "${OPENAI_KEY}";`, 'src/config.js');

  const ignorePath = path.join(dir, '.keyshieldignore');
  await writeFile(ignorePath, serializeIgnoreFile([
    { fingerprint: findings[0].fingerprint, reason: 'test fixture', expires: '2099-01-01' },
  ]));
  assert.equal(await runCli([dir, '--ignore', ignorePath], capture()), 0);

  const baselinePath = path.join(dir, 'keyshield-baseline.json');
  await writeFile(baselinePath, JSON.stringify(createBaseline(findings)));
  assert.equal(await runCli([dir, '--baseline', baselinePath], capture()), 0);

  const configPath = path.join(dir, 'keyshield.config.json');
  await writeFile(configPath, JSON.stringify({
    version: 1, profile: 'balanced', minSeverity: 'medium',
    disabledGroups: ['AI keys'], disabledRules: [],
  }));
  assert.equal(await runCli([dir, '--config', configPath], capture()), 0);
});

test('CLI argument parsing', () => {
  assert.deepEqual(parseArgs(['.', '--json']).paths, ['.']);
  assert.equal(parseArgs(['.', '--json']).json, true);
  assert.ok(parseArgs(['--profile']).error);
  assert.ok(parseArgs(['--nope']).error);
});
