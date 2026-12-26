import { test } from 'node:test';
import assert from 'node:assert/strict';
import JSZip from 'jszip';
import {
  classifyEntry, selectEntries, scanEntries, readZipEntries, MAX_FILE_BYTES,
} from '../src/lib/archive.js';
import { buildReport } from '../src/lib/scanner.js';

// All keys below are fake and assembled from fragments, so no complete
// key-shaped string exists in this file (GitHub secret scanning would
// otherwise block pushing this very tool).
const fake = (...parts) => parts.join('');
const OPENAI_KEY = fake('sk-', 'proj-', 'Ab3dEf6h', 'IjKlMnOp', 'QrStUvWx', 'Yz012345', '6789abcd');
const STRIPE_SECRET = fake('sk_', 'live_', '51H7qwer', 'tyuiopas', 'dfghjklz', 'xcvbnm1234');

async function makeZip(files) {
  const zip = new JSZip();
  for (const [path, content] of Object.entries(files)) zip.file(path, content);
  return zip.generateAsync({ type: 'uint8array' });
}

test('classifyEntry scans code/config and skips the rest', () => {
  assert.equal(classifyEntry('src/app.js', 100).scan, true);
  assert.equal(classifyEntry('src/App.tsx', 100).scan, true);
  assert.equal(classifyEntry('.env', 100).scan, true);
  assert.equal(classifyEntry('config/.env.production', 100).scan, true);
  assert.equal(classifyEntry('server.py', 100).scan, true);
  assert.equal(classifyEntry('docker-compose.yml', 100).scan, true);
  assert.equal(classifyEntry('keys/private.pem', 100).scan, true);

  assert.equal(classifyEntry('node_modules/react/index.js', 100).reason, 'ignored-folder');
  assert.equal(classifyEntry('.git/config', 100).reason, 'ignored-folder');
  assert.equal(classifyEntry('dist/assets/index.js', 100).reason, 'ignored-folder');
  assert.equal(classifyEntry('public/logo.png', 100).reason, 'not-code');
  assert.equal(classifyEntry('public/video.mp4', 100).reason, 'not-code');
  assert.equal(classifyEntry('package-lock.json', 100).reason, 'lockfile');
  assert.equal(classifyEntry('src/bundle.min.js', 100).reason, 'not-code');
  assert.equal(classifyEntry('src/huge.js', MAX_FILE_BYTES + 1).reason, 'too-large');
});

test('zip scan finds keys in code, ignores node_modules and binaries', async () => {
  const data = await makeZip({
    'my-app/src/config.js': `const k = "${OPENAI_KEY}";`,
    'my-app/.env': `STRIPE_KEY=${STRIPE_SECRET}`,
    'my-app/node_modules/pkg/index.js': `const k = "${OPENAI_KEY}";`,
    'my-app/public/logo.png': 'not really a png',
    'my-app/README.md': '# hello, no secrets here',
  });
  const entries = await readZipEntries(data);
  const { selected, skipped } = selectEntries(entries);
  assert.equal(skipped['ignored-folder'], 1);
  assert.equal(skipped['not-code'], 1);

  const progress = [];
  const { findings, scannedFiles } = await scanEntries(selected, (p) => progress.push(p));
  assert.equal(scannedFiles, 3);
  const files = findings.map((f) => f.file);
  assert.ok(files.includes('my-app/src/config.js'));
  assert.ok(files.includes('my-app/.env'));
  assert.ok(!files.some((f) => f.includes('node_modules')));
  assert.ok(findings.some((f) => f.ruleId === 'openai-key'));
  assert.ok(findings.some((f) => f.ruleId === 'stripe-secret'));
  assert.ok(findings.some((f) => f.ruleId === 'env-file'));
  assert.equal(progress[progress.length - 1].done, selected.length);
});

test('oversized file inside zip is skipped without scanning', async () => {
  const big = `const k = "${OPENAI_KEY}";\n` + 'x'.repeat(MAX_FILE_BYTES);
  const data = await makeZip({
    'app/big.js': big,
    'app/small.js': 'const ok = true;',
  });
  const entries = await readZipEntries(data);
  const { selected, skipped } = selectEntries(entries);
  assert.equal(skipped['too-large'], 1);
  const { findings } = await scanEntries(selected);
  assert.equal(findings.length, 0);
});

test('folder-style entries scan with paths, report has path and no full key', async () => {
  const entries = [
    { path: 'proj/src/keys.js', size: 60, loadText: async () => `// line1\nconst k = "${OPENAI_KEY}";` },
    { path: 'proj/node_modules/x/index.js', size: 60, loadText: async () => `const k = "${OPENAI_KEY}";` },
    { path: 'proj/photo.jpg', size: 60, loadText: async () => 'binary' },
  ];
  const { selected } = selectEntries(entries);
  assert.equal(selected.length, 1);
  const { findings } = await scanEntries(selected);
  assert.equal(findings[0].file, 'proj/src/keys.js');
  assert.equal(findings[0].line, 2);
  const report = buildReport(findings, { source: 'proj.zip', scannedFiles: 1, skippedFiles: 2 });
  assert.ok(report.includes('proj/src/keys.js:2'));
  assert.ok(report.includes('Source: proj.zip'));
  assert.ok(!report.includes(OPENAI_KEY));
});

test('many files scan in chunks with progress and stay fast', async () => {
  const entries = Array.from({ length: 600 }, (_, i) => ({
    path: `proj/src/file-${i}.js`,
    size: 80,
    loadText: async () => `export const value${i} = ${i}; // clean code`,
  }));
  entries.push({
    path: 'proj/src/leak.js', size: 60,
    loadText: async () => `const k = "${OPENAI_KEY}";`,
  });
  const { selected } = selectEntries(entries);
  let progressCalls = 0;
  const started = Date.now();
  const { findings, scannedFiles } = await scanEntries(selected, () => { progressCalls += 1; });
  assert.equal(scannedFiles, 601);
  assert.equal(findings.length, 1);
  assert.ok(progressCalls >= 1);
  assert.ok(Date.now() - started < 10000, 'scan should finish well under 10s');
});

test('unreadable entries are counted, not fatal', async () => {
  const entries = [
    { path: 'proj/broken.js', size: 10, loadText: async () => { throw new Error('bad zip entry'); } },
    { path: 'proj/ok.js', size: 10, loadText: async () => 'const ok = 1;' },
  ];
  const { selected } = selectEntries(entries);
  const { findings, scannedFiles, unreadable } = await scanEntries(selected);
  assert.equal(unreadable, 1);
  assert.equal(scannedFiles, 1);
  assert.equal(findings.length, 0);
});
