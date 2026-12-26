#!/usr/bin/env node
// KeyShield CLI — the same pure scanner core as the web tool, for
// terminals and CI. Inspired by Bruno/Hoppscotch CLI runners: same
// files, same config, machine-readable output, honest exit code.
//
// Usage:
//   node cli/keyshield.mjs <folder-or-file> [more paths…]
//   node cli/keyshield.mjs . --json
//   node cli/keyshield.mjs . --profile quick
//   node cli/keyshield.mjs . --config keyshield.config.json
//   node cli/keyshield.mjs . --ignore .keyshieldignore
//   node cli/keyshield.mjs . --baseline keyshield-baseline.json
//   node cli/keyshield.mjs . --critical-only
//
// Exit code: 0 = no (new) findings, 1 = findings, 2 = usage/config error.
// Values are masked in every output. There is no unmasked mode.

import { readdir, readFile, stat } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { scanOneFile, dedupeFindings, summarize } from '../src/lib/scanner.js';
import { classifyEntry } from '../src/lib/archive.js';
import { DEFAULT_CONFIG, PROFILES, parseConfig, resolveScanOptions } from '../src/lib/config.js';
import { parseIgnoreFile, applyIgnoreList, parseBaseline, applyBaseline } from '../src/lib/ignore.js';
import { buildJsonReport, buildMarkdownReport, computeVerdict, filterFindings } from '../src/lib/reports.js';

const HELP = `KeyShield — scan a folder for leaked API keys and secrets.

Usage:
  node cli/keyshield.mjs <folder-or-file> [more paths…] [options]

Options:
  --json                 Print a JSON report (for tools and CI)
  --profile <name>       ${Object.keys(PROFILES).join(' | ')}
  --config <file>        keyshield.config.json to load
  --ignore <file>        .keyshieldignore suppressions to apply
  --baseline <file>      Only report findings that are new vs this baseline
  --critical-only        Only show critical findings
  --help                 Show this help

Exit code: 0 = clean, 1 = findings, 2 = usage or config error.
Values are always masked. There is no unmasked output mode.`;

export function parseArgs(argv) {
  const args = { paths: [], json: false, criticalOnly: false };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--json') args.json = true;
    else if (arg === '--critical-only') args.criticalOnly = true;
    else if (arg === '--help' || arg === '-h') args.help = true;
    else if (['--profile', '--config', '--ignore', '--baseline'].includes(arg)) {
      const value = argv[i + 1];
      if (!value || value.startsWith('--')) return { error: `${arg} needs a value.` };
      args[arg.slice(2)] = value;
      i += 1;
    } else if (arg.startsWith('--')) return { error: `Unknown option ${arg}. Run with --help.` };
    else args.paths.push(arg);
  }
  return args;
}

async function collectFiles(target) {
  const info = await stat(target);
  if (info.isFile()) return [{ abs: target, rel: target, size: info.size, explicit: true }];
  const out = [];
  async function walk(dir, prefix) {
    const entries = await readdir(dir, { withFileTypes: true });
    for (const entry of entries) {
      const rel = prefix ? `${prefix}/${entry.name}` : entry.name;
      const abs = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        // Prune dependency/build folders early, like the zip filter.
        if (classifyEntry(`${rel}/placeholder.js`, 1).reason === 'ignored-folder') continue;
        await walk(abs, rel);
      } else if (entry.isFile()) {
        const s = await stat(abs);
        out.push({ abs, rel, size: s.size, explicit: false });
      }
    }
  }
  const base = target === '.' ? '' : path.basename(path.resolve(target));
  await walk(target, base);
  return out;
}

export async function runCli(argv, { stdout = console.log, stderr = console.error } = {}) {
  const args = parseArgs(argv);
  if (args.error) {
    stderr(`KeyShield: ${args.error}`);
    return 2;
  }
  if (args.help || args.paths.length === 0) {
    stdout(HELP);
    return args.help ? 0 : 2;
  }

  let config = { ...DEFAULT_CONFIG };
  if (args.config) {
    let text;
    try {
      text = await readFile(args.config, 'utf8');
    } catch {
      stderr(`KeyShield: could not read config file ${args.config}.`);
      return 2;
    }
    const parsed = parseConfig(text);
    if (!parsed.ok) {
      stderr(`KeyShield: invalid config ${args.config}:\n- ${parsed.errors.join('\n- ')}`);
      return 2;
    }
    config = parsed.config;
  }
  if (args.profile) {
    if (!PROFILES[args.profile]) {
      stderr(`KeyShield: unknown profile "${args.profile}". Use one of: ${Object.keys(PROFILES).join(', ')}.`);
      return 2;
    }
    config = { ...config, profile: args.profile };
  }
  const options = resolveScanOptions(config);

  let ignoreEntries = [];
  if (args.ignore) {
    try {
      const parsed = parseIgnoreFile(await readFile(args.ignore, 'utf8'));
      if (parsed.errors.length) {
        stderr(`KeyShield: ignore file problems:\n- ${parsed.errors.join('\n- ')}`);
        return 2;
      }
      ignoreEntries = parsed.entries;
    } catch {
      stderr(`KeyShield: could not read ignore file ${args.ignore}.`);
      return 2;
    }
  }

  let baseline = null;
  if (args.baseline) {
    try {
      const parsed = parseBaseline(await readFile(args.baseline, 'utf8'));
      if (!parsed.ok) {
        stderr(`KeyShield: invalid baseline ${args.baseline}:\n- ${parsed.errors.join('\n- ')}`);
        return 2;
      }
      baseline = parsed.baseline;
    } catch {
      stderr(`KeyShield: could not read baseline file ${args.baseline}.`);
      return 2;
    }
  }

  const findings = [];
  let scannedFiles = 0;
  let skippedFiles = 0;
  let incompleteFiles = 0;
  for (const target of args.paths) {
    let files;
    try {
      files = await collectFiles(target);
    } catch {
      stderr(`KeyShield: could not read ${target}.`);
      return 2;
    }
    for (const file of files) {
      if (!file.explicit && !classifyEntry(file.rel, file.size).scan) {
        skippedFiles += 1;
        continue;
      }
      try {
        const text = await readFile(file.abs, 'utf8');
        scannedFiles += 1;
        findings.push(...scanOneFile(file.rel, text, options));
      } catch {
        incompleteFiles += 1;
      }
    }
  }

  let shown = dedupeFindings(findings);
  const today = new Date().toISOString().slice(0, 10);
  if (ignoreEntries.length) {
    shown = applyIgnoreList(shown, ignoreEntries, { today }).shown;
  }
  if (baseline) {
    shown = applyBaseline(shown, baseline).fresh;
  }

  const meta = {
    source: args.paths.join(', '),
    profile: config.profile,
    scannedFiles,
    skippedFiles,
    incompleteFiles,
    criticalOnly: args.criticalOnly,
  };
  if (args.json) {
    stdout(buildJsonReport(shown, meta).trimEnd());
  } else {
    stdout(buildMarkdownReport(shown, meta));
    const { counts } = summarize(filterFindings(shown, meta));
    stderr(`KeyShield verdict: ${computeVerdict(shown, meta)} — ${counts.critical} critical, ${counts.high} high, ${counts.medium} medium (${scannedFiles} files scanned, ${skippedFiles} skipped, ${incompleteFiles} incomplete).`);
  }
  const reportable = filterFindings(shown, meta);
  return reportable.length > 0 ? 1 : 0;
}

const isMain = process.argv[1] && fileURLToPath(import.meta.url) === path.resolve(process.argv[1]);
if (isMain) {
  process.exitCode = await runCli(process.argv.slice(2));
}
