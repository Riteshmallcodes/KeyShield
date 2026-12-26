// KeyShield fix prompt — turns scan findings into a ready-to-paste
// prompt for an AI coding tool (Cursor, Claude Code, Copilot, ChatGPT…).
// Pure function, no DOM, unit-testable. Only masked values are included —
// the full secret never appears in the prompt.

import { summarize } from './scanner.js';

// A prompt with thousands of findings helps nobody; cap the list and
// point at the downloadable report for the rest.
export const MAX_PROMPT_FINDINGS = 100;

function findingLines(findings) {
  const shown = findings.slice(0, MAX_PROMPT_FINDINGS);
  const lines = shown.map((f, i) => {
    const head = `${i + 1}. [${f.severity.toUpperCase()}] ${f.name} — ${f.file}:${f.line} — masked value: ${f.masked}` +
      (f.occurrences > 1 ? ` — found in ${f.occurrences} places` : '');
    const places = f.occurrences > 1 && f.locations
      ? f.locations.map((loc) => `   - ${loc.file}:${loc.line}`)
      : [];
    return [head, ...places, `   Scanner note: ${f.fix}`].join('\n');
  });
  if (findings.length > shown.length) {
    lines.push(`…and ${findings.length - shown.length} more findings (see the full KeyShield report). Fix these first, then re-scan.`);
  }
  return lines;
}

function cleanPrompt(meta) {
  const lines = [
    'You are a senior security engineer. I scanned my project with KeyShield',
    '(a browser-based secret scanner) and it found no common leaked secrets.',
    'Help me keep it that way. Review my project and:',
    '',
    '1. Confirm `.env` and `.env.*` are in `.gitignore` (with `!.env.example`',
    '   as the only exception), and that `.env.example` exists with empty',
    '   placeholder values for every variable the app needs.',
    '2. Confirm no secret uses a frontend prefix (`VITE_`, `NEXT_PUBLIC_`,',
    '   `REACT_APP_`, `EXPO_PUBLIC_`) — those values are copied into the',
    '   JavaScript bundle and readable by every visitor. Only publishable',
    '   keys (Stripe `pk_`, Supabase anon/publishable, Razorpay key ID)',
    '   may live in frontend code.',
    '3. Search the whole repo (code, tests, docs, CI configs, Dockerfiles)',
    '   for hard-coded keys, tokens, passwords and connection strings, and',
    '   move anything you find to server-side environment variables.',
    '4. Add a pre-commit secret-scanning step (for example gitleaks) so a',
    '   leaked key is blocked before it is ever committed.',
    '5. Check git history for secrets committed in the past',
    '   (`git log -p -S "sk-"` style searches). If anything real was ever',
    '   pushed, tell me exactly which keys to rotate — deleting the line',
    '   is not enough.',
    '',
    'Rules: never print, log or commit a real secret value; keep behaviour',
    'unchanged; make the smallest diff that does the job; end with a short',
    'checklist of what you changed and what I still need to do manually.',
  ];
  if (meta.source) lines.splice(2, 0, `Scan source: ${meta.source}.`);
  return lines.join('\n');
}

export function buildFixPrompt(findings, meta = {}) {
  if (!findings || findings.length === 0) return cleanPrompt(meta);

  const { counts, total } = summarize(findings);
  const hasFrontend = findings.some((f) => f.ruleId === 'frontend-secret');
  const hasEnvFile = findings.some((f) => f.ruleId === 'env-file');
  const secretTypes = [...new Set(findings.map((f) => f.name))];

  const lines = [
    'You are a senior security engineer. Fix the leaked secrets in my project.',
    '',
    'I scanned the project with KeyShield (a browser-based secret scanner).',
    `It found ${total} finding${total === 1 ? '' : 's'} (Critical ${counts.critical}, High ${counts.high}, Medium ${counts.medium}).`,
  ];
  if (meta.source) lines.push(`Scan source: ${meta.source}.`);
  lines.push(
    'Values below are masked on purpose. Do NOT ask me to paste the real',
    'secret values, and never print, log or commit a real secret anywhere.',
    '',
    '## Findings',
    '',
    ...findingLines(findings),
    '',
    '## What I need you to do',
    '',
    '1. **Rotate first.** Every secret listed above must be treated as',
    '   compromised. For each type below, give me the exact dashboard steps',
    '   I must do manually to revoke/rotate it, and remind me that code',
    '   changes alone do not make a leaked key safe:',
    ...secretTypes.map((name) => `   - ${name}`),
    '',
    '2. **Remove secrets from code.** Replace every hard-coded value with a',
    '   server-side environment variable (clear SCREAMING_SNAKE_CASE names,',
    '   read via `process.env` or the framework equivalent). Add or update',
    '   `.env.example` with the same variable names and empty placeholder',
    '   values — never real values.',
    '',
    '3. **Protect env files.** Make sure `.gitignore` contains `.env` and',
    '   `.env.*` with `!.env.example` as the only exception' +
      (hasEnvFile ? ' — a real .env file was found in the scan, so also remove it from git tracking (`git rm --cached .env`).' : '.'),
    '',
    '4. **Frontend exposure.** `VITE_`, `NEXT_PUBLIC_`, `REACT_APP_` and',
    '   `EXPO_PUBLIC_` variables are copied into the JavaScript bundle at',
    '   build time, so any secret behind those prefixes is public.' +
      (hasFrontend
        ? ' The scan found exactly this problem: rename those variables without the prefix, move the API calls behind my own backend / API route / serverless function so the browser only talks to my server, and rotate those secrets because the deployed bundle already exposed them.'
        : ' Check that no secret uses one of those prefixes; if any API call needs a secret, move it behind my own backend / API route / serverless function so the browser only talks to my server.'),
    '   Only publishable keys (Stripe `pk_`, Supabase anon/publishable,',
    '   Razorpay key ID) may stay in frontend code.',
    '',
    '5. **Clean git history.** Search history for these secrets',
    '   (`git log -p -S "<prefix>"`, `git grep` across revisions). If a',
    '   secret was ever pushed: rotation (step 1) is mandatory; then purge',
    '   it from history with `git filter-repo` (or BFG Repo-Cleaner),',
    '   force-push, tell me to have collaborators re-clone, and resolve any',
    '   GitHub secret-scanning alerts. Warn me before any force-push and',
    '   explain what it rewrites.',
    '',
    '6. **Find every copy.** Search the whole repo — source, tests, docs,',
    '   CI configs, Dockerfiles, seed/fixture files — for other copies of',
    '   these values or similar hard-coded secrets, and fix them the same',
    '   way. CI should read secrets from the CI secret store, not files.',
    '',
    '7. **Verify.** After the changes: the app still builds and tests pass',
    '   with the new environment variables set; a fresh secret scan (for',
    '   example gitleaks or KeyShield) finds nothing; the production',
    '   JavaScript bundle contains none of the old values; and the old keys',
    '   are confirmed revoked in their dashboards.',
    '',
    '## Rules',
    '',
    '- Keep app behaviour identical; smallest diff that fixes the leaks.',
    '- Never commit a real secret, a real `.env`, or print secret values in',
    '  code, comments, logs, or your replies.',
    '- If a finding looks like a false positive (publishable key, test',
    '  fixture, placeholder), say so and explain why instead of changing it.',
    '- End with: (a) a summary of files changed, (b) the manual rotation',
    '  checklist for me, (c) anything you could not verify.',
  );
  return lines.join('\n');
}
