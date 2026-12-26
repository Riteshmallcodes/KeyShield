// KeyShield reporters: one scan result, several report formats.
//
// Inspired by Playwright/Bruno/PHPUnit reporters — the same result
// model feeds Markdown (humans), JSON (tools/CI) and a standalone HTML
// page (sharing). Values are masked in every format; there is no
// unmasked export, because masking is the protection. Pure functions.

import { summarize, buildReport } from './scanner.js';

export const MASKING_NOTE =
  'Values are masked on purpose. KeyShield never exports full secret values — masking is the protection.';

/**
 * Honest verdict (PHPUnit-style: skipped/incomplete never renders
 * green). FAIL = critical found, WARN = other findings or files that
 * could not be read, PASS = nothing found and everything was read.
 */
export function computeVerdict(findings, meta = {}) {
  const { counts } = summarize(findings);
  const incomplete = meta.incompleteFiles || 0;
  if (counts.critical > 0) return 'FAIL';
  if (findings.length > 0 || incomplete > 0) return 'WARN';
  return 'PASS';
}

/** Coverage: how much of the project was actually looked at. */
export function computeCoverage(meta = {}) {
  const scanned = meta.scannedFiles || 0;
  const skipped = meta.skippedFiles || 0;
  const incomplete = meta.incompleteFiles || 0;
  const total = scanned + skipped + incomplete;
  return {
    scannedFiles: scanned,
    skippedFiles: skipped,
    incompleteFiles: incomplete,
    totalFiles: total,
    scannedPercent: total > 0 ? Math.round((scanned / total) * 100) : 100,
  };
}

export function filterFindings(findings, { criticalOnly = false } = {}) {
  return criticalOnly ? findings.filter((f) => f.severity === 'critical') : findings;
}

function publicFinding(f) {
  // Explicit allow-list: a report can never accidentally carry a raw
  // value even if the finding object grows new fields later.
  return {
    fingerprint: f.fingerprint,
    ruleId: f.ruleId,
    name: f.name,
    group: f.group,
    provider: f.provider,
    severity: f.severity,
    confidence: f.confidence,
    masked: f.masked,
    file: f.file,
    line: f.line,
    occurrences: f.occurrences,
    locations: f.locations,
    signals: f.signals || [],
    why: f.why,
    fix: f.fix,
    fixSnippet: f.fixSnippet || '',
  };
}

export function buildJsonReport(findings, meta = {}) {
  const shown = filterFindings(findings, meta);
  const { counts } = summarize(shown);
  return `${JSON.stringify({
    tool: 'keyshield',
    version: 1,
    generatedAt: meta.generatedAt || new Date().toISOString(),
    source: meta.source || null,
    profile: meta.profile || null,
    verdict: computeVerdict(findings, meta),
    coverage: computeCoverage(meta),
    criticalOnly: Boolean(meta.criticalOnly),
    summary: { total: shown.length, ...counts },
    masking: MASKING_NOTE,
    findings: shown.map(publicFinding),
  }, null, 2)}\n`;
}

export function buildMarkdownReport(findings, meta = {}) {
  const shown = filterFindings(findings, meta);
  return buildReport(shown, {
    ...meta,
    verdict: computeVerdict(findings, meta),
  });
}

function escapeHtml(value) {
  return String(value ?? '')
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
}

const SEVERITY_COLOR = { critical: '#dc2626', high: '#d97706', medium: '#ca8a04' };

export function buildHtmlReport(findings, meta = {}) {
  const shown = filterFindings(findings, meta);
  const { counts } = summarize(shown);
  const verdict = computeVerdict(findings, meta);
  const coverage = computeCoverage(meta);
  const verdictColor = verdict === 'FAIL' ? '#dc2626' : verdict === 'WARN' ? '#d97706' : '#059669';
  const rows = shown.map((f) => `
    <article class="finding" style="border-left-color:${SEVERITY_COLOR[f.severity]}">
      <h3><span class="badge" style="background:${SEVERITY_COLOR[f.severity]}">${escapeHtml(f.severity)}</span>
      ${escapeHtml(f.name)}</h3>
      <p class="where">${escapeHtml(f.file)}:${f.line} · <code>${escapeHtml(f.masked)}</code>
      ${f.occurrences > 1 ? ` · found in ${f.occurrences} places` : ''}</p>
      <p><strong>Why it matters:</strong> ${escapeHtml(f.why)}</p>
      ${(f.signals && f.signals.length)
        ? `<p><strong>Evidence (${escapeHtml(f.confidence || 'medium')} confidence):</strong> ${escapeHtml(f.signals.join('; '))}</p>` : ''}
      <p><strong>Fix:</strong> ${escapeHtml(f.fix)}</p>
      ${f.fixSnippet ? `<pre>${escapeHtml(f.fixSnippet)}</pre>` : ''}
    </article>`).join('\n');
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>KeyShield scan report — ${verdict}</title>
<style>
  body { font-family: system-ui, -apple-system, "Segoe UI", Roboto, Arial, sans-serif; margin: 0; background: #eefaf2; color: #0b2e22; }
  main { max-width: 860px; margin: 0 auto; padding: 28px 18px 48px; }
  h1 { margin: 0 0 6px; font-size: 30px; }
  .verdict { display: inline-block; color: #fff; font-weight: 800; border-radius: 999px; padding: 7px 18px; background: ${verdictColor}; }
  .meta, .note { color: #5b7a6c; line-height: 1.55; }
  .coverage { height: 12px; background: #dcf3e4; border-radius: 999px; overflow: hidden; margin: 10px 0 4px; }
  .coverage > div { height: 100%; background: #059669; width: ${coverage.scannedPercent}%; }
  .finding { background: #fff; border: 1px solid #cdeeda; border-left: 5px solid #94a3b8; border-radius: 16px; padding: 16px 18px; margin: 14px 0; }
  .finding h3 { margin: 0 0 8px; font-size: 17px; }
  .badge { color: #fff; text-transform: uppercase; font-size: 11px; letter-spacing: .05em; border-radius: 999px; padding: 4px 11px; }
  .where { font-family: ui-monospace, Consolas, monospace; font-size: 13px; color: #047857; word-break: break-all; }
  code { background: #fff1f1; color: #b91c1c; border-radius: 999px; padding: 2px 9px; }
  pre { background: #f2fbf5; border: 1px solid #cdeeda; border-radius: 12px; padding: 12px; overflow-x: auto; font-size: 13px; }
  a { color: #059669; font-weight: 700; }
</style>
</head>
<body>
<main>
  <h1>KeyShield scan report</h1>
  <p><span class="verdict">${verdict}</span></p>
  <p class="meta">
    ${meta.source ? `Source: ${escapeHtml(meta.source)}<br>` : ''}
    Findings: ${shown.length} (Critical ${counts.critical}, High ${counts.high}, Medium ${counts.medium})
    ${meta.criticalOnly ? ' · critical-only view' : ''}<br>
    Coverage: scanned ${coverage.scannedFiles} of ${coverage.totalFiles} files (${coverage.scannedPercent}%)
    · skipped ${coverage.skippedFiles} · incomplete ${coverage.incompleteFiles}
  </p>
  <div class="coverage" aria-hidden="true"><div></div></div>
  <p class="note">${escapeHtml(MASKING_NOTE)} A clean result is not a guarantee of safety.</p>
  ${shown.length ? rows : '<p>No common secret patterns found in this view.</p>'}
  <p class="note">Scanned locally with KeyShield · <a href="https://www.instagram.com/money.mantra.hindi/">@money.mantra.hindi</a></p>
</main>
</body>
</html>
`;
}
