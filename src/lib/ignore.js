// KeyShield ignore list + baseline.
//
// Inspired by Playwright's expected-fail annotations (a suppression
// must carry a reason and should expire, or it rots) and Bruno's
// plain-text, Git-friendly files: suppressions live in a readable
// .keyshieldignore file keyed by masked fingerprint — never by the
// full secret. A baseline records today's findings so the next scan
// only shouts about NEW leaks. Pure functions, shared by web + CLI.

export const IGNORE_FILE_NAME = '.keyshieldignore';
export const BASELINE_FILE_NAME = 'keyshield-baseline.json';

function isExpired(entry, today) {
  return Boolean(entry.expires && today && entry.expires < today);
}

/**
 * Parse .keyshieldignore text. One suppression per line:
 *   fingerprint  # reason: dummy fixture | expires: 2027-01-01
 * Lines starting with # are comments. Bad lines are reported, not
 * silently dropped.
 * Returns { entries: [{ fingerprint, reason, expires }], errors }.
 */
export function parseIgnoreFile(text) {
  const entries = [];
  const errors = [];
  const lines = String(text || '').split('\n');
  lines.forEach((raw, i) => {
    const line = raw.trim();
    if (!line || line.startsWith('#')) return;
    const [head, ...rest] = line.split('#');
    const fingerprint = head.trim().split(/\s+/)[0];
    if (!/^[a-z0-9-]+:[0-9a-f]{8,}$/i.test(fingerprint)) {
      errors.push(`Line ${i + 1}: "${line}" does not start with a finding fingerprint (for example openai-key:0123abcd…).`);
      return;
    }
    const note = rest.join('#');
    const reasonMatch = note.match(/reason:\s*([^|]+)/i);
    const expiresMatch = note.match(/expires:\s*(\d{4}-\d{2}-\d{2})/i);
    entries.push({
      fingerprint,
      reason: reasonMatch ? reasonMatch[1].trim() : '',
      expires: expiresMatch ? expiresMatch[1] : '',
    });
  });
  return { entries, errors };
}

export function serializeIgnoreFile(entries) {
  const lines = [
    '# KeyShield ignore list — one suppressed finding per line.',
    '# Fingerprints are hashes of rule + masked value; no secret is stored here.',
    '# Every suppression needs a reason, and an expiry date keeps it honest.',
  ];
  for (const e of entries) {
    const parts = [];
    if (e.reason) parts.push(`reason: ${e.reason}`);
    if (e.expires) parts.push(`expires: ${e.expires}`);
    lines.push(parts.length ? `${e.fingerprint}  # ${parts.join(' | ')}` : e.fingerprint);
  }
  return `${lines.join('\n')}\n`;
}

/**
 * Split findings into shown / ignored. Expired suppressions stop
 * working (the finding comes back) and are reported separately so the
 * user can renew or fix.
 */
export function applyIgnoreList(findings, entries, { today } = {}) {
  const byFingerprint = new Map(entries.map((e) => [e.fingerprint, e]));
  const shown = [];
  const ignored = [];
  const expired = [];
  for (const f of findings) {
    const entry = byFingerprint.get(f.fingerprint);
    if (!entry) shown.push(f);
    else if (isExpired(entry, today)) {
      shown.push(f);
      expired.push({ finding: f, entry });
    } else ignored.push({ finding: f, entry });
  }
  return { shown, ignored, expired };
}

// --- Baseline -------------------------------------------------------------
// A baseline is a snapshot of known findings (fingerprints only).
// Next scan: baseline findings are "known", anything else is "new".

export function createBaseline(findings, { createdAt } = {}) {
  return {
    tool: 'keyshield',
    kind: 'baseline',
    version: 1,
    createdAt: createdAt || new Date().toISOString().slice(0, 10),
    fingerprints: [...new Set(findings.map((f) => f.fingerprint))].sort(),
  };
}

export function parseBaseline(text) {
  let raw;
  try {
    raw = JSON.parse(text);
  } catch (err) {
    return { ok: false, baseline: null, errors: [`Baseline is not valid JSON: ${err.message}`] };
  }
  const errors = [];
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) errors.push('Baseline must be a JSON object.');
  else {
    if (raw.kind !== 'baseline') errors.push('This file is not a KeyShield baseline (kind must be "baseline").');
    if (!Array.isArray(raw.fingerprints) || raw.fingerprints.some((v) => typeof v !== 'string')) {
      errors.push('Baseline fingerprints must be a list of strings.');
    }
  }
  return errors.length
    ? { ok: false, baseline: null, errors }
    : { ok: true, baseline: raw, errors: [] };
}

export function applyBaseline(findings, baseline) {
  const known = new Set(baseline ? baseline.fingerprints : []);
  const fresh = findings.filter((f) => !known.has(f.fingerprint));
  const knownFindings = findings.filter((f) => known.has(f.fingerprint));
  return { fresh, known: knownFindings };
}
