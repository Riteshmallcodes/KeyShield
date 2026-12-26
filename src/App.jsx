import { useMemo, useRef, useState } from 'react';
import { scanText, summarize, buildReport, dedupeFindings, SAMPLE_CODE, RULES } from './lib/scanner.js';
import { buildFixPrompt } from './lib/fixPrompt.js';
import {
  readZipEntries, fileEntries, selectEntries, scanEntries,
  formatBytes, LARGE_ZIP_BYTES, MAX_ZIP_BYTES,
} from './lib/archive.js';

const STATUS_TEXT = {
  danger: { label: 'Danger — secrets found', cls: 'danger' },
  warning: { label: 'Warning — check these', cls: 'warning' },
  clean: { label: 'No common leaks found', cls: 'clean' },
};

const MAX_SHOWN_FINDINGS = 200;

function isZip(file) {
  return /\.zip$/i.test(file.name) || file.type === 'application/zip';
}

export default function App() {
  const [code, setCode] = useState('');
  const [fileFindings, setFileFindings] = useState(null);
  const [scanMeta, setScanMeta] = useState(null);
  const [progress, setProgress] = useState(null); // { done, total, label }
  const [notice, setNotice] = useState(null); // { kind: 'warn' | 'error', text }
  const [copied, setCopied] = useState(false);
  const [fixPrompt, setFixPrompt] = useState(null); // string while modal is open
  const [promptCopied, setPromptCopied] = useState(false);
  const promptRef = useRef(null);
  const [dragging, setDragging] = useState(false);
  const fileInput = useRef(null);
  const zipInput = useRef(null);
  const folderInput = useRef(null);

  const findings = useMemo(() => {
    if (fileFindings) return fileFindings;
    return code.trim() ? scanText(code) : [];
  }, [code, fileFindings]);

  const summary = summarize(findings);
  const scanned = Boolean(code.trim() || fileFindings);
  const status = STATUS_TEXT[summary.status];
  const busy = progress !== null;

  function clearAll() {
    setCode('');
    setFileFindings(null);
    setScanMeta(null);
    setNotice(null);
    setCopied(false);
  }

  /**
   * Scan a batch of entries ({ path, size, loadText }) with filtering
   * and progress, then merge the result into the current report state.
   */
  async function scanBatch(entries, { source, filterExtensions }) {
    const { selected, skipped } = selectEntries(entries, { filterExtensions });
    const skippedTotal = Object.values(skipped).reduce((a, b) => a + b, 0);
    setProgress({ done: 0, total: selected.length, label: source });
    const result = await scanEntries(selected, ({ done, total }) => {
      setProgress({ done, total, label: source });
    });
    return { ...result, skipped, skippedTotal, totalEntries: entries.length };
  }

  async function runScan(jobs) {
    // jobs: [{ source, entries, filterExtensions }] — run one by one so
    // a zip + loose files dropped together still produce one report.
    setNotice(null);
    setCode('');
    const started = performance.now();
    const allFindings = [];
    let scannedFiles = 0;
    let skippedFiles = 0;
    let bytesScanned = 0;
    const sources = [];
    try {
      for (const job of jobs) {
        const r = await scanBatch(job.entries, job);
        allFindings.push(...r.findings);
        scannedFiles += r.scannedFiles;
        skippedFiles += r.skippedTotal + r.unreadable;
        bytesScanned += r.bytesScanned;
        sources.push(job.source);
      }
    } finally {
      setProgress(null);
    }
    setFileFindings(dedupeFindings(allFindings));
    setScanMeta({
      source: sources.join(', '),
      scannedFiles,
      skippedFiles,
      bytesScanned,
      seconds: (performance.now() - started) / 1000,
    });
    if (scannedFiles === 0) {
      setNotice({
        kind: 'warn',
        text: 'No code or config files were found to scan. KeyShield skips dependency folders (node_modules), build output, images and other binary files.',
      });
    }
  }

  async function handleFiles(list) {
    const files = [...list];
    if (!files.length || busy) return;
    const jobs = [];
    const loose = files.filter((f) => !isZip(f));
    if (loose.length) {
      jobs.push({
        source: loose.length === 1 ? loose[0].name : `${loose.length} files`,
        entries: fileEntries(loose),
        filterExtensions: false,
      });
    }
    for (const zipFile of files.filter(isZip)) {
      if (zipFile.size > MAX_ZIP_BYTES) {
        setNotice({
          kind: 'error',
          text: `${zipFile.name} is ${formatBytes(zipFile.size)}. KeyShield scans zips up to ${formatBytes(MAX_ZIP_BYTES)} in the browser — please remove large media or dependency folders and zip again.`,
        });
        continue;
      }
      if (zipFile.size > LARGE_ZIP_BYTES) {
        setNotice({
          kind: 'warn',
          text: `${zipFile.name} is ${formatBytes(zipFile.size)} — a large zip. Only code and config files inside will be scanned, so it should still finish quickly, but a slow device may take longer.`,
        });
      }
      setProgress({ done: 0, total: 0, label: `Opening ${zipFile.name}` });
      try {
        const entries = await readZipEntries(zipFile);
        jobs.push({ source: zipFile.name, entries, filterExtensions: true });
      } catch {
        setProgress(null);
        setNotice({ kind: 'error', text: `Could not open ${zipFile.name}. It may not be a valid zip file.` });
      }
    }
    if (jobs.length) await runScan(jobs);
    else setProgress(null);
  }

  async function handleFolder(list) {
    const files = [...list];
    if (!files.length || busy) return;
    const root = (files[0].webkitRelativePath || '').split('/')[0] || 'folder';
    await runScan([{
      source: `${root}/ (${files.length} files)`,
      entries: fileEntries(files),
      filterExtensions: true,
    }]);
  }

  async function copyReport() {
    await navigator.clipboard.writeText(buildReport(findings, scanMeta || {}));
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  }

  function openFixPrompt() {
    setPromptCopied(false);
    setFixPrompt(buildFixPrompt(findings, scanMeta || {}));
  }

  async function copyFixPrompt() {
    try {
      await navigator.clipboard.writeText(fixPrompt);
      setPromptCopied(true);
      setTimeout(() => setPromptCopied(false), 2000);
    } catch {
      // Clipboard blocked (permissions/insecure context): select the text
      // so the user can copy it manually with Ctrl/Cmd+C.
      if (promptRef.current) {
        promptRef.current.focus();
        promptRef.current.select();
      }
    }
  }

  function downloadReport() {
    const blob = new Blob([buildReport(findings, scanMeta || {})], { type: 'text/markdown' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'keyshield-report.md';
    a.click();
    URL.revokeObjectURL(url);
  }

  const progressPct = progress && progress.total > 0
    ? Math.round((progress.done / progress.total) * 100)
    : 0;

  return (
    <div className="page">
      <header className="header">
        <div className="header-inner">
          <div className="brand">
            <span className="brand-mark" aria-hidden="true">
              <svg viewBox="0 0 24 24" fill="none" xmlns="http://www.w3.org/2000/svg">
                <path d="M12 2.5 20 5.5v6c0 5-3.4 8.4-8 10-4.6-1.6-8-5-8-10v-6l8-3Z" fill="#ffffff" fillOpacity="0.22" stroke="#ffffff" strokeWidth="1.8" strokeLinejoin="round" />
                <path d="m8.5 12 2.4 2.4L15.7 9.6" stroke="#ffffff" strokeWidth="2.2" strokeLinecap="round" strokeLinejoin="round" />
              </svg>
            </span>
            <div>
              <h1>KeyShield</h1>
              <p>Scan your code, folder or project zip for leaked API keys before you ship.</p>
            </div>
          </div>
          <a className="insta" href="https://www.instagram.com/money.mantra.hindi/" target="_blank" rel="noreferrer">
            @money.mantra.hindi
          </a>
        </div>
      </header>

      <main className="main">
        <div className="privacy">
          🔒 <strong>Private by design:</strong> scanning happens in your browser.
          Your code, folder and zip are never uploaded to a server.
        </div>

        <section
          className={`panel dropzone ${dragging ? 'dragging' : ''}`}
          onDragOver={(e) => { e.preventDefault(); setDragging(true); }}
          onDragLeave={() => setDragging(false)}
          onDrop={(e) => { e.preventDefault(); setDragging(false); handleFiles(e.dataTransfer.files); }}
        >
          <div className="panel-head">
            <h2><span className="step">1.</span> Paste code, drop a zip, or choose a folder</h2>
            <div className="actions">
              <button type="button" className="primary" disabled={busy} onClick={() => { clearAll(); setCode(SAMPLE_CODE); }}>
                Try sample code
              </button>
              <button type="button" disabled={busy} onClick={() => zipInput.current.click()}>
                Choose zip
              </button>
              <button type="button" disabled={busy} onClick={() => folderInput.current.click()}>
                Choose folder
              </button>
              <button type="button" disabled={busy} onClick={() => fileInput.current.click()}>
                Choose files
              </button>
              {(code || fileFindings) && !busy && (
                <button type="button" onClick={clearAll}>Clear</button>
              )}
            </div>
          </div>
          <input
            ref={fileInput}
            type="file"
            multiple
            hidden
            onChange={(e) => { handleFiles(e.target.files); e.target.value = ''; }}
          />
          <input
            ref={zipInput}
            type="file"
            accept=".zip,application/zip"
            hidden
            onChange={(e) => { handleFiles(e.target.files); e.target.value = ''; }}
          />
          <input
            ref={(el) => {
              folderInput.current = el;
              if (el) {
                el.setAttribute('webkitdirectory', '');
                el.setAttribute('directory', '');
              }
            }}
            type="file"
            multiple
            hidden
            onChange={(e) => { handleFolder(e.target.files); e.target.value = ''; }}
          />

          {notice && <p className={`notice ${notice.kind}`}>{notice.text}</p>}

          {busy && (
            <div className="progress" role="progressbar" aria-valuenow={progressPct} aria-valuemin="0" aria-valuemax="100">
              <div className="progress-track">
                <div className="progress-fill" style={{ width: `${progress.total ? progressPct : 8}%` }} />
              </div>
              <p className="progress-label">
                {progress.total > 0
                  ? `Scanning ${progress.label} — ${progress.done} of ${progress.total} files (${progressPct}%)`
                  : `${progress.label}…`}
              </p>
            </div>
          )}

          {scanMeta && !busy && (
            <p className="files">
              Scanned {scanMeta.scannedFiles} file{scanMeta.scannedFiles === 1 ? '' : 's'}
              {' '}({formatBytes(scanMeta.bytesScanned)} of code) from {scanMeta.source}
              {' '}in {scanMeta.seconds.toFixed(1)}s
              {scanMeta.skippedFiles > 0 && ` · skipped ${scanMeta.skippedFiles} (dependencies, binaries, build output, oversized)`}
            </p>
          )}

          <textarea
            value={code}
            onChange={(e) => { setCode(e.target.value); setFileFindings(null); setScanMeta(null); }}
            placeholder="Paste your code, .env file, or config here…"
            spellCheck={false}
            rows={12}
          />
          <p className="hint">
            Tip: drop your whole project zip (up to 100 MB works smoothly) or choose the project
            folder. KeyShield opens it in your browser and scans only code and config files —
            node_modules, images and build output are skipped, so results come in seconds.
          </p>
        </section>

        <section className="panel">
          <h2><span className="step">2.</span> Result</h2>
          {!scanned && !busy ? (
            <p className="empty">Paste code, drop a zip or choose a folder above and the result appears here.</p>
          ) : busy && !fileFindings ? (
            <p className="empty">Scanning…</p>
          ) : (
            <>
              <div className={`status ${status.cls}`}>
                <strong>{status.label}</strong>
                <span className="status-counts">
                  <span className="count-pill">{summary.total} finding{summary.total === 1 ? '' : 's'}</span>
                  <span className="count-pill critical">Critical {summary.counts.critical}</span>
                  <span className="count-pill high">High {summary.counts.high}</span>
                  <span className="count-pill medium">Medium {summary.counts.medium}</span>
                </span>
              </div>

              {findings.length === 0 ? (
                <p className="empty">
                  No common secret patterns were found. This checks known key formats only —
                  it is not a guarantee that your app is safe.
                </p>
              ) : (
                <>
                  <ul className="findings">
                    {findings.slice(0, MAX_SHOWN_FINDINGS).map((f, i) => (
                      <li key={i} className={`finding ${f.severity}`}>
                        <div className="finding-head">
                          <span className={`badge ${f.severity}`}>{f.severity}</span>
                          <strong>{f.name}</strong>
                          <span className="where">{f.file}:{f.line}</span>
                          <code>{f.masked}</code>
                          {f.occurrences > 1 && (
                            <span className="where">found in {f.occurrences} places</span>
                          )}
                        </div>
                        {f.occurrences > 1 && f.locations && (
                          <ul className="locations">
                            {f.locations.map((loc, j) => (
                              <li key={j}>{loc.file}:{loc.line}</li>
                            ))}
                          </ul>
                        )}
                        <p><strong>Why it matters:</strong> {f.why}</p>
                        <p><strong>Fix:</strong> {f.fix}</p>
                      </li>
                    ))}
                  </ul>
                  {findings.length > MAX_SHOWN_FINDINGS && (
                    <p className="hint">
                      Showing the first {MAX_SHOWN_FINDINGS} of {findings.length} findings —
                      download the report for the full list.
                    </p>
                  )}
                </>
              )}

              <div className="actions report-actions">
                <button type="button" onClick={copyReport}>{copied ? 'Copied ✓' : 'Copy report'}</button>
                <button type="button" className="primary" onClick={downloadReport}>Download report</button>
                <button
                  type="button"
                  className="primary"
                  onClick={openFixPrompt}
                  disabled={findings.length === 0}
                  title={findings.length === 0 ? 'No findings to fix — run a scan that finds a leak first' : undefined}
                >
                  Get Fix Prompt
                </button>
              </div>
              <p className="hint">
                {findings.length > 0
                  ? 'Tap “Get Fix Prompt” to get a ready-to-paste prompt for your AI coding tool (ChatGPT, Claude, Cursor…) — it lists every finding (masked) with step-by-step fix instructions. Found a real key? Rotate it first — deleting the line is not enough, because the value stays in git history and deployed bundles.'
                  : '“Get Fix Prompt” becomes available when a scan finds a leak — there is nothing to fix yet.'}
              </p>
            </>
          )}
        </section>

        <section className="panel">
          <h2>What KeyShield checks</h2>
          <div className="chips">
            {RULES.map((r) => <span key={r.id} className="chip">{r.name}</span>)}
            <span className="chip">VITE_ / NEXT_PUBLIC_ secret trap</span>
            <span className="chip">.env file exposure</span>
            <span className="chip">Whole folder / project zip</span>
          </div>
          <p className="hint">
            Publishable keys that are safe in frontend code (Stripe pk_, Supabase anon/publishable,
            Razorpay key ID), placeholders like “your-api-key-here”, and word-like dummy values
            (for example “expired-signature” or “saved-wallet” in tests) are ignored on purpose.
            The same secret found in several folders is reported once, with every location listed.
            No scanner is 100% accurate — KeyShield checks known formats and random-looking values,
            so always verify a finding before you rotate, and never treat a clean result as a guarantee.
          </p>
        </section>
      </main>

      <footer className="footer">
        <p>
          Built by Ritesh Kumar Mall · More money tips in Hindi on Instagram:{' '}
          <a href="https://www.instagram.com/money.mantra.hindi/" target="_blank" rel="noreferrer">
            @money.mantra.hindi
          </a>
        </p>
      </footer>

      {fixPrompt !== null && (
        <div
          className="modal-overlay"
          role="presentation"
          onClick={() => setFixPrompt(null)}
          onKeyDown={(e) => { if (e.key === 'Escape') setFixPrompt(null); }}
        >
          <div
            className="modal"
            role="dialog"
            aria-modal="true"
            aria-label="Fix prompt for your AI coding tool"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="modal-head">
              <h2>Fix prompt</h2>
              <button type="button" className="modal-close" aria-label="Close" onClick={() => setFixPrompt(null)}>
                ✕
              </button>
            </div>
            <p className="hint modal-hint">
              Paste this into your AI coding tool (Cursor, Claude Code, Copilot,
              ChatGPT…) inside your project. Secret values are masked — the prompt
              never contains a full key.
            </p>
            <textarea
              ref={promptRef}
              className="prompt-text"
              value={fixPrompt}
              readOnly
              rows={16}
              spellCheck={false}
              onFocus={(e) => e.target.select()}
            />
            <div className="actions report-actions">
              <button type="button" className="primary" onClick={copyFixPrompt}>
                {promptCopied ? 'Copied ✓' : 'Copy prompt'}
              </button>
              <button type="button" onClick={() => setFixPrompt(null)}>Close</button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
