import { useMemo, useRef, useState } from 'react';
import { scanText, scanFiles, summarize, buildReport, SAMPLE_CODE, RULES } from './lib/scanner.js';

const STATUS_TEXT = {
  danger: { label: 'Danger — secrets found', cls: 'danger' },
  warning: { label: 'Warning — check these', cls: 'warning' },
  clean: { label: 'No common leaks found', cls: 'clean' },
};

export default function App() {
  const [code, setCode] = useState('');
  const [fileFindings, setFileFindings] = useState(null);
  const [fileNames, setFileNames] = useState([]);
  const [copied, setCopied] = useState(false);
  const [dragging, setDragging] = useState(false);
  const fileInput = useRef(null);

  const findings = useMemo(() => {
    if (fileFindings) return fileFindings;
    return code.trim() ? scanText(code) : [];
  }, [code, fileFindings]);

  const summary = summarize(findings);
  const scanned = Boolean(code.trim() || fileFindings);
  const status = STATUS_TEXT[summary.status];

  async function handleFiles(list) {
    const files = [];
    for (const file of list) {
      if (file.size > 2 * 1024 * 1024) continue;
      files.push({ name: file.name, text: await file.text() });
    }
    if (!files.length) return;
    setFileNames(files.map((f) => f.name));
    setFileFindings(scanFiles(files));
    setCode('');
  }

  function clearAll() {
    setCode('');
    setFileFindings(null);
    setFileNames([]);
    setCopied(false);
  }

  async function copyReport() {
    await navigator.clipboard.writeText(buildReport(findings));
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  }

  function downloadReport() {
    const blob = new Blob([buildReport(findings)], { type: 'text/plain' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'keyshield-report.txt';
    a.click();
    URL.revokeObjectURL(url);
  }

  return (
    <div className="page">
      <header className="header">
        <div className="header-inner">
          <div>
            <h1>🛡️ KeyShield</h1>
            <p>Scan your code for leaked API keys before you ship.</p>
          </div>
          <a className="insta" href="https://www.instagram.com/money.mantra.hindi/" target="_blank" rel="noreferrer">
            @money.mantra.hindi
          </a>
        </div>
      </header>

      <main className="main">
        <div className="privacy">
          🔒 <strong>Private by design:</strong> scanning happens in your browser.
          Your code is never uploaded to a server.
        </div>

        <section
          className={`panel dropzone ${dragging ? 'dragging' : ''}`}
          onDragOver={(e) => { e.preventDefault(); setDragging(true); }}
          onDragLeave={() => setDragging(false)}
          onDrop={(e) => { e.preventDefault(); setDragging(false); handleFiles(e.dataTransfer.files); }}
        >
          <div className="panel-head">
            <h2>1. Paste code or drop files</h2>
            <div className="actions">
              <button type="button" onClick={() => { clearAll(); setCode(SAMPLE_CODE); }}>
                Try sample code
              </button>
              <button type="button" onClick={() => fileInput.current.click()}>
                Choose files
              </button>
              {(code || fileFindings) && (
                <button type="button" onClick={clearAll}>Clear</button>
              )}
            </div>
          </div>
          <input
            ref={fileInput}
            type="file"
            multiple
            hidden
            onChange={(e) => handleFiles(e.target.files)}
          />
          {fileNames.length > 0 && (
            <p className="files">Scanned files: {fileNames.join(', ')}</p>
          )}
          <textarea
            value={code}
            onChange={(e) => { setCode(e.target.value); setFileFindings(null); setFileNames([]); }}
            placeholder="Paste your code, .env file, or config here…"
            spellCheck={false}
            rows={12}
          />
          <p className="hint">Tip: drop your whole project files, including .env — KeyShield checks them all.</p>
        </section>

        <section className="panel">
          <h2>2. Result</h2>
          {!scanned ? (
            <p className="empty">Paste code above and the result appears here instantly.</p>
          ) : (
            <>
              <div className={`status ${status.cls}`}>
                <strong>{status.label}</strong>
                <span>
                  {summary.total} finding{summary.total === 1 ? '' : 's'} ·
                  {' '}Critical {summary.counts.critical} · High {summary.counts.high} · Medium {summary.counts.medium}
                </span>
              </div>

              {findings.length === 0 ? (
                <p className="empty">
                  No common secret patterns were found. This checks known key formats only —
                  it is not a guarantee that your app is safe.
                </p>
              ) : (
                <ul className="findings">
                  {findings.map((f, i) => (
                    <li key={i} className={`finding ${f.severity}`}>
                      <div className="finding-head">
                        <span className={`badge ${f.severity}`}>{f.severity}</span>
                        <strong>{f.name}</strong>
                        <span className="where">{f.file}:{f.line}</span>
                        <code>{f.masked}</code>
                      </div>
                      <p><strong>Why it matters:</strong> {f.why}</p>
                      <p><strong>Fix:</strong> {f.fix}</p>
                    </li>
                  ))}
                </ul>
              )}

              <div className="actions report-actions">
                <button type="button" onClick={copyReport}>{copied ? 'Copied ✓' : 'Copy report'}</button>
                <button type="button" onClick={downloadReport}>Download report</button>
              </div>
              <p className="hint">
                Found a real key? Rotate it first — deleting the line is not enough,
                because the value stays in git history and deployed bundles.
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
          </div>
          <p className="hint">
            Publishable keys that are safe in frontend code (Stripe pk_, Supabase anon/publishable,
            Razorpay key ID) and placeholders like “your-api-key-here” are ignored on purpose.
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
    </div>
  );
}
