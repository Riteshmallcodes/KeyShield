import { useEffect, useMemo, useRef, useState } from 'react';
import {
  scanText, summarize, dedupeFindings, SAMPLE_CODE,
  ALL_RULES, RULE_GROUPS,
} from './lib/scanner.js';
import { buildFixPrompt } from './lib/fixPrompt.js';
import {
  readZipEntries, fileEntries, selectEntries, scanEntries,
  formatBytes, LARGE_ZIP_BYTES, MAX_ZIP_BYTES,
} from './lib/archive.js';
import {
  DEFAULT_CONFIG, PROFILES, SEVERITIES,
  parseConfig, serializeConfig, resolveScanOptions, validateConfig,
} from './lib/config.js';
import {
  parseIgnoreFile, serializeIgnoreFile, applyIgnoreList,
  createBaseline, parseBaseline, applyBaseline,
} from './lib/ignore.js';
import {
  buildJsonReport, buildHtmlReport, buildMarkdownReport,
  computeVerdict, computeCoverage, filterFindings, MASKING_NOTE,
} from './lib/reports.js';
import { RULE_CORPUS, runCorpus, testRule } from './lib/ruleCorpus.js';

const VERDICT_TEXT = {
  FAIL: { label: 'FAIL — critical secrets found', cls: 'danger' },
  WARN: { label: 'WARN — check these findings', cls: 'warning' },
  PASS: { label: 'PASS — no common leaks found', cls: 'clean' },
};

const MAX_SHOWN_FINDINGS = 200;
const LS = {
  config: 'keyshield-config',
  ignore: 'keyshield-ignore',
  baseline: 'keyshield-baseline',
  history: 'keyshield-history',
};

function isZip(file) {
  return /\.zip$/i.test(file.name) || file.type === 'application/zip';
}

function loadStored(key, fallback) {
  try {
    const raw = localStorage.getItem(key);
    return raw ? JSON.parse(raw) : fallback;
  } catch {
    return fallback;
  }
}

function store(key, value) {
  try {
    if (value === null) localStorage.removeItem(key);
    else localStorage.setItem(key, JSON.stringify(value));
  } catch {
    // Private mode / storage full: the tool still works without saving.
  }
}

function downloadText(filename, text, type = 'text/plain') {
  const blob = new Blob([text], { type });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}

export default function App() {
  const [code, setCode] = useState('');
  const [fileFindings, setFileFindings] = useState(null);
  const [scanMeta, setScanMeta] = useState(null);
  const [progress, setProgress] = useState(null); // { done, total, label }
  const [notice, setNotice] = useState(null); // { kind: 'warn' | 'error', text }
  const [copied, setCopied] = useState(false);
  const [fixPrompt, setFixPrompt] = useState(null);
  const [promptCopied, setPromptCopied] = useState(false);
  const promptRef = useRef(null);
  const [dragging, setDragging] = useState(false);
  const fileInput = useRef(null);
  const zipInput = useRef(null);
  const folderInput = useRef(null);
  const configInput = useRef(null);
  const ignoreInput = useRef(null);
  const baselineInput = useRef(null);

  // Settings / suppressions / history — saved in this browser only.
  // They contain rule names, masked fingerprints and counts, never secrets.
  const [config, setConfig] = useState(() => {
    const stored = loadStored(LS.config, null);
    const parsed = stored ? validateConfig(stored) : null;
    return parsed && parsed.ok ? parsed.config : { ...DEFAULT_CONFIG };
  });
  const [ignoreEntries, setIgnoreEntries] = useState(() => loadStored(LS.ignore, []));
  const [baseline, setBaseline] = useState(() => loadStored(LS.baseline, null));
  const [history, setHistory] = useState(() => loadStored(LS.history, []));
  const historyRef = useRef(history);
  const [criticalOnly, setCriticalOnly] = useState(false);
  const [ignoreReason, setIgnoreReason] = useState('');
  const [ignoreExpiry, setIgnoreExpiry] = useState('');
  const [ruleTest, setRuleTest] = useState({ ruleId: 'openai-key', line: '', result: null });

  const scanOptions = useMemo(() => resolveScanOptions(config), [config]);

  const rawFindings = useMemo(() => {
    if (fileFindings) return fileFindings;
    return code.trim() ? scanText(code, 'pasted code', scanOptions) : [];
  }, [code, fileFindings, scanOptions]);

  const today = new Date().toISOString().slice(0, 10);
  const ignoreResult = useMemo(
    () => applyIgnoreList(rawFindings, ignoreEntries, { today }),
    [rawFindings, ignoreEntries, today],
  );
  const baselineResult = useMemo(
    () => (baseline ? applyBaseline(ignoreResult.shown, baseline) : null),
    [ignoreResult, baseline],
  );
  const findings = baselineResult ? baselineResult.fresh : ignoreResult.shown;
  const displayFindings = filterFindings(findings, { criticalOnly });

  const summary = summarize(findings);
  const scanned = Boolean(code.trim() || fileFindings);
  const meta = useMemo(() => ({
    ...(scanMeta || {}),
    source: scanMeta ? scanMeta.source : 'pasted code',
    profile: config.profile,
    scannedFiles: scanMeta ? scanMeta.scannedFiles : (code.trim() ? 1 : 0),
    skippedFiles: scanMeta ? scanMeta.skippedFiles : 0,
    incompleteFiles: scanMeta ? scanMeta.incompleteFiles || 0 : 0,
    criticalOnly,
  }), [scanMeta, config.profile, code, criticalOnly]);
  const verdict = computeVerdict(findings, meta);
  const verdictText = VERDICT_TEXT[verdict];
  const coverage = computeCoverage(meta);
  const busy = progress !== null;
  const corpusResults = useMemo(() => runCorpus(), []);

  function updateConfig(next) {
    setConfig(next);
    store(LS.config, next);
  }

  function recordHistory(source, found) {
    const { counts, total } = summarize(found);
    const entry = {
      at: new Date().toISOString(),
      source,
      total,
      counts,
      verdict: computeVerdict(found, {}),
    };
    const last = historyRef.current[0];
    if (last && last.source === entry.source && last.total === entry.total &&
        JSON.stringify(last.counts) === JSON.stringify(entry.counts)) return;
    const next = [entry, ...historyRef.current].slice(0, 8);
    historyRef.current = next;
    setHistory(next);
    store(LS.history, next);
  }

  // Pasted-code scans are live; record history once typing settles.
  useEffect(() => {
    if (!code.trim() || fileFindings) return undefined;
    const timer = setTimeout(() => recordHistory('pasted code', rawFindings), 1200);
    return () => clearTimeout(timer);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [code, rawFindings, fileFindings]);

  function clearAll() {
    setCode('');
    setFileFindings(null);
    setScanMeta(null);
    setNotice(null);
    setCopied(false);
  }

  async function scanBatch(entries, { source, filterExtensions }) {
    const { selected, skipped } = selectEntries(entries, { filterExtensions });
    const skippedTotal = Object.values(skipped).reduce((a, b) => a + b, 0);
    setProgress({ done: 0, total: selected.length, label: source });
    const result = await scanEntries(selected, ({ done, total }) => {
      setProgress({ done, total, label: source });
    }, scanOptions);
    return { ...result, skipped, skippedTotal, totalEntries: entries.length };
  }

  async function runScan(jobs) {
    setNotice(null);
    setCode('');
    const started = performance.now();
    const allFindings = [];
    let scannedFiles = 0;
    let skippedFiles = 0;
    let incompleteFiles = 0;
    let bytesScanned = 0;
    const sources = [];
    try {
      for (const job of jobs) {
        const r = await scanBatch(job.entries, job);
        allFindings.push(...r.findings);
        scannedFiles += r.scannedFiles;
        skippedFiles += r.skippedTotal;
        incompleteFiles += r.unreadable;
        bytesScanned += r.bytesScanned;
        sources.push(job.source);
      }
    } finally {
      setProgress(null);
    }
    const merged = dedupeFindings(allFindings);
    setFileFindings(merged);
    setScanMeta({
      source: sources.join(', '),
      scannedFiles,
      skippedFiles,
      incompleteFiles,
      bytesScanned,
      seconds: (performance.now() - started) / 1000,
    });
    recordHistory(sources.join(', '), merged);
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
    await navigator.clipboard.writeText(buildMarkdownReport(findings, meta));
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  }

  function openFixPrompt() {
    setPromptCopied(false);
    setFixPrompt(buildFixPrompt(findings, meta));
  }

  async function copyFixPrompt() {
    try {
      await navigator.clipboard.writeText(fixPrompt);
      setPromptCopied(true);
      setTimeout(() => setPromptCopied(false), 2000);
    } catch {
      if (promptRef.current) {
        promptRef.current.focus();
        promptRef.current.select();
      }
    }
  }

  // --- Config / ignore / baseline file handling ---------------------------
  async function handleConfigFile(file) {
    if (!file) return;
    const parsed = parseConfig(await file.text());
    if (!parsed.ok) {
      setNotice({ kind: 'error', text: `Invalid config: ${parsed.errors.join(' ')}` });
      return;
    }
    updateConfig(parsed.config);
    setNotice({ kind: 'warn', text: `Config loaded: profile "${parsed.config.profile}", minimum severity ${parsed.config.minSeverity}. Paste scans update instantly; re-drop files to rescan them with the new settings.` });
  }

  async function handleIgnoreFile(file) {
    if (!file) return;
    const parsed = parseIgnoreFile(await file.text());
    if (parsed.errors.length) {
      setNotice({ kind: 'error', text: `Ignore file problems: ${parsed.errors.join(' ')}` });
      return;
    }
    setIgnoreEntries(parsed.entries);
    store(LS.ignore, parsed.entries);
    setNotice({ kind: 'warn', text: `Ignore list loaded: ${parsed.entries.length} suppression(s).` });
  }

  async function handleBaselineFile(file) {
    if (!file) return;
    const parsed = parseBaseline(await file.text());
    if (!parsed.ok) {
      setNotice({ kind: 'error', text: `Invalid baseline: ${parsed.errors.join(' ')}` });
      return;
    }
    setBaseline(parsed.baseline);
    store(LS.baseline, parsed.baseline);
    setNotice({ kind: 'warn', text: 'Baseline loaded — only findings that are new compared with the baseline are shown.' });
  }

  function ignoreFinding(f) {
    const entry = {
      fingerprint: f.fingerprint,
      reason: ignoreReason.trim() || 'Ignored in KeyShield UI — verify manually',
      expires: ignoreExpiry || '',
    };
    const next = [...ignoreEntries.filter((e) => e.fingerprint !== f.fingerprint), entry];
    setIgnoreEntries(next);
    store(LS.ignore, next);
  }

  function removeIgnore(fingerprint) {
    const next = ignoreEntries.filter((e) => e.fingerprint !== fingerprint);
    setIgnoreEntries(next);
    store(LS.ignore, next);
  }

  function saveBaseline() {
    const next = createBaseline(rawFindings);
    setBaseline(next);
    store(LS.baseline, next);
    setNotice({ kind: 'warn', text: `Baseline saved with ${next.fingerprints.length} known finding(s). The next scan will only show new findings.` });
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
          Your code, folder and zip are never uploaded to a server. {MASKING_NOTE}
        </div>

        <section className="panel">
          <h2><span className="step">0.</span> Scan settings</h2>
          <div className="settings-grid">
            <label className="field">
              <span>Profile</span>
              <select
                value={config.profile}
                onChange={(e) => {
                  const profile = e.target.value;
                  updateConfig({ ...config, profile, minSeverity: PROFILES[profile].minSeverity });
                }}
              >
                {Object.entries(PROFILES).map(([id, p]) => (
                  <option key={id} value={id}>{p.label}</option>
                ))}
              </select>
              <small>{PROFILES[config.profile].description}</small>
            </label>
            <label className="field">
              <span>Minimum severity</span>
              <select
                value={config.minSeverity}
                onChange={(e) => updateConfig({ ...config, minSeverity: e.target.value })}
              >
                {SEVERITIES.map((s) => <option key={s} value={s}>{s}</option>)}
              </select>
              <small>Findings below this severity are not reported.</small>
            </label>
          </div>

          <h3 className="subhead">Rule packs</h3>
          <div className="pack-grid">
            {RULE_GROUPS.map((group) => {
              const off = config.disabledGroups.includes(group);
              const count = ALL_RULES.filter((r) => r.group === group).length;
              return (
                <label key={group} className={`pack ${off ? 'off' : ''}`}>
                  <input
                    type="checkbox"
                    checked={!off}
                    onChange={(e) => updateConfig({
                      ...config,
                      disabledGroups: e.target.checked
                        ? config.disabledGroups.filter((g) => g !== group)
                        : [...config.disabledGroups, group],
                    })}
                  />
                  <span>{group}</span>
                  <small>{count} rule{count === 1 ? '' : 's'}</small>
                </label>
              );
            })}
          </div>

          <details className="rules-details">
            <summary>Individual rules on/off</summary>
            <div className="rule-grid">
              {ALL_RULES.map((rule) => {
                const off = config.disabledRules.includes(rule.id);
                return (
                  <label key={rule.id} className="rule-toggle">
                    <input
                      type="checkbox"
                      checked={!off}
                      onChange={(e) => updateConfig({
                        ...config,
                        disabledRules: e.target.checked
                          ? config.disabledRules.filter((id) => id !== rule.id)
                          : [...config.disabledRules, rule.id],
                      })}
                    />
                    <span>{rule.name} <small>({rule.group})</small></span>
                  </label>
                );
              })}
            </div>
          </details>

          <div className="actions report-actions">
            <button type="button" onClick={() => downloadText('keyshield.config.json', serializeConfig(config), 'application/json')}>
              Download config
            </button>
            <button type="button" onClick={() => configInput.current.click()}>Upload config</button>
            <button type="button" onClick={() => updateConfig({ ...DEFAULT_CONFIG })}>Reset settings</button>
          </div>
          <input
            ref={configInput} type="file" accept=".json,application/json" hidden
            onChange={(e) => { handleConfigFile(e.target.files[0]); e.target.value = ''; }}
          />
          <p className="hint">
            Share <code>keyshield.config.json</code> with your team or commit it to your repo —
            it holds only rule settings, never secrets. The same file works with the KeyShield CLI.
            Settings apply instantly to pasted code; re-drop a zip/folder to rescan files.
          </p>
        </section>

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
            ref={fileInput} type="file" multiple hidden
            onChange={(e) => { handleFiles(e.target.files); e.target.value = ''; }}
          />
          <input
            ref={zipInput} type="file" accept=".zip,application/zip" hidden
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
            type="file" multiple hidden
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
              {scanMeta.incompleteFiles > 0 && ` · ${scanMeta.incompleteFiles} could not be read (incomplete)`}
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
              <div className={`status ${verdictText.cls}`}>
                <strong>{verdictText.label}</strong>
                <span className="status-counts">
                  <span className="count-pill">{summary.total} finding{summary.total === 1 ? '' : 's'}</span>
                  <span className="count-pill critical">Critical {summary.counts.critical}</span>
                  <span className="count-pill high">High {summary.counts.high}</span>
                  <span className="count-pill medium">Medium {summary.counts.medium}</span>
                </span>
              </div>

              <div className="coverage">
                <div className="coverage-track" role="progressbar" aria-valuenow={coverage.scannedPercent} aria-valuemin="0" aria-valuemax="100" aria-label="Scan coverage">
                  <div className="coverage-fill" style={{ width: `${coverage.scannedPercent}%` }} />
                </div>
                <p className="hint coverage-label">
                  Coverage: scanned {coverage.scannedFiles} of {coverage.totalFiles} files ({coverage.scannedPercent}%)
                  · skipped {coverage.skippedFiles} · incomplete {coverage.incompleteFiles}.
                  Skipped and unread files were not checked — a PASS only covers what was scanned.
                </p>
              </div>

              {(ignoreResult.ignored.length > 0 || ignoreResult.expired.length > 0 || baselineResult) && (
                <p className="hint">
                  {ignoreResult.ignored.length > 0 && `${ignoreResult.ignored.length} finding(s) hidden by your ignore list. `}
                  {ignoreResult.expired.length > 0 && `${ignoreResult.expired.length} suppression(s) expired, so those findings are shown again. `}
                  {baselineResult && `${baselineResult.known.length} known finding(s) from the baseline hidden — showing only new findings.`}
                </p>
              )}

              <label className="toggle-line">
                <input type="checkbox" checked={criticalOnly} onChange={(e) => setCriticalOnly(e.target.checked)} />
                <span>Critical only (list and reports)</span>
              </label>

              {displayFindings.length === 0 ? (
                <p className="empty">
                  {findings.length === 0
                    ? 'No common secret patterns were found. This checks known key formats only — it is not a guarantee that your app is safe.'
                    : 'No critical findings. Turn off “Critical only” to see the rest.'}
                </p>
              ) : (
                <>
                  <div className="ignore-controls">
                    <label className="field">
                      <span>Ignore reason</span>
                      <input
                        type="text" value={ignoreReason}
                        onChange={(e) => setIgnoreReason(e.target.value)}
                        placeholder="e.g. dummy fixture in tests"
                      />
                    </label>
                    <label className="field">
                      <span>Ignore expires</span>
                      <input type="date" value={ignoreExpiry} onChange={(e) => setIgnoreExpiry(e.target.value)} />
                    </label>
                  </div>
                  <ul className="findings">
                    {displayFindings.slice(0, MAX_SHOWN_FINDINGS).map((f) => (
                      <li key={f.fingerprint} className={`finding ${f.severity}`}>
                        <div className="finding-head">
                          <span className={`badge ${f.severity}`}>{f.severity}</span>
                          <strong>{f.name}</strong>
                          <span className="where">{f.file}:{f.line}</span>
                          <code>{f.masked}</code>
                          {f.occurrences > 1 && (
                            <span className="where">found in {f.occurrences} places</span>
                          )}
                          <span className="confidence">{f.confidence} confidence</span>
                        </div>
                        {f.occurrences > 1 && f.locations && (
                          <ul className="locations">
                            {f.locations.map((loc, j) => (
                              <li key={j}>{loc.file}:{loc.line}</li>
                            ))}
                          </ul>
                        )}
                        <p><strong>Why it matters:</strong> {f.why}</p>
                        {f.signals && f.signals.length > 0 && (
                          <p><strong>Evidence:</strong> {f.signals.join('; ')}.</p>
                        )}
                        <p><strong>Fix:</strong> {f.fix}</p>
                        {f.fixSnippet && <pre className="snippet">{f.fixSnippet}</pre>}
                        <div className="actions finding-actions">
                          <button type="button" onClick={() => ignoreFinding(f)}>Ignore this finding</button>
                        </div>
                      </li>
                    ))}
                  </ul>
                  {displayFindings.length > MAX_SHOWN_FINDINGS && (
                    <p className="hint">
                      Showing the first {MAX_SHOWN_FINDINGS} of {displayFindings.length} findings —
                      download a report for the full list.
                    </p>
                  )}
                </>
              )}

              <div className="actions report-actions">
                <button type="button" onClick={copyReport}>{copied ? 'Copied ✓' : 'Copy report'}</button>
                <button type="button" className="primary" onClick={() => downloadText('keyshield-report.md', buildMarkdownReport(findings, meta), 'text/markdown')}>
                  Download Markdown
                </button>
                <button type="button" onClick={() => downloadText('keyshield-report.html', buildHtmlReport(findings, meta), 'text/html')}>
                  Download HTML
                </button>
                <button type="button" onClick={() => downloadText('keyshield-report.json', buildJsonReport(findings, meta), 'application/json')}>
                  Download JSON
                </button>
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
                {MASKING_NOTE} There is no unmasked export option.
                {findings.length > 0
                  ? ' Tap “Get Fix Prompt” to get a ready-to-paste prompt for your AI coding tool (ChatGPT, Claude, Cursor…) — it lists every finding (masked) with step-by-step fix instructions. Found a real key? Rotate it first — deleting the line is not enough, because the value stays in git history and deployed bundles.'
                  : ' “Get Fix Prompt” becomes available when a scan finds a leak — there is nothing to fix yet.'}
              </p>

              <h3 className="subhead">Ignore list & baseline</h3>
              <div className="actions report-actions">
                <button type="button" onClick={() => downloadText('.keyshieldignore', serializeIgnoreFile(ignoreEntries))}>
                  Download .keyshieldignore
                </button>
                <button type="button" onClick={() => ignoreInput.current.click()}>Upload ignore list</button>
                <button
                  type="button"
                  onClick={() => { setIgnoreEntries([]); store(LS.ignore, []); }}
                  disabled={ignoreEntries.length === 0}
                >
                  Clear ignore list
                </button>
                <button type="button" onClick={saveBaseline} disabled={rawFindings.length === 0}>
                  Save current as baseline
                </button>
                <button
                  type="button"
                  onClick={() => downloadText('keyshield-baseline.json', `${JSON.stringify(baseline || createBaseline(rawFindings), null, 2)}\n`, 'application/json')}
                >
                  Download baseline
                </button>
                <button type="button" onClick={() => baselineInput.current.click()}>Upload baseline</button>
                <button
                  type="button"
                  onClick={() => { setBaseline(null); store(LS.baseline, null); }}
                  disabled={!baseline}
                >
                  Clear baseline
                </button>
              </div>
              <input
                ref={ignoreInput} type="file" hidden
                onChange={(e) => { handleIgnoreFile(e.target.files[0]); e.target.value = ''; }}
              />
              <input
                ref={baselineInput} type="file" accept=".json,application/json" hidden
                onChange={(e) => { handleBaselineFile(e.target.files[0]); e.target.value = ''; }}
              />
              <p className="hint">
                Ignoring a finding saves its masked fingerprint with your reason (and expiry, if set)
                in this browser — commit the downloaded <code>.keyshieldignore</code> so the whole team
                shares it. A baseline records today&apos;s findings so the next scan only shows new leaks.
                Neither file ever contains a full secret.
              </p>
              {ignoreEntries.length > 0 && (
                <ul className="ignore-list">
                  {ignoreEntries.map((e) => (
                    <li key={e.fingerprint}>
                      <code>{e.fingerprint}</code>
                      <span>{e.reason || 'no reason given'}{e.expires ? ` · expires ${e.expires}` : ''}</span>
                      <button type="button" onClick={() => removeIgnore(e.fingerprint)}>Remove</button>
                    </li>
                  ))}
                </ul>
              )}
            </>
          )}
        </section>

        <section className="panel">
          <h2><span className="step">3.</span> Test a rule</h2>
          <p className="hint">
            Paste one line and see whether a single rule would flag it — handy for checking a
            dummy value before you ignore it.
          </p>
          <div className="settings-grid">
            <label className="field">
              <span>Rule</span>
              <select
                value={ruleTest.ruleId}
                onChange={(e) => setRuleTest({ ...ruleTest, ruleId: e.target.value, result: null })}
              >
                {ALL_RULES.map((r) => <option key={r.id} value={r.id}>{r.name}</option>)}
              </select>
            </label>
            <label className="field">
              <span>Line to test</span>
              <input
                type="text" value={ruleTest.line} spellCheck={false}
                onChange={(e) => setRuleTest({ ...ruleTest, line: e.target.value, result: null })}
                placeholder='const api_key = "…"'
              />
            </label>
          </div>
          <div className="actions report-actions">
            <button
              type="button" className="primary"
              onClick={() => setRuleTest({ ...ruleTest, result: testRule(ruleTest.ruleId, ruleTest.line) })}
            >
              Test this rule
            </button>
          </div>
          {ruleTest.result && (
            <p className={`notice ${ruleTest.result.matched ? 'error' : 'warn'}`}>
              {ruleTest.result.error
                ? ruleTest.result.error
                : ruleTest.result.matched
                  ? `Matched: ${ruleTest.result.findings.map((f) => `${f.name} (${f.masked}, ${f.confidence} confidence)`).join('; ')}`
                  : 'No match — this rule would not flag that line.'}
            </p>
          )}

          <details className="rules-details">
            <summary>Rule test corpus (positive & negative example for every rule)</summary>
            <div className="corpus-wrap">
              <table className="corpus">
                <thead>
                  <tr><th>Rule</th><th>Pack</th><th>Positive example</th><th>Negative example</th><th>Why</th></tr>
                </thead>
                <tbody>
                  {RULE_CORPUS.map((entry) => {
                    const rule = ALL_RULES.find((r) => r.id === entry.ruleId);
                    const result = corpusResults.find((r) => r.ruleId === entry.ruleId);
                    return (
                      <tr key={entry.ruleId}>
                        <td>{rule ? rule.name : entry.ruleId}</td>
                        <td>{rule ? rule.group : ''}</td>
                        <td>{result && result.positiveMatched ? '✓ flagged' : '✗ missed'}</td>
                        <td>{result && !result.negativeMatched ? '✓ ignored' : '✗ false alarm'}</td>
                        <td>{entry.note}</td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
            <p className="hint">
              Example values are fake and masked here; the corpus runs live in your browser,
              the same cases the unit tests check.
            </p>
          </details>
        </section>

        <section className="panel">
          <h2>What KeyShield checks</h2>
          {RULE_GROUPS.map((group) => (
            <div key={group} className="pack-row">
              <h3 className="subhead">{group}</h3>
              <div className="chips">
                {ALL_RULES.filter((r) => r.group === group).map((r) => (
                  <span key={r.id} className="chip">{r.name}</span>
                ))}
              </div>
            </div>
          ))}
          <p className="hint">
            Publishable keys that are safe in frontend code (Stripe pk_, Supabase anon/publishable,
            Razorpay key ID), placeholders like “your-api-key-here”, and word-like dummy values
            (for example “expired-signature” or “saved-wallet” in tests) are ignored on purpose.
            The same secret found in several folders is reported once, with every location listed.
            No scanner is 100% accurate — KeyShield checks known formats and random-looking values,
            so always verify a finding before you rotate, and never treat a clean result as a guarantee.
          </p>
          {history.length > 0 && (
            <>
              <h3 className="subhead">Recent scans (this browser only)</h3>
              <ul className="history-list">
                {history.map((h, i) => (
                  <li key={`${h.at}-${i}`}>
                    <strong>{h.verdict}</strong>
                    <span>{new Date(h.at).toLocaleString()} · {h.source} · {h.total} finding{h.total === 1 ? '' : 's'} (Critical {h.counts.critical}, High {h.counts.high}, Medium {h.counts.medium})</span>
                  </li>
                ))}
              </ul>
              <p className="hint">History stores only dates, sources and counts — never code or secret values, masked or otherwise.</p>
            </>
          )}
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
