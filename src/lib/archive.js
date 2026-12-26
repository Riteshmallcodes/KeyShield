// KeyShield archive/folder scanning.
//
// A whole project zip can be 100 MB, but the code inside it is usually
// only a few MB. So we never decompress or scan everything: entries are
// filtered by path first (dependency folders, build output, binaries,
// lockfiles and oversized files are skipped without being opened), and
// the remaining files are scanned in small async chunks so the page
// never freezes. Everything stays in the browser.

import { scanOneFile, dedupeFindings } from './scanner.js';

export const MAX_FILE_BYTES = 2 * 1024 * 1024; // skip single files over 2 MB
export const LARGE_ZIP_BYTES = 100 * 1024 * 1024; // warn above 100 MB
export const MAX_ZIP_BYTES = 500 * 1024 * 1024; // refuse above 500 MB

// Directories that never contain the user's own secrets worth scanning:
// dependencies, VCS data, build output and caches.
const SKIP_DIRS = new Set([
  'node_modules', '.git', 'dist', 'build', 'out', '.next', '.nuxt',
  'coverage', 'vendor', 'target', '__pycache__', '.venv', 'venv',
  '.cache', '.terraform', 'pods', 'deriveddata', 'bin', 'obj', '.gradle',
  '.idea', 'tmp', 'temp',
]);

// Lockfiles are huge, machine-generated, and full of hashes that only
// create noise.
const SKIP_FILES = new Set([
  'package-lock.json', 'yarn.lock', 'pnpm-lock.yaml', 'composer.lock',
  'cargo.lock', 'gemfile.lock', 'poetry.lock', 'pipfile.lock', 'go.sum',
]);

// Only text files that can realistically hold a hard-coded secret.
// Anything not listed here (images, video, fonts, archives, binaries)
// is skipped by extension without being opened.
const SCAN_EXTENSIONS = new Set([
  'js', 'jsx', 'ts', 'tsx', 'mjs', 'cjs', 'vue', 'svelte',
  'py', 'php', 'java', 'rb', 'go', 'rs', 'c', 'h', 'cpp', 'hpp', 'cs',
  'swift', 'kt', 'kts', 'scala', 'pl', 'lua', 'r', 'sql', 'ex', 'exs',
  'html', 'htm', 'css', 'scss', 'sass', 'less',
  'json', 'jsonc', 'yml', 'yaml', 'toml', 'ini', 'cfg', 'conf', 'config',
  'properties', 'xml', 'gradle', 'tf', 'tfvars',
  'txt', 'md', 'sh', 'bash', 'zsh', 'ps1', 'bat', 'cmd',
  'env', 'pem', 'key',
]);

// Extensionless files that still matter.
const SCAN_BASENAMES = new Set([
  'dockerfile', 'makefile', 'jenkinsfile', '.envrc', '.npmrc', '.pypirc',
]);

function basename(path) {
  return path.split('/').pop().toLowerCase();
}

/**
 * Decide whether one archive/folder entry is worth scanning.
 * Returns { scan: true } or { scan: false, reason } where reason is one
 * of 'ignored-folder' | 'lockfile' | 'not-code' | 'too-large'.
 */
export function classifyEntry(path, size) {
  const parts = path.split('/').filter(Boolean);
  const name = basename(path);

  if (parts.slice(0, -1).some((dir) => SKIP_DIRS.has(dir.toLowerCase()))) {
    return { scan: false, reason: 'ignored-folder' };
  }
  if (SKIP_FILES.has(name)) return { scan: false, reason: 'lockfile' };
  if (/\.min\.[a-z]+$/.test(name) || name.endsWith('.map')) {
    return { scan: false, reason: 'not-code' };
  }
  if (typeof size === 'number' && size > MAX_FILE_BYTES) {
    return { scan: false, reason: 'too-large' };
  }
  // .env, .env.local, .env.production … (but not .env.example — the
  // scanner still wants to see it to confirm it holds no real values,
  // and scanOneFile does not flag example files).
  if (name === '.env' || name.startsWith('.env.')) return { scan: true };
  if (SCAN_BASENAMES.has(name)) return { scan: true };

  const dot = name.lastIndexOf('.');
  const ext = dot > 0 ? name.slice(dot + 1) : '';
  if (!SCAN_EXTENSIONS.has(ext)) return { scan: false, reason: 'not-code' };
  return { scan: true };
}

/**
 * Split entries ({ path, size, loadText }) into the ones to scan and a
 * count of skipped entries by reason. Pure and synchronous — filtering
 * happens before anything is decompressed or read.
 */
export function selectEntries(entries, { filterExtensions = true } = {}) {
  const selected = [];
  const skipped = { 'ignored-folder': 0, lockfile: 0, 'not-code': 0, 'too-large': 0 };
  for (const entry of entries) {
    if (!filterExtensions) {
      // Files the user picked one by one: scan whatever they chose,
      // still respecting the single-file size cap.
      if (typeof entry.size === 'number' && entry.size > MAX_FILE_BYTES) {
        skipped['too-large'] += 1;
      } else {
        selected.push(entry);
      }
      continue;
    }
    const verdict = classifyEntry(entry.path, entry.size);
    if (verdict.scan) selected.push(entry);
    else skipped[verdict.reason] += 1;
  }
  return { selected, skipped };
}

const yieldToBrowser = () => new Promise((resolve) => setTimeout(resolve, 0));

/**
 * Scan selected entries in async chunks, reporting progress, so a big
 * project never freezes the page. Each entry provides loadText(), which
 * is only called for files that passed the filter.
 *
 * onProgress({ done, total }) is called after every chunk.
 * Returns { findings, scannedFiles, bytesScanned, unreadable }.
 */
export async function scanEntries(selected, onProgress, options = {}) {
  const findings = [];
  let bytesScanned = 0;
  let unreadable = 0;
  let done = 0;
  let chunkStarted = Date.now();

  for (const entry of selected) {
    try {
      const text = await entry.loadText();
      if (text.length > MAX_FILE_BYTES) {
        // Size was unknown before decompression; still respect the cap.
        unreadable += 1;
      } else {
        bytesScanned += text.length;
        findings.push(...scanOneFile(entry.path, text, options));
      }
    } catch {
      unreadable += 1;
    }
    done += 1;
    // Yield roughly every frame's worth of work so the progress bar
    // paints and the page stays responsive.
    if (Date.now() - chunkStarted >= 16 || done === selected.length) {
      if (onProgress) onProgress({ done, total: selected.length });
      if (done < selected.length) await yieldToBrowser();
      chunkStarted = Date.now();
    }
  }

  // Same secret copied into several folders counts once, with all
  // locations listed — not once per copy.
  return { findings: dedupeFindings(findings), scannedFiles: selected.length - unreadable, bytesScanned, unreadable };
}

/**
 * Open a zip (ArrayBuffer / Uint8Array / Blob) and return its entries
 * as { path, size, loadText }. Nothing is decompressed here — loadText
 * decompresses one file at a time, only for entries that get scanned.
 */
export async function readZipEntries(data) {
  // Loaded on demand so the page itself stays light; the zip library
  // only downloads when a zip is actually dropped.
  const { default: JSZip } = await import('jszip');
  const zip = await JSZip.loadAsync(data);
  const entries = [];
  zip.forEach((path, file) => {
    if (file.dir) return;
    // JSZip exposes the uncompressed size only via this internal field;
    // when it is missing, scanEntries re-checks after decompression.
    const size = file._data && typeof file._data.uncompressedSize === 'number'
      ? file._data.uncompressedSize
      : undefined;
    entries.push({ path, size, loadText: () => file.async('string') });
  });
  return entries;
}

/** Wrap browser File objects (folder upload or loose files) as entries. */
export function fileEntries(files) {
  return [...files].map((file) => ({
    path: file.webkitRelativePath || file.name,
    size: file.size,
    loadText: () => file.text(),
  }));
}

export function formatBytes(bytes) {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(0)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}
