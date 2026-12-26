// KeyShield shareable config + scan profiles.
//
// Inspired by Bruno's plain-text collections, PHPUnit's single validated
// config file and Playwright's "projects" (same suite, several configs):
// one small JSON file — keyshield.config.json — that a team can commit
// and share. It contains no secrets, only which rules run and how strict
// the scan is. Pure functions, no DOM, unit-testable, shared by the web
// UI and the CLI.

import { ALL_RULES, RULE_GROUPS } from './scanner.js';

export const CONFIG_VERSION = 1;
export const SEVERITIES = ['critical', 'high', 'medium'];

// Scan profiles: same scanner, different strictness (Playwright projects).
export const PROFILES = {
  balanced: {
    label: 'Balanced',
    description: 'All rule packs, every severity. Good default.',
    minSeverity: 'medium',
    enabledGroups: null, // all
  },
  quick: {
    label: 'Quick — critical only',
    description: 'Only critical findings. Fast pre-ship check.',
    minSeverity: 'critical',
    enabledGroups: null,
  },
  frontend: {
    label: 'Frontend — public bundle',
    description: 'Focus on what ships to the browser: frontend env trap, AI/payment/database keys.',
    minSeverity: 'high',
    enabledGroups: ['AI keys', 'Payments', 'Database', 'Generic', 'Frontend & env'],
  },
  'backend-strict': {
    label: 'Backend — strict',
    description: 'Every pack and every severity; test-file generic secrets count as high, not soft warnings.',
    minSeverity: 'medium',
    enabledGroups: null,
    strictTestFiles: true,
  },
};

export const DEFAULT_CONFIG = {
  version: CONFIG_VERSION,
  profile: 'balanced',
  minSeverity: 'medium',
  disabledGroups: [],
  disabledRules: [],
};

const KNOWN_KEYS = new Set(Object.keys(DEFAULT_CONFIG));
const KNOWN_RULE_IDS = new Set(ALL_RULES.map((r) => r.id));

/**
 * Validate a parsed config object. Returns { ok, config, errors }.
 * Unknown keys, bad profiles and unknown rule/group names are reported
 * in plain English instead of being silently ignored (PHPUnit-style:
 * a config mistake should never look like a clean scan).
 */
export function validateConfig(raw) {
  const errors = [];
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    return { ok: false, config: null, errors: ['Config must be a JSON object.'] };
  }
  for (const key of Object.keys(raw)) {
    if (!KNOWN_KEYS.has(key)) errors.push(`Unknown setting "${key}". Allowed: ${[...KNOWN_KEYS].join(', ')}.`);
  }
  const config = { ...DEFAULT_CONFIG };
  if (raw.version !== undefined) {
    if (raw.version !== CONFIG_VERSION) {
      errors.push(`Unsupported config version ${JSON.stringify(raw.version)}. This KeyShield reads version ${CONFIG_VERSION}.`);
    } else config.version = raw.version;
  }
  if (raw.profile !== undefined) {
    if (!PROFILES[raw.profile]) {
      errors.push(`Unknown profile ${JSON.stringify(raw.profile)}. Use one of: ${Object.keys(PROFILES).join(', ')}.`);
    } else config.profile = raw.profile;
  }
  if (raw.minSeverity !== undefined) {
    if (!SEVERITIES.includes(raw.minSeverity)) {
      errors.push(`minSeverity must be one of: ${SEVERITIES.join(', ')}.`);
    } else config.minSeverity = raw.minSeverity;
  }
  for (const field of ['disabledGroups', 'disabledRules']) {
    if (raw[field] === undefined) continue;
    if (!Array.isArray(raw[field]) || raw[field].some((v) => typeof v !== 'string')) {
      errors.push(`${field} must be a list of names (strings).`);
      continue;
    }
    const known = field === 'disabledGroups' ? new Set(RULE_GROUPS) : KNOWN_RULE_IDS;
    const unknown = raw[field].filter((v) => !known.has(v));
    if (unknown.length) {
      errors.push(`${field} contains unknown name(s): ${unknown.join(', ')}. Known: ${[...known].join(', ')}.`);
    }
    config[field] = [...new Set(raw[field].filter((v) => known.has(v)))];
  }
  return { ok: errors.length === 0, config: errors.length === 0 ? config : null, errors };
}

export function parseConfig(text) {
  let raw;
  try {
    raw = JSON.parse(text);
  } catch (err) {
    return { ok: false, config: null, errors: [`Config is not valid JSON: ${err.message}`] };
  }
  return validateConfig(raw);
}

export function serializeConfig(config) {
  const { config: clean } = validateConfig(config);
  return `${JSON.stringify(clean || DEFAULT_CONFIG, null, 2)}\n`;
}

/**
 * Turn a config into scanner options. The profile sets the floor
 * (minimum severity + packs); explicit config choices can only make
 * the scan stricter or switch packs/rules off — never silently weaker
 * than the chosen profile's severity floor.
 */
export function resolveScanOptions(config = DEFAULT_CONFIG) {
  const profile = PROFILES[config.profile] || PROFILES.balanced;
  const severityRank = { critical: 0, high: 1, medium: 2 };
  const minSeverity = severityRank[config.minSeverity] < severityRank[profile.minSeverity]
    ? config.minSeverity
    : profile.minSeverity;
  const disabledGroups = new Set(config.disabledGroups || []);
  const enabledGroups = profile.enabledGroups
    ? profile.enabledGroups.filter((g) => !disabledGroups.has(g))
    : RULE_GROUPS.filter((g) => !disabledGroups.has(g));
  return {
    minSeverity,
    enabledGroups,
    disabledRules: [...(config.disabledRules || [])],
    strictTestFiles: Boolean(profile.strictTestFiles),
  };
}
