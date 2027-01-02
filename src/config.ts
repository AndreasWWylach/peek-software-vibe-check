/**
 * @fileoverview Provisional M1 application configuration contract: runtime
 * parsing and validation of declarative JSON configuration.
 *
 * The configuration expresses developer intent only. It is validated
 * strictly at the external trust boundary — TypeScript types never establish
 * the validity of external JSON, malformed or unsupported values are rejected
 * with explicit messages, and unsupported fields are never silently ignored.
 *
 * The `engine` field is recorded as a compatibility declaration but is NOT
 * enforced in M1: no semantic-version range parser exists yet, and pretending
 * to enforce compatibility that has not been implemented would be dishonest.
 * Its provisional handling is documented here and surfaced in the inventory.
 */
import { readFile } from 'node:fs/promises';

/**
 * The only supported analysis mode in M1. Automatic applicability is the
 * normal operating model; no other mode is accepted.
 */
export type AnalysisMode = 'automatic';

/**
 * A fully validated M1 application configuration.
 */
export interface AppConfig {
  /** Configuration schema version; only `2` is supported in M1. */
  readonly version: 2;
  /** Declared engine compatibility range (string; recorded, not enforced). */
  readonly engine: string;
  /** Requested scan targets, relative to the application root. */
  readonly targets: readonly string[];
  /** Explicit repo-relative path-prefix exclusions. */
  readonly exclude: readonly string[];
  /** Analysis behavior; only `{ mode: "automatic" }` is supported. */
  readonly analysis: { readonly mode: AnalysisMode };
}

/**
 * Outcome of parsing untrusted configuration data: either a validated
 * {@link AppConfig} or the complete list of validation errors.
 */
export type ParseOutcome =
  | { readonly ok: true; readonly config: AppConfig }
  | { readonly ok: false; readonly errors: string[] };

/** Characters that make an exclusion entry "glob-like" and therefore unsupported. */
const GLOB_CHARS = /[*?[\]{}]/;

/** Path separator used in application-relative identities and exclusions. */
const IDENTITY_SEP = '/';

/**
 * Determines whether an exclusion entry is supported syntax: a non-empty,
 * non-absolute, repo-relative path prefix without parent (`..`) or current
 * (`.`) segments, without glob characters, and without backslashes. Trailing
 * separators are permitted and normalized away by the caller.
 *
 * Unsupported syntax is rejected rather than silently interpreted, so the
 * engineer can never be surprised by an exclusion that matched nothing.
 *
 * @param entry - The raw exclusion entry from the configuration.
 * @returns `true` when the entry uses the supported exclusion syntax.
 */
export function isValidExclusionEntry(entry: string): boolean {
  if (entry.length === 0 || GLOB_CHARS.test(entry) || entry.includes('\\')) {
    return false;
  }
  if (entry.startsWith(IDENTITY_SEP)) {
    return false;
  }
  const trimmed = entry.replace(/\/+$/, '');
  if (trimmed.length === 0) {
    return false;
  }
  const segments = trimmed.split(IDENTITY_SEP);
  return segments.every(
    (segment) => segment.length > 0 && segment !== '.' && segment !== '..',
  );
}

/**
 * Normalizes a validated exclusion entry: strips trailing separators so the
 * stored form compares predictably during discovery.
 *
 * @param entry - A validated exclusion entry.
 * @returns The normalized entry.
 */
export function normalizeExclusionEntry(entry: string): string {
  return entry.replace(/\/+$/, '');
}

/**
 * Validates untrusted configuration data and produces either the validated
 * configuration or all discovered errors. Every problem is collected so the
 * caller can present a complete diagnostic, not just the first failure.
 *
 * @param value - The parsed JSON value (already `JSON.parse`d by the caller).
 * @returns A {@link ParseOutcome}.
 */
export function parseConfig(value: unknown): ParseOutcome {
  const errors: string[] = [];
  if (value === null || typeof value !== 'object' || Array.isArray(value)) {
    return { ok: false, errors: ['configuration must be a JSON object'] };
  }
  const raw = value as Record<string, unknown>;

  for (const key of Object.keys(raw)) {
    if (!['version', 'engine', 'targets', 'exclude', 'analysis'].includes(key)) {
      errors.push(`unsupported configuration field "${key}"`);
    }
  }

  if (raw.version !== 2) {
    errors.push(
      `unsupported configuration version ${JSON.stringify(raw.version)} — only version 2 is supported`,
    );
  }

  let engine = '';
  if (typeof raw.engine !== 'string' || raw.engine.trim().length === 0) {
    errors.push('"engine" must be a non-empty string (compatibility intent)');
  } else {
    engine = raw.engine;
  }

  let targets: string[] = ['.'];
  if (raw.targets !== undefined) {
    if (
      !Array.isArray(raw.targets) ||
      raw.targets.some((t) => typeof t !== 'string' || t.length === 0)
    ) {
      errors.push('"targets" must be an array of non-empty strings');
    } else if (raw.targets.length === 0) {
      errors.push('"targets" must not be empty — at least one target is required');
    } else {
      targets = [...raw.targets] as string[];
    }
  }

  const exclude: string[] = [];
  if (raw.exclude !== undefined) {
    if (!Array.isArray(raw.exclude)) {
      errors.push('"exclude" must be an array of strings');
    } else {
      for (const entry of raw.exclude) {
        if (typeof entry !== 'string' || !isValidExclusionEntry(entry)) {
          errors.push(
            `unsupported exclusion entry ${JSON.stringify(entry)} — expected a repo-relative path prefix without "..", glob characters, or backslashes`,
          );
        } else {
          exclude.push(normalizeExclusionEntry(entry));
        }
      }
    }
  }

  if (raw.analysis !== undefined) {
    const analysis = raw.analysis;
    if (analysis === null || typeof analysis !== 'object' || Array.isArray(analysis)) {
      errors.push('"analysis" must be an object');
    } else {
      const a = analysis as Record<string, unknown>;
      for (const key of Object.keys(a)) {
        if (key !== 'mode') {
          errors.push(`unsupported configuration field "analysis.${key}"`);
        }
      }
      if (a.mode !== 'automatic') {
        errors.push('"analysis.mode" must be "automatic" in M1');
      }
    }
  }

  if (errors.length > 0) {
    return { ok: false, errors };
  }
  return {
    ok: true,
    config: {
      version: 2,
      engine,
      targets,
      exclude,
      analysis: { mode: 'automatic' },
    },
  };
}

/**
 * Reads and validates a configuration file from disk. JSON syntax errors and
 * validation problems are reported together with the file path.
 *
 * @param configPath - Absolute path of the JSON configuration file.
 * @returns The validated {@link AppConfig}.
 * @throws {Error} When the file is missing, unreadable, not valid JSON, or
 * fails validation — always with a complete message.
 */
export async function readConfigFile(configPath: string): Promise<AppConfig> {
  let text: string;
  try {
    text = await readFile(configPath, 'utf8');
  } catch (err) {
    const detail = err instanceof Error ? err.message : String(err);
    throw new Error(`cannot read configuration at ${configPath}: ${detail}`);
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch (err) {
    const detail = err instanceof Error ? err.message : String(err);
    throw new Error(`configuration at ${configPath} is not valid JSON: ${detail}`);
  }
  const outcome = parseConfig(parsed);
  if (!outcome.ok) {
    throw new Error(
      `invalid configuration at ${configPath}:\n  - ${outcome.errors.join('\n  - ')}`,
    );
  }
  return outcome.config;
}
