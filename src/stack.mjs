// This file is part of vibe-check — the open-source, local deep-scan engine from peek.software (https://peek.software) that audits AI-generated SaaS apps.
// SPDX-License-Identifier: Apache-2.0

// @ts-check
/**
 * @fileoverview Scan-time stack detection.
 *
 * Framework/service markers are read from the repo itself — `firebase.json`,
 * `package.json` dependencies, `composer.json`, `go.mod`, `*.rules` files,
 * `schema.prisma` — never asked of the user (the same "the code knows, so read the code" principle as the
 * tenant-column auto-detection). Markers both gate framework-specific rules
 * and feed the report's App Stack summary.
 */
import { existsSync, readFileSync, readdirSync } from 'node:fs';
import { basename, isAbsolute, join, relative } from 'node:path';
import { IGNORED_DIRS, isTestFile } from './ignore.mjs';

/** package.json dependency name → stack marker. */
const DEP_MARKERS = /** @type {Record<string, string>} */ (
  Object.freeze({
    'firebase-functions': 'cloudFunctions',
    'firebase-admin': 'firebaseAdmin',
    firebase: 'firebase',
    '@google-cloud/firestore': 'firestore',
    '@google-cloud/storage': 'storage',
    prisma: 'prisma',
    '@prisma/client': 'prisma',
    express: 'express',
    next: 'next',
    react: 'react',
    vue: 'vue',
    vite: 'vite',
    stripe: 'stripe',
    '@stripe/stripe-js': 'stripe',
    // Postgres / Supabase markers gate the row-level-security check.
    '@supabase/supabase-js': 'supabase',
    '@supabase/ssr': 'supabase',
    pg: 'postgres',
    postgres: 'postgres',
  })
);

/** composer.json `require`/`require-dev` name → stack marker (PHP backends). */
const COMPOSER_MARKERS = /** @type {Record<string, string>} */ (
  Object.freeze({
    'pimcore/pimcore': 'pimcore',
    'laravel/framework': 'laravel',
    'doctrine/orm': 'doctrine',
    'doctrine/dbal': 'doctrine',
    'twig/twig': 'twig',
  })
);

/** Source file extensions whose content is scanned for Firebase signals. */
const SOURCE_EXTS = new Set(['.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs']);

/** Client SDK direct-Firestore usage (browser-side access gated by rules). */
const CLIENT_FIRESTORE_RE =
  /\bgetFirestore\s*\(\s*\)|firebase\.firestore\s*\(|initializeFirestore\s*\(/;

/** Client SDK Firebase Storage usage (bucket access gated by storage rules). */
const CLIENT_STORAGE_RE =
  /\bgetStorage\s*\(|firebase\.storage\s*\(|from\s+['"]firebase\/storage['"]/;

/** Cloud Function HTTP handlers (`onCall`/`onRequest`) — the callable surface. */
const FN_HANDLER_RE = /\bon(?:Call|Request)\s*\(/;

/** Auth tokens that a handler may use to verify the caller. */
const AUTH_RE =
  /\brequest\.auth\b|\bcontext\.auth\b|\bverifyIdToken\b|\bverifySessionCookie\b/;

/**
 * Detect the app's stack markers (see DEP_MARKERS) + locate the security-rules
 * files + Firebase content signals. Deterministic and offline — reads file
 * names, package manifests, and source-file text.
 * @param {string} repoRoot
 * @param {string[]} targets — absolute target paths.
 * @returns {{
 *   markers: Set<string>;
 *   rulesFiles: Map<string, string>;
 *   clientFirestore: boolean;
 *   unauthFunctions: string[];
 * }}
 */
export function scanRepo(repoRoot, targets) {
  /** @type {Set<string>} */
  const markers = new Set();
  /** @type {Map<string, string>} basename → repo-relative path (first found). */
  const rulesFiles = new Map();
  /** @type {{ clientFirestore: boolean; clientStorage: boolean; unauthFunctions: string[] }} */
  const state = { clientFirestore: false, clientStorage: false, unauthFunctions: [] };

  if (existsSync(join(repoRoot, 'firebase.json'))) markers.add('firebase');
  readPackageJson(join(repoRoot, 'package.json'), markers);
  readComposerJson(join(repoRoot, 'composer.json'), markers);
  // Go module definition or dependency lockfile — both mark a Go codebase.
  if (existsSync(join(repoRoot, 'go.mod')) || existsSync(join(repoRoot, 'go.sum'))) {
    markers.add('go');
  }
  // Rules files typically live at the repo root — outside any scan target.
  recordRootRules('firestore.rules', repoRoot, markers, rulesFiles);
  recordRootRules('storage.rules', repoRoot, markers, rulesFiles);
  recordRootStorageVariants(repoRoot, markers, rulesFiles);

  for (const target of targets) {
    walk(target, repoRoot, markers, rulesFiles, state);
  }
  // Client SDK direct usage implies the service, even without a rules file.
  if (state.clientFirestore) markers.add('firestore');
  if (state.clientStorage) markers.add('storage');
  return {
    markers,
    rulesFiles,
    clientFirestore: state.clientFirestore,
    unauthFunctions: state.unauthFunctions,
  };
}

/**
 * Stack markers as a plain `{ marker: true }` object (for the report + schema).
 * @param {string} repoRoot
 * @param {string[]} targets
 * @returns {Record<string, boolean>}
 */
export function detectStack(repoRoot, targets) {
  const { markers } = scanRepo(repoRoot, targets);
  /** @type {Record<string, boolean>} */
  const out = {};
  for (const marker of [...markers].sort()) out[marker] = true;
  return out;
}

/**
 * Locate a security-rules file (e.g. `firestore.rules`) repo-relative, or null.
 * @param {string} repoRoot
 * @param {string[]} targets
 * @param {string} name — file basename to find.
 * @returns {string | null}
 */
export function findRulesFile(repoRoot, targets, name) {
  const { rulesFiles } = scanRepo(repoRoot, targets);
  return rulesFiles.get(name) ?? null;
}

/** npm dependency names that imply a web server owns the response security decisions. */
const NPM_SERVER_DEPS = new Set(['express', 'next', 'koa', 'fastify', '@nestjs/core', 'hono', 'sveltekit']);

/** Python package names that imply a web server owns the response security decisions. */
const PY_SERVER_DEPS = new Set(['flask', 'fastapi', 'django', 'starlette', 'aiohttp', 'sanic', 'tornado']);

/**
 * composer.json runtime `require` names that imply a web server framework
 * (I3-01): only the demonstrated Laravel marker is mapped — no broad PHP
 * framework coverage is introduced.
 */
const COMPOSER_SERVER_FRAMEWORKS = /** @type {Record<string, string>} */ (
  Object.freeze({ 'laravel/framework': 'laravel' })
);

/**
 * Recognized web-server framework → language family (I3-01). Providers use
 * this to represent unsupported inspection truthfully: a recognized
 * framework whose family has no supported inspection must never degrade to
 * "no server framework detected".
 */
export const SERVER_FRAMEWORK_FAMILIES = /** @type {Record<string, 'js' | 'py' | 'php'>} */ (
  Object.freeze({
    express: 'js',
    next: 'js',
    koa: 'js',
    fastify: 'js',
    '@nestjs/core': 'js',
    hono: 'js',
    sveltekit: 'js',
    flask: 'py',
    fastapi: 'py',
    django: 'py',
    starlette: 'py',
    aiohttp: 'py',
    sanic: 'py',
    tornado: 'py',
    laravel: 'php',
  })
);

/**
 * Extract Python package names from pyproject.toml content (I3-01). Handles
 * both PEP-621 inline (`dependencies = ["django>=5.0"]` on one line) and the
 * uv multi-line array form (`[dependency-groups]` blocks with one quoted
 * entry per line, `"django[argon2]==5.2.*"`), which the former line-based
 * regex could not see. A quoted token only counts when the package name
 * starts the token (classifier strings like "Framework :: Django" are not
 * dependency entries). Returns lowercase names.
 * @param {string} content
 * @returns {Set<string>}
 */
export function pyprojectPackageNames(content) {
  /** @type {Set<string>} */
  const names = new Set();
  // Quoted dependency tokens: `"django"`, `"django[argon2]==5.2.*"`,
  // `'tornado'` — the package name starts the token, extras/versions follow
  // up to the closing quote.
  const quoted = /["']([a-zA-Z0-9][a-zA-Z0-9._-]*)(?:\[[^\]]*\])?[^"']*["']/g;
  let match;
  while ((match = quoted.exec(content)) !== null) {
    names.add(match[1].toLowerCase());
  }
  // Bare inline form: `django>=5.0` / `tornado==6.4` at a token boundary.
  const bare = /(^|\s)([a-zA-Z][a-zA-Z0-9._-]*)\s*(?:==|>=|<=|>|<|~=)/g;
  while ((match = bare.exec(content)) !== null) {
    names.add(match[2].toLowerCase());
  }
  return names;
}

/**
 * Shared manifest-based web-server framework recognition (C7-B1 consolidation).
 * Detects web-server frameworks from package manifests (package.json
 * dependencies/devDependencies/peerDependencies, requirements.txt,
 * pyproject.toml) with read/parse-failure disclosure — the common mechanics
 * previously duplicated in the headers/ratelimit/cors providers.
 *
 * C7-B1 ownership boundary: this recognizer owns ONLY the manifest-recognition
 * mechanics and its failure disclosure. Applicability decisions, severity,
 * findings, evidence inspection and accounting stay provider-local. The
 * returned `frameworks` set preserves first-observation insertion order.
 *
 * @param {string} repoRoot
 * @param {string[]} files — repo-relative paths (the caller's collection).
 * @param {{ pyproject?: boolean, composer?: boolean }} [options]
 *   pyproject: false omits pyproject.toml recognition (cors: its accepted
 *   evidence domain excludes pyproject signals — no semantic expansion);
 *   composer: true adds composer.json `require` recognition (I3-01: headers/
 *   ratelimit opt in so a Laravel app is recognized instead of reading as
 *   "no server framework detected"; default false keeps existing callers
 *   unchanged).
 * @returns {{ frameworks: Set<string>; incomplete: boolean; limitations: string[] }}
 */
export function detectServerFrameworks(repoRoot, files, options = {}) {
  const includePyproject = options.pyproject !== false;
  const includeComposer = options.composer === true;
  /** @type {Set<string>} */
  const frameworks = new Set();
  let incomplete = false;
  /** @type {string[]} */
  const limitations = [];

  for (const file of files) {
    const base = file.split(/[\\/]/).pop() ?? '';
    if (base === 'package.json') {
      let data;
      try {
        data = JSON.parse(readFileSync(join(repoRoot, file), 'utf8'));
      } catch {
        incomplete = true;
        limitations.push(`manifest ${file} could not be read — its server-framework dependencies were not inspected`);
        continue;
      }
      // All three sections are recorded: the dependency membership is
      // MANIFEST-recognition evidence only (I3-01 — recognition is not
      // inspection; dev/peer membership is development/peer context, and a
      // tooling manifest can carry a server dependency). Providers must not
      // present this recognition as an established application framework.
      for (const key of ['dependencies', 'devDependencies', 'peerDependencies']) {
        const deps = /** @type {Record<string, unknown> | undefined} */ (data?.[key]);
        if (!deps || typeof deps !== 'object') continue;
        for (const name of Object.keys(deps)) {
          if (NPM_SERVER_DEPS.has(name)) frameworks.add(name);
        }
      }
    } else if (base === 'requirements.txt') {
      let content = '';
      try {
        content = readFileSync(join(repoRoot, file), 'utf8');
      } catch {
        incomplete = true;
        limitations.push(`manifest ${file} could not be read — its server-framework dependencies were not inspected`);
        continue;
      }
      for (const line of content.split('\n')) {
        const trimmed = line.trim();
        if (!trimmed || trimmed.startsWith('#') || trimmed.startsWith('-')) continue;
        const pkg = trimmed.split(/[<>=~!*[\s#]/)[0].trim().toLowerCase();
        if (PY_SERVER_DEPS.has(pkg)) frameworks.add(pkg);
      }
    } else if (includePyproject && base === 'pyproject.toml') {
      let content = '';
      try {
        content = readFileSync(join(repoRoot, file), 'utf8');
      } catch {
        incomplete = true;
        limitations.push(`manifest ${file} could not be read — its server-framework dependencies were not inspected`);
        continue;
      }
      for (const pkg of pyprojectPackageNames(content)) {
        if (PY_SERVER_DEPS.has(pkg)) frameworks.add(pkg);
      }
    } else if (includeComposer && base === 'composer.json') {
      let data;
      try {
        data = JSON.parse(readFileSync(join(repoRoot, file), 'utf8'));
      } catch {
        incomplete = true;
        limitations.push(`manifest ${file} could not be read — its server-framework dependencies were not inspected`);
        continue;
      }
      const require = /** @type {Record<string, unknown> | undefined} */ (data?.require);
      if (require && typeof require === 'object') {
        for (const name of Object.keys(require)) {
          if (COMPOSER_SERVER_FRAMEWORKS[name] !== undefined) frameworks.add(COMPOSER_SERVER_FRAMEWORKS[name]);
        }
      }
    }
  }
  return { frameworks, incomplete, limitations };
}

/**
 * Recursively walk a directory, recording stack markers, rules-file paths, and
 * Firebase content signals (client Firestore usage + unauthenticated handlers).
 * @param {string} dir
 * @param {string} repoRoot
 * @param {Set<string>} markers
 * @param {Map<string, string>} rulesFiles
 * @param {{ clientFirestore: boolean; clientStorage: boolean; unauthFunctions: string[] }} state
 */
function walk(dir, repoRoot, markers, rulesFiles, state) {
  let entries;
  try {
    entries = readdirSync(dir, { withFileTypes: true });
  } catch {
    return;
  }
  for (const entry of entries) {
    if (entry.isSymbolicLink()) continue;
    const abs = join(dir, entry.name);
    // Test/fixture files (and whole test directories) never define the app's
    // stack — a fixture string that exercises the Firestore client SDK must
    // not make the engine think the repo ships a Firebase app.
    if (isTestFile(toRepoFile(abs, repoRoot))) continue;
    if (entry.isDirectory()) {
      if (IGNORED_DIRS.has(entry.name)) continue;
      walk(abs, repoRoot, markers, rulesFiles, state);
    } else if (entry.isFile()) {
      if (entry.name === 'package.json') {
        readPackageJson(abs, markers);
      } else if (entry.name === 'composer.json') {
        readComposerJson(abs, markers);
      } else if (entry.name === 'firestore.rules') {
        markers.add('firestore');
        recordFile(rulesFiles, entry.name, abs, repoRoot);
      } else if (/^storage\..*\.rules$/.test(entry.name)) {
        // `storage.rules`, `storage.rvmedia.rules`, ... - one file per bucket.
        markers.add('storage');
        recordFile(rulesFiles, entry.name, abs, repoRoot);
      } else if (entry.name === 'schema.prisma') {
        markers.add('prisma');
      } else if (entry.name === 'config.toml' && basename(dir) === 'supabase') {
        // `supabase/config.toml` — the canonical Supabase project marker, even
        // when the JS SDK is not a dependency.
        markers.add('supabase');
      } else if (entry.name === 'go.mod' || entry.name === 'go.sum') {
        // Go modules can live in subdirectories (multi-module monorepos) —
        // any module file marks the repo as a Go codebase.
        markers.add('go');
      } else if (entry.name === 'firebase.json') {
        markers.add('firebase');
      } else if (entry.name.toLowerCase().endsWith('.sql')) {
        markers.add('sql');
      } else if (isSourceFile(entry.name)) {
        scanSource(abs, repoRoot, state);
      }
    }
  }
}

/**
 * Whether a file name has a JS/TS source extension (content is scanned).
 * @param {string} name
 * @returns {boolean}
 */
function isSourceFile(name) {
  const dot = name.lastIndexOf('.');
  return dot !== -1 && SOURCE_EXTS.has(name.slice(dot).toLowerCase());
}

/**
 * Read a source file and record client-Firestore/storage usage + unauthenticated
 * Cloud Function handlers.
 * @param {string} abs
 * @param {string} repoRoot
 * @param {{ clientFirestore: boolean; clientStorage: boolean; unauthFunctions: string[] }} state
 */
function scanSource(abs, repoRoot, state) {
  let text = '';
  try {
    text = readFileSync(abs, 'utf8');
  } catch {
    return;
  }
  if (!state.clientFirestore && CLIENT_FIRESTORE_RE.test(text)) state.clientFirestore = true;
  if (!state.clientStorage && CLIENT_STORAGE_RE.test(text)) state.clientStorage = true;
  if (FN_HANDLER_RE.test(text) && !AUTH_RE.test(text)) {
    state.unauthFunctions.push(toRepoFile(abs, repoRoot));
  }
}

/**
 * Normalize an absolute path to a repo-relative one.
 * @param {string} abs
 * @param {string} repoRoot
 * @returns {string}
 */
function toRepoFile(abs, repoRoot) {
  if (isAbsolute(abs)) return relative(repoRoot, abs).replace(/^[/\\]+/, '');
  return abs.replace(/^[/\\]+/, '');
}

/**
 * Read a package.json and add markers for its dependencies.
 * @param {string} file
 * @param {Set<string>} markers
 */
function readPackageJson(file, markers) {
  let text = '';
  try {
    text = readFileSync(file, 'utf8');
  } catch {
    return;
  }
  /** @type {Record<string, unknown>} */
  let pkg;
  try {
    pkg = JSON.parse(text);
  } catch {
    return;
  }
  const deps = { ...(pkg.dependencies ?? {}), ...(pkg.devDependencies ?? {}) };
  for (const name of Object.keys(deps)) {
    const marker = DEP_MARKERS[name];
    if (marker) markers.add(marker);
    // The Admin SDK is the server-side path to Firestore — strong enough signal.
    if (name === 'firebase-admin') markers.add('firestore');
  }
}

/**
 * Read a composer.json and add markers for its `require`/`require-dev` packages
 * (Symfony/Pimcore/Doctrine/Twig/Laravel detection).
 * @param {string} file
 * @param {Set<string>} markers
 */
function readComposerJson(file, markers) {
  let text = '';
  try {
    text = readFileSync(file, 'utf8');
  } catch {
    return;
  }
  /** @type {Record<string, unknown>} */
  let pkg;
  try {
    pkg = JSON.parse(text);
  } catch {
    return;
  }
  const deps = { ...(pkg.require ?? {}), ...(pkg['require-dev'] ?? {}) };
  for (const name of Object.keys(deps)) {
    if (name.startsWith('symfony/')) markers.add('symfony');
    if (name.startsWith('twig/')) markers.add('twig');
    const marker = COMPOSER_MARKERS[name];
    if (marker) markers.add(marker);
  }
}

/**
 * Record a rules file that sits directly at the repo root (outside targets).
 * @param {'firestore.rules' | 'storage.rules'} name
 * @param {string} repoRoot
 * @param {Set<string>} markers
 * @param {Map<string, string>} rulesFiles
 */
function recordRootRules(name, repoRoot, markers, rulesFiles) {
  const abs = join(repoRoot, name);
  if (!existsSync(abs)) return;
  markers.add(name === 'firestore.rules' ? 'firestore' : 'storage');
  recordFile(rulesFiles, name, abs, repoRoot);
}

/**
 * Record per-bucket storage rules variants at the repo root (`storage.*.rules`),
 * e.g. `storage.rvmedia.rules` in a shared Firebase project.
 * @param {string} repoRoot
 * @param {Set<string>} markers
 * @param {Map<string, string>} rulesFiles
 */
function recordRootStorageVariants(repoRoot, markers, rulesFiles) {
  let entries;
  try {
    entries = readdirSync(repoRoot, { withFileTypes: true });
  } catch {
    return;
  }
  for (const entry of entries) {
    if (entry.isFile() && /^storage\..*\.rules$/.test(entry.name)) {
      markers.add('storage');
      recordFile(rulesFiles, entry.name, join(repoRoot, entry.name), repoRoot);
    }
  }
}

/**
 * Record the first repo-relative path for a rules-file basename.
 * @param {Map<string, string>} rulesFiles
 * @param {string} name
 * @param {string} abs
 * @param {string} repoRoot
 */
function recordFile(rulesFiles, name, abs, repoRoot) {
  if (rulesFiles.has(name)) return;
  const repoFile = isAbsolute(abs) ? relative(repoRoot, abs).replace(/^[/\\]+/, '') : abs;
  rulesFiles.set(name, repoFile);
}

/**
 * Recursively collect JS source text under a directory (skips ignored dirs).
 * @param {string} dir
 * @param {string[]} out — text chunks, appended in place.
 */
function collectJsText(dir, out) {
  let entries;
  try {
    entries = readdirSync(dir, { withFileTypes: true });
  } catch {
    return;
  }
  for (const entry of entries) {
    if (entry.isSymbolicLink()) continue;
    const abs = join(dir, entry.name);
    if (entry.isDirectory()) {
      if (IGNORED_DIRS.has(entry.name)) continue;
      collectJsText(abs, out);
    } else if (entry.isFile() && /\.(js|mjs|cjs)$/i.test(entry.name)) {
      try {
        out.push(readFileSync(abs, 'utf8'));
      } catch {
        // unreadable — skip
      }
    }
  }
}

/**
 * Whether Firebase App Check enforcement is OFF (callers are not verified).
 *
 * Readiness signal, not a rule: an app whose callables do not enforce App Check
 * accepts a forged client SDK, so it is a go-live condition. Returns null when
 * the app is not a Firebase Cloud Functions app.
 * @param {string} repoRoot
 * @param {Record<string, boolean> | undefined} stack
 * @returns {boolean | null} true = off, false = enforced, null = not applicable.
 */
export function detectAppCheckOff(repoRoot, stack) {
  if (!stack?.cloudFunctions && !stack?.firebaseAdmin) return null;
  /** @type {string[]} */
  const chunks = [];
  for (const dir of [join(repoRoot, 'functions'), join(repoRoot, 'src')]) {
    if (existsSync(dir)) collectJsText(dir, chunks);
  }
  const text = chunks.join('\n');
  // No App Check wiring at all → off. Literal `enforceAppCheck: true` → on.
  // The env-flag pattern (`enforceAppCheck: APP_CHECK_ENFORCE`, default off) →
  // off, which is the standard no-staging deployment seen in the wild.
  if (!/enforceAppCheck|APP_CHECK_ENFORCE/.test(text)) return true;
  return !/enforceAppCheck\s*:\s*true/.test(text);
}
