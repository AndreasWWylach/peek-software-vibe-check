/**
 * @fileoverview Authoritative application discovery: one deterministic
 * inventory of supported source files within the admitted application scope.
 *
 * Discovery is independent of the webhook knowledge domain and of any
 * analyzer. It walks the admitted canonical scope with native `node:fs`
 * operations, applies the documented default and explicit exclusions, never
 * follows symbolic links, records inaccessible paths instead of discarding
 * them silently, and produces sorted application-relative file identities.
 *
 * Known historical weaknesses that must not be inherited:
 * - files directly at the application root being missed,
 * - configured child targets suppressing discovery of siblings,
 * - filesystem access failures being silently treated as empty results.
 * This implementation walks root-level files, keeps admitted parents intact
 * when children are absorbed (see `scope.ts`), and surfaces every access
 * failure as a discovery limitation.
 */
import { accessSync, constants as FS_CONSTANTS, readdirSync, statSync } from 'node:fs';
import { join } from 'node:path';

import { relativeIdentity } from './identity.js';
import type { ScopeResult } from './scope.js';

/**
 * Source-file extensions recognized in M1 (JavaScript and TypeScript focus).
 * The discovery mechanism itself is analyzer-independent; these extensions
 * express the current application focus.
 */
export const SUPPORTED_EXTENSIONS: readonly string[] = [
  '.js',
  '.mjs',
  '.cjs',
  '.jsx',
  '.ts',
  '.mts',
  '.cts',
  '.tsx',
];

/**
 * Default exclusion policy: dependency, version-control, and generated
 * directories. Matches any path segment equal to one of these names (they
 * are directory names, not prefixes). Explicit configuration exclusions use
 * prefix semantics instead — see `config.ts`.
 */
export const DEFAULT_EXCLUSIONS: readonly string[] = [
  'node_modules',
  '.git',
  '.hg',
  '.svn',
  'dist',
  'build',
  'coverage',
  '.next',
  '.nuxt',
  '.cache',
  '__pycache__',
];

/**
 * One discovered supported source file, identified by its application-relative
 * identity. `absolutePath` is the native access path (canonical).
 */
export interface DiscoveredFile {
  /** Application-relative identity with forward-slash separators. */
  readonly relativeIdentity: string;
  /** Native canonical absolute path for filesystem access. */
  readonly absolutePath: string;
  /** Lowercase file extension, including the leading dot. */
  readonly extension: string;
  /** File size in bytes (established during the eligibility check). */
  readonly sizeBytes: number;
}

/**
 * Reason a path is withheld from the discovered population. Withheld paths
 * are explicit limitations, never silent omissions.
 */
export type WithheldKind =
  | 'explicit-exclusion'
  | 'default-exclusion'
  | 'symlink'
  | 'inaccessible';

/**
 * One withheld path with the reason and optional detail.
 */
export interface WithheldPath {
  /** Application-relative identity of the withheld path. */
  readonly relativeIdentity: string;
  /** Why the path was withheld. */
  readonly kind: WithheldKind;
  /** Additional human-readable detail (`null` when not applicable). */
  readonly detail: string | null;
}

/**
 * Aggregate discovery counts and notable events.
 */
export interface DiscoverySummary {
  /** Number of discovered supported source files. */
  readonly discoveredFiles: number;
  /** Paths withheld by explicit configuration exclusions. */
  readonly explicitExcluded: number;
  /** Paths withheld by the default exclusion policy. */
  readonly defaultExcluded: number;
  /** Symbolic links withheld without following. */
  readonly symlinksWithheld: number;
  /** Inaccessible or ineligible paths recorded as limitations. */
  readonly inaccessiblePaths: number;
  /** Explicitly requested targets fully covered by an explicit exclusion. */
  readonly fullyExcludedTargets: readonly string[];
  /** Explicitly requested targets covered by the default exclusion policy. */
  readonly defaultExcludedTargets: readonly string[];
}

/**
 * The discovery outcome: the discovered population plus all recorded
 * limitations. `completeness` is `complete` only when every directory in the
 * admitted scope was traversed without access failures.
 */
export interface DiscoveryResult {
  /** Whether traversal completed within the declared policy. */
  readonly completeness: 'complete' | 'partial';
  /** Discovered supported source files, sorted by relative identity. */
  readonly files: readonly DiscoveredFile[];
  /** All withheld paths, sorted by relative identity. */
  readonly withheld: readonly WithheldPath[];
  /** Aggregate counts and events. */
  readonly summary: DiscoverySummary;
}

/**
 * Determines whether a relative identity matches an exclusion entry with
 * prefix semantics: the identity equals the entry or starts with `entry/`.
 *
 * @param entry - Normalized exclusion entry.
 * @param identity - Application-relative identity to test.
 * @returns `true` when the identity is covered by the exclusion.
 */
function matchesPrefixExclusion(entry: string, identity: string): boolean {
  return identity === entry || identity.startsWith(`${entry}/`);
}

/**
 * Determines whether a relative identity names a directory covered by the
 * default exclusion policy: any path segment equal to a default exclusion
 * name. Applies to directories only — a regular file whose NAME happens to
 * match a default exclusion name is not a directory and is not excluded.
 *
 * @param identity - Application-relative identity to test.
 * @returns `true` when any segment matches the default exclusion policy.
 */
function defaultExcludedDirectory(identity: string): boolean {
  return identity
    .split('/')
    .some((segment) => DEFAULT_EXCLUSIONS.includes(segment));
}

/**
 * Determines whether a relative identity for an explicitly requested FILE
 * resides beneath a default-excluded directory: any ANCESTOR segment equal
 * to a default exclusion name. The file's own name never matches (see
 * {@link defaultExcludedDirectory}).
 *
 * @param identity - Application-relative identity of a requested file.
 * @returns `true` when any ancestor directory is default-excluded.
 */
function beneathDefaultExcludedDirectory(identity: string): boolean {
  const segments = identity.split('/');
  return segments.slice(0, -1).some((segment) => DEFAULT_EXCLUSIONS.includes(segment));
}

/**
 * Discovers the supported source-file population of the admitted application
 * scope.
 *
 * Traversal policy:
 * - Only admitted canonical paths are entered; discovery never expands scope
 *   beyond them.
 * - Directory entries are processed in sorted order; results and withheld
 *   paths are sorted by relative identity — the inventory is deterministic.
 * - Symbolic links are recorded as withheld and never followed (conservative
 *   M1 policy; no recursion-based cycle risk).
 * - Directory access failures are recorded as `inaccessible` and mark the
 *   discovery `partial`; they are never treated as empty directories.
 * - Explicit exclusions apply to every entry kind, including explicitly
 *   requested files and directories. Default exclusions apply consistently
 *   to every directory covered by the policy, including explicitly requested
 *   directories and requested files beneath such directories — explicit
 *   requests never override the policy, and excluded requested targets are
 *   disclosed in the summary.
 * - No depth limit is imposed: the symlink policy already prevents cycles and
 *   M1 scope sizes do not justify an arbitrary limit that could silently omit
 *   valid source.
 *
 * Traversal completeness is distinct from scope fulfillment: directory access
 * failures and file eligibility failures both mark `partial`; withheld symlinks
 * and exclusions are recorded policy limitations that do not affect
 * completeness (the inventory-level status in `inventory.ts` combines all of
 * these facts).
 *
 * @param scope - The authoritative scope result (canonical admitted targets).
 * @param excludes - Normalized explicit exclusion entries from the config.
 * @returns The {@link DiscoveryResult}.
 */
export function discoverApplication(
  scope: ScopeResult,
  excludes: readonly string[],
): DiscoveryResult {
  const root = scope.root.canonical;
  const files: DiscoveredFile[] = [];
  const withheld: WithheldPath[] = [];
  let inaccessiblePaths = 0;
  let symlinksWithheld = 0;
  let explicitExcluded = 0;
  let defaultExcluded = 0;
  const fullyExcludedTargets: string[] = [];
  const defaultExcludedTargets: string[] = [];
  let partial = false;

  const isExplicitlyExcluded = (identity: string): boolean =>
    excludes.some((entry) => matchesPrefixExclusion(entry, identity));

  const recordWithheld = (
    identity: string,
    kind: WithheldKind,
    detail: string | null,
  ): void => {
    withheld.push({ relativeIdentity: identity, kind, detail });
  };

  /**
   * Establishes point-in-time eligibility for one supported regular source
   * file and records it as discovered when eligible. Eligibility requires
   * native read-access and metadata inspection to succeed; any failure
   * withholds the file with its reason and marks the discovery `partial` —
   * never a silent omission, never a guarantee of subsequent analyzer access.
   */
  const visitFile = (absPath: string, identity: string): void => {
    const dot = identity.lastIndexOf('.');
    const extension = dot > 0 ? identity.slice(dot).toLowerCase() : '';
    if (!SUPPORTED_EXTENSIONS.includes(extension)) {
      return;
    }
    try {
      accessSync(absPath, FS_CONSTANTS.R_OK);
    } catch (err) {
      partial = true;
      inaccessiblePaths += 1;
      recordWithheld(
        identity,
        'inaccessible',
        `file is not readable: ${err instanceof Error ? err.message : String(err)}`,
      );
      return;
    }
    let sizeBytes: number;
    try {
      sizeBytes = statSync(absPath).size;
    } catch (err) {
      partial = true;
      inaccessiblePaths += 1;
      recordWithheld(
        identity,
        'inaccessible',
        `file metadata cannot be established: ${err instanceof Error ? err.message : String(err)}`,
      );
      return;
    }
    files.push({ relativeIdentity: identity, absolutePath: absPath, extension, sizeBytes });
  };

  const walkDirectory = (absDir: string): void => {
    let entries;
    try {
      entries = readdirSync(absDir, { withFileTypes: true });
    } catch (err) {
      partial = true;
      inaccessiblePaths += 1;
      recordWithheld(
        relativeIdentity(root, absDir),
        'inaccessible',
        err instanceof Error ? err.message : String(err),
      );
      return;
    }
    entries.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
    for (const entry of entries) {
      const absPath = join(absDir, entry.name);
      const identity = relativeIdentity(root, absPath);
      if (isExplicitlyExcluded(identity)) {
        explicitExcluded += 1;
        recordWithheld(identity, 'explicit-exclusion', null);
        continue;
      }
      if (entry.isDirectory()) {
        if (defaultExcludedDirectory(identity)) {
          defaultExcluded += 1;
          recordWithheld(identity, 'default-exclusion', null);
          continue;
        }
        walkDirectory(absPath);
        continue;
      }
      if (entry.isSymbolicLink()) {
        symlinksWithheld += 1;
        recordWithheld(identity, 'symlink', 'symbolic links are not followed in M1');
        continue;
      }
      if (entry.isFile()) {
        visitFile(absPath, identity);
      }
      // Other entry kinds (sockets, FIFOs, devices) are ignored by design.
    }
  };

  for (const target of scope.admitted) {
    if (target.kind === 'file') {
      if (isExplicitlyExcluded(target.relativeIdentity)) {
        fullyExcludedTargets.push(target.relativeIdentity);
        explicitExcluded += 1;
        recordWithheld(target.relativeIdentity, 'explicit-exclusion', null);
        continue;
      }
      if (beneathDefaultExcludedDirectory(target.relativeIdentity)) {
        defaultExcludedTargets.push(target.relativeIdentity);
        defaultExcluded += 1;
        recordWithheld(target.relativeIdentity, 'default-exclusion', null);
        continue;
      }
      visitFile(target.canonicalPath, target.relativeIdentity);
      continue;
    }
    if (isExplicitlyExcluded(target.relativeIdentity)) {
      fullyExcludedTargets.push(target.relativeIdentity);
      explicitExcluded += 1;
      recordWithheld(target.relativeIdentity, 'explicit-exclusion', null);
      continue;
    }
    if (target.relativeIdentity !== '.' && defaultExcludedDirectory(target.relativeIdentity)) {
      // The default policy applies consistently: an explicitly requested
      // excluded directory is disclosed and not traversed.
      defaultExcludedTargets.push(target.relativeIdentity);
      defaultExcluded += 1;
      recordWithheld(target.relativeIdentity, 'default-exclusion', null);
      continue;
    }
    walkDirectory(target.canonicalPath);
  }

  files.sort((a, b) =>
    a.relativeIdentity < b.relativeIdentity
      ? -1
      : a.relativeIdentity > b.relativeIdentity
        ? 1
        : 0,
  );
  withheld.sort((a, b) =>
    a.relativeIdentity < b.relativeIdentity
      ? -1
      : a.relativeIdentity > b.relativeIdentity
        ? 1
        : 0,
  );

  return {
    completeness: partial ? 'partial' : 'complete',
    files,
    withheld,
    summary: {
      discoveredFiles: files.length,
      explicitExcluded,
      defaultExcluded,
      symlinksWithheld,
      inaccessiblePaths,
      fullyExcludedTargets: [...new Set(fullyExcludedTargets)].sort(),
      defaultExcludedTargets: [...new Set(defaultExcludedTargets)].sort(),
    },
  };
}
