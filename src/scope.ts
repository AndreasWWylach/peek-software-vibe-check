/**
 * @fileoverview Application scope admission: establishes the authoritative
 * application root and decides which requested targets are authorized and
 * admissible.
 *
 * Responsibilities (ARCHITECTURE §4/§8):
 * - Root authority first: an explicit application root is established
 *   independently of the scanner installation and of the process working
 *   directory. Lexical and canonical identities are kept separate and never
 *   cross-compared.
 * - Authorization precedes everything else: escaping targets are fatal
 *   configuration errors regardless of exclusions or overlap.
 * - Missing, inaccessible, dangling, cyclic, or unsupported targets are
 *   explicitly accounted for with typed dispositions; a failed admission is
 *   never hidden by a successful one, and unresolved targets are never
 *   represented as admitted.
 * - Overlapping targets are deduplicated without suppressing siblings:
 *   admitting a child under an admitted parent absorbs only the child.
 * - Conservative symlink policy (M1): an explicitly requested target that
 *   traverses a symbolic link beneath the root is withheld even when its
 *   canonical destination lies inside the root. Fatal canonical-escape
 *   detection precedes withholding; an explicitly established root may
 *   itself resolve through a symbolic link.
 *
 * No filesystem isolation, race-free containment, or sandbox guarantee is
 * claimed: the admitted identities are point-in-time observations made with
 * native `node:fs` operations.
 */
import {
  lstatSync,
  realpathSync,
  statSync,
} from 'node:fs';
import { dirname, resolve, sep } from 'node:path';

import type { AppConfig } from './config.js';
import { isContained, relativeIdentity } from './identity.js';

/**
 * Typed disposition of one requested target. Exactly one disposition applies;
 * only `admitted` targets enter the admitted scope.
 */
export type TargetDispositionName =
  | 'admitted'
  | 'lexical-escape'
  | 'canonical-escape'
  | 'symlink-withheld'
  | 'missing'
  | 'dangling'
  | 'inaccessible'
  | 'unsupported'
  | 'cycle';

/**
 * The kind of an admitted filesystem target.
 */
export type TargetKind = 'directory' | 'file';

/**
 * The full decision record for one requested target.
 */
export interface TargetDisposition {
  /** The target exactly as requested in the configuration. */
  readonly requested: string;
  /** The resolved lexical absolute path of the target. */
  readonly lexicalPath: string;
  /** The canonical (symlink-resolved) path, or `null` when not establishable. */
  readonly canonicalPath: string | null;
  /** Filesystem kind, or `null` when the target is not an admitted file/dir. */
  readonly kind: TargetKind | null;
  /** The decision for this target. */
  readonly disposition: TargetDispositionName;
  /** Human-readable reason for non-admitted dispositions. */
  readonly detail: string | null;
}

/**
 * One admitted target of the application scope (canonical identity).
 */
export interface AdmittedTarget {
  /** Filesystem kind of the admitted target. */
  readonly kind: TargetKind;
  /** Canonical absolute path — the identity used for traversal and submission. */
  readonly canonicalPath: string;
  /** Application-relative identity derived from the canonical root. */
  readonly relativeIdentity: string;
}

/**
 * The authoritative application root: lexical and canonical identities,
 * deliberately kept separate.
 */
export interface ApplicationRoot {
  /** Resolved lexical absolute path of the root. */
  readonly lexical: string;
  /** Canonical absolute path of the root (symlinks resolved). */
  readonly canonical: string;
}

/**
 * The authoritative scope decision for one configuration: root identity,
 * per-target dispositions, and the deduplicated admitted scope.
 */
export interface ScopeResult {
  /** The established application root. */
  readonly root: ApplicationRoot;
  /** Disposition of every requested target, in request order. */
  readonly targets: readonly TargetDisposition[];
  /** Deduplicated admitted scope, sorted by relative identity. */
  readonly admitted: readonly AdmittedTarget[];
}

/**
 * Fatal configuration error raised when the application root cannot be
 * established or when any explicitly requested target escapes the authorized
 * application boundary.
 */
export class ScopeError extends Error {}

/**
 * Determines whether a lexical path below the application root traverses a
 * symbolic link — either because the target itself is a link or because an
 * ancestor directory beneath the root is one. The root path itself is exempt
 * (an explicitly established root may legitimately resolve through a link).
 *
 * Uses only native `lstatSync` observations along the lexical path — this is
 * a conservative point-in-time check, not a general-purpose symlink resolver.
 *
 * @param lexicalRoot - The resolved lexical root (never the canonical root).
 * @param lexicalPath - The resolved lexical target path below the root.
 * @returns `true` when the path traverses a symbolic link below the root.
 */
function pathTraversesSymlink(lexicalRoot: string, lexicalPath: string): boolean {
  if (lexicalPath === lexicalRoot) {
    return false;
  }
  const segments: string[] = [];
  let cursor = lexicalPath;
  while (cursor !== lexicalRoot) {
    segments.push(cursor);
    const parent = dirname(cursor);
    if (parent === cursor) {
      break;
    }
    cursor = parent;
  }
  for (const segment of segments) {
    try {
      if (lstatSync(segment).isSymbolicLink()) {
        return true;
      }
    } catch {
      // Segment observation failure is not a symlink observation; the
      // target disposition machinery records real failures separately.
    }
  }
  return false;
}

/**
 * Establishes the authoritative application scope for a configuration.
 *
 * The application root is resolved and canonicalized first; any failure is
 * fatal. Every requested target is then classified. Escaping targets (lexical
 * or canonical) are collected and raised as one fatal {@link ScopeError} —
 * authorization precedes exclusion and overlap handling, so an escaping
 * target can never become acceptable because it is excluded or overlaps
 * another target.
 *
 * @param rootPath - Explicit application root (relative paths are resolved
 * against the process working directory by `node:path` — callers are
 * responsible for providing the actual root, never assuming it).
 * @param config - The validated M1 configuration.
 * @returns The authoritative {@link ScopeResult}.
 * @throws {ScopeError} When the root cannot be established or any requested
 * target escapes the authorized boundary.
 */
export function establishScope(rootPath: string, config: AppConfig): ScopeResult {
  const lexicalRoot = resolve(rootPath);
  let canonicalRoot: string;
  try {
    canonicalRoot = realpathSync(lexicalRoot);
  } catch (err) {
    const detail = err instanceof Error ? err.message : String(err);
    throw new ScopeError(
      `application root cannot be established at ${lexicalRoot}: ${detail}`,
    );
  }
  try {
    if (!statSync(canonicalRoot).isDirectory()) {
      throw new ScopeError(
        `application root ${canonicalRoot} is not a directory`,
      );
    }
  } catch (err) {
    if (err instanceof ScopeError) {
      throw err;
    }
    const detail = err instanceof Error ? err.message : String(err);
    throw new ScopeError(
      `application root cannot be inspected at ${canonicalRoot}: ${detail}`,
    );
  }

  const dispositions: TargetDisposition[] = [];
  const fatalEscapes: string[] = [];

  for (const requested of config.targets) {
    const lexicalPath = resolve(lexicalRoot, requested);
    if (!isContained(lexicalRoot, lexicalPath)) {
      dispositions.push({
        requested,
        lexicalPath,
        canonicalPath: null,
        kind: null,
        disposition: 'lexical-escape',
        detail: `${requested} resolves outside the application root`,
      });
      fatalEscapes.push(`${requested} (lexical escape)`);
      continue;
    }

    let canonicalPath: string | null = null;
    let kind: TargetKind | null = null;
    try {
      const linkStat = lstatSync(lexicalPath);
      if (linkStat.isSymbolicLink()) {
        // Symbolic-link targets are classified by their FOLLOWED target:
        // statSync resolves the link, so a dangling link becomes `missing`
        // (ENOENT) and a link cycle becomes `cycle` (ELOOP).
        let followed;
        try {
          followed = statSync(lexicalPath);
        } catch (err) {
          const code =
            err !== null && typeof err === 'object' && 'code' in err
              ? String((err as NodeJS.ErrnoException).code)
              : '';
          if (code === 'ENOENT') {
            dispositions.push({
              requested,
              lexicalPath,
              canonicalPath: null,
              kind: null,
              disposition: 'dangling',
              detail: `${requested} is a symbolic link whose target does not exist`,
            });
          } else if (code === 'ELOOP') {
            dispositions.push({
              requested,
              lexicalPath,
              canonicalPath: null,
              kind: null,
              disposition: 'cycle',
              detail: `${requested} resolves through a symbolic-link cycle`,
            });
          } else {
            dispositions.push({
              requested,
              lexicalPath,
              canonicalPath: null,
              kind: null,
              disposition: 'inaccessible',
              detail: `${requested} cannot be inspected: ${err instanceof Error ? err.message : String(err)}`,
            });
          }
          continue;
        }
        if (followed.isDirectory()) {
          kind = 'directory';
        } else if (followed.isFile()) {
          kind = 'file';
        } else {
          dispositions.push({
            requested,
            lexicalPath,
            canonicalPath: null,
            kind: null,
            disposition: 'unsupported',
            detail: `${requested} resolves to something that is not a regular file or directory`,
          });
          continue;
        }
      } else if (linkStat.isDirectory()) {
        kind = 'directory';
      } else if (linkStat.isFile()) {
        kind = 'file';
      } else {
        dispositions.push({
          requested,
          lexicalPath,
          canonicalPath: null,
          kind: null,
          disposition: 'unsupported',
          detail: `${requested} is not a regular file or directory`,
        });
        continue;
      }
      canonicalPath = realpathSync(lexicalPath);
    } catch (err) {
      const code =
        err !== null && typeof err === 'object' && 'code' in err
          ? String((err as NodeJS.ErrnoException).code)
          : '';
      if (code === 'ENOENT') {
        dispositions.push({
          requested,
          lexicalPath,
          canonicalPath: null,
          kind: null,
          disposition: 'missing',
          detail: `${requested} does not exist`,
        });
      } else if (code === 'EACCES' || code === 'EPERM') {
        dispositions.push({
          requested,
          lexicalPath,
          canonicalPath: null,
          kind: null,
          disposition: 'inaccessible',
          detail: `${requested} is not accessible (${code})`,
        });
      } else if (code === 'ELOOP') {
        dispositions.push({
          requested,
          lexicalPath,
          canonicalPath: null,
          kind: null,
          disposition: 'cycle',
          detail: `${requested} resolves through a symbolic-link cycle`,
        });
      } else {
        dispositions.push({
          requested,
          lexicalPath,
          canonicalPath: null,
          kind: null,
          disposition: 'inaccessible',
          detail: `${requested} cannot be inspected: ${err instanceof Error ? err.message : String(err)}`,
        });
      }
      continue;
    }

    if (!isContained(canonicalRoot, canonicalPath)) {
      dispositions.push({
        requested,
        lexicalPath,
        canonicalPath,
        kind,
        disposition: 'canonical-escape',
        detail: `${requested} resolves outside the canonical application root via a symbolic link`,
      });
      fatalEscapes.push(`${requested} (canonical escape via symlink)`);
      continue;
    }

    // Conservative M1 symlink policy: targets reached through a symbolic link
    // beneath the established root are WITHHELD even when their canonical
    // destination lies inside the root. Authorization (canonical containment)
    // has already passed; exclusions can therefore never be bypassed through
    // canonicalization of an excluded lexical path.
    if (pathTraversesSymlink(lexicalRoot, lexicalPath)) {
      dispositions.push({
        requested,
        lexicalPath,
        canonicalPath,
        kind,
        disposition: 'symlink-withheld',
        detail: `${requested} traverses a symbolic link beneath the application root and is withheld under the conservative M1 policy`,
      });
      continue;
    }

    dispositions.push({
      requested,
      lexicalPath,
      canonicalPath,
      kind,
      disposition: 'admitted',
      detail: null,
    });
  }

  if (fatalEscapes.length > 0) {
    throw new ScopeError(
      `configuration targets escape the authorized application boundary: ${fatalEscapes.join(', ')}`,
    );
  }

  // Order-independent scope reduction: collect ALL admitted candidates first.
  // Identical canonical paths are deduplicated before proper containment is
  // evaluated (equal paths mutually satisfy naive containment and would
  // eliminate each other). A candidate is then dropped only when a DIFFERENT
  // admitted directory properly contains it. Authorization and admission
  // decisions are complete before this step; only the traversal population
  // is reduced.
  const candidates = dispositions
    .filter(
      (d): d is TargetDisposition & { canonicalPath: string; kind: TargetKind } =>
        d.disposition === 'admitted' && d.canonicalPath !== null && d.kind !== null,
    )
    .map((d) => ({ kind: d.kind, canonicalPath: d.canonicalPath }));
  const unique = new Map<string, { kind: TargetKind; canonicalPath: string }>();
  for (const candidate of candidates) {
    if (!unique.has(candidate.canonicalPath)) {
      unique.set(candidate.canonicalPath, candidate);
    }
  }
  const deduplicated = [...unique.values()].sort((a, b) => {
    const ia = relativeIdentity(canonicalRoot, a.canonicalPath);
    const ib = relativeIdentity(canonicalRoot, b.canonicalPath);
    return ia < ib ? -1 : ia > ib ? 1 : 0;
  });

  const admitted: AdmittedTarget[] = [];
  for (const candidate of deduplicated) {
    const coveredByDirectory = deduplicated.some(
      (other) =>
        other !== candidate &&
        other.kind === 'directory' &&
        other.canonicalPath !== candidate.canonicalPath &&
        isContained(other.canonicalPath, candidate.canonicalPath),
    );
    if (coveredByDirectory) {
      continue;
    }
    admitted.push({
      kind: candidate.kind,
      canonicalPath: candidate.canonicalPath,
      relativeIdentity: relativeIdentity(canonicalRoot, candidate.canonicalPath),
    });
  }
  admitted.sort((a, b) =>
    a.relativeIdentity < b.relativeIdentity
      ? -1
      : a.relativeIdentity > b.relativeIdentity
        ? 1
        : 0,
  );

  return {
    root: { lexical: lexicalRoot, canonical: canonicalRoot },
    targets: dispositions,
    admitted,
  };
}
