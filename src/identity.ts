/**
 * @fileoverview Shared native-path identity helpers used by scope admission
 * and discovery. Exactly one implementation of each identity operation exists
 * in the engine: scope and discovery consume the same helpers so they can
 * never disagree about what a path means.
 *
 * Native filesystem access paths are never presentation-rewritten here; the
 * portable relative identity (forward slashes) is derived purely for
 * comparison and reporting.
 *
 * Platform note: these helpers delegate all platform-specific path semantics
 * (case sensitivity, separators, volume letters) to `node:path`. The
 * behavior for Windows volumes and case-insensitive roots relies on the
 * `win32` implementation of `node:path` and has not been behaviorally
 * verified in this environment (Linux-only verification).
 */
import { isAbsolute, relative, sep } from 'node:path';

/**
 * Converts a native absolute path under a root into the portable
 * application-relative identity (forward-slash separators) used throughout
 * the inventory. The identity is derived from canonical paths only.
 *
 * @param root - Canonical application root.
 * @param absPath - Canonical absolute path under the root.
 * @returns The relative identity (`"."` for the root itself).
 */
export function relativeIdentity(root: string, absPath: string): string {
  const rel = relative(root, absPath);
  if (rel === '') {
    return '.';
  }
  return rel.split(sep).join('/');
}

/**
 * Determines whether an absolute path is contained in a root: equal to the
 * root or beneath it.
 *
 * Implemented with native `node:path.relative` semantics so the decision is
 * correct for roots, descendants, similar-prefix siblings (`/a` does not
 * contain `/ab`), filesystem roots (`/` contains `/x`), and different volumes
 * (an absolute relative path is never containment).
 *
 * @param root - Root path (absolute, normalized).
 * @param candidate - Absolute path to test.
 * @returns `true` when the candidate equals the root or lies beneath it.
 */
export function isContained(root: string, candidate: string): boolean {
  if (candidate === root) {
    return true;
  }
  const rel = relative(root, candidate);
  if (rel === '' || rel === '..' || rel.startsWith(`..${sep}`) || isAbsolute(rel)) {
    return false;
  }
  return true;
}
