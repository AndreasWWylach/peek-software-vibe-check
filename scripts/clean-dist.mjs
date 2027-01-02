// @ts-check
/**
 * @fileoverview Removes the known generated compilation directory (`dist/`)
 * before each build so that deleted or renamed TypeScript sources never leave
 * stale compiled JavaScript behind.
 *
 * The deletion target is the hard-coded `dist/` directory of this workspace
 * only — there are no configurable deletion paths. The workspace root is
 * derived from this script's own location, never from the caller's working
 * directory. A failure to remove the directory aborts the build.
 */
import { rmSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const workspaceRoot = resolve(dirname(fileURLToPath(import.meta.url)), '..');

rmSync(resolve(workspaceRoot, 'dist'), { recursive: true, force: true });
