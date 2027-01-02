/**
 * @fileoverview Behavioral tests for application discovery and the
 * authoritative inventory (`src/discovery.ts`, `src/inventory.ts`): root-level
 * files, nested traversal, sibling preservation, exclusions, symlink
 * withholding, inaccessible paths, determinism, and the contract that every
 * discovered file belongs to the admitted scope.
 */
import {
  accessSync,
  chmodSync,
  constants as FS_CONSTANTS,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  realpathSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import assert from 'node:assert/strict';

import { parseConfig, type AppConfig } from '../src/config.js';
import { buildInventory, inventoryFromConfigFile } from '../src/inventory.js';
import { establishScope } from '../src/scope.js';
import { discoverApplication } from '../src/discovery.js';

/**
 * Parses a test configuration with the given targets/excludes.
 *
 * @param targets - Requested targets.
 * @param exclude - Explicit exclusions.
 * @returns The validated test configuration.
 */
function testConfig(targets: string[], exclude: string[] = []): AppConfig {
  const outcome = parseConfig({ version: 2, engine: '>=0.2.0', targets, exclude });
  assert.equal(outcome.ok, true);
  if (!outcome.ok) throw new Error('test config must be valid');
  return outcome.config;
}

/**
 * Restores write/read permission on every directory below the fixture root so
 * that cleanup always succeeds even when a test restricted permissions.
 *
 * @param dir - The directory to restore (recursively).
 */
function restorePermissions(dir: string): void {
  try {
    chmodSync(dir, 0o755);
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      if (entry.isDirectory()) {
        restorePermissions(join(dir, entry.name));
      }
    }
  } catch {
    // Unreadable or already removed — nothing further to restore.
  }
}

/**
 * Creates a temporary fixture directory for one test and removes it
 * afterwards (restoring permissions first so removal always succeeds).
 *
 * @param fn - The test body receiving the fixture root path.
 */
async function withFixture(fn: (root: string) => void | Promise<void>): Promise<void> {
  const root = mkdtempSync(join(tmpdir(), 'm1-disc-'));
  try {
    await fn(root);
  } finally {
    restorePermissions(root);
    rmSync(root, { recursive: true, force: true });
  }
}

/**
 * Writes the given files (paths → contents) below the fixture root.
 *
 * @param root - The fixture root.
 * @param files - Map of relative path to file content.
 */
function writeTree(root: string, files: Record<string, string>): void {
  for (const [rel, content] of Object.entries(files)) {
    const abs = join(root, rel);
    mkdirSync(join(abs, '..'), { recursive: true });
    writeFileSync(abs, content);
  }
}

test('discovers source files directly at the application root', async () => {
  await withFixture((root) => {
    writeTree(root, {
      'index.ts': 'export {}',
      'src/main.js': 'export {}',
      'README.md': '# readme',
    });
    const inventory = buildInventory(root, testConfig(['.']));
    assert.deepEqual(
      inventory.discoveredFiles.map((f) => f.relativeIdentity),
      ['index.ts', 'src/main.js'],
    );
    assert.equal(inventory.discovery.completeness, 'complete');
  });
});

test('discovers nested source files and keeps siblings when a child is also requested', async () => {
  await withFixture((root) => {
    writeTree(root, {
      'src/util/a.ts': 'export {}',
      'src/sibling.ts': 'export {}',
    });
    // Historical weakness: configured child targets suppressing siblings.
    const inventory = buildInventory(root, testConfig(['src', 'src/util']));
    const identities = inventory.discoveredFiles.map((f) => f.relativeIdentity);
    assert.ok(identities.includes('src/sibling.ts'));
    assert.ok(identities.includes('src/util/a.ts'));
    assert.equal(identities.length, 2);
  });
});

test('applies explicit exclusions with prefix semantics', async () => {
  await withFixture((root) => {
    writeTree(root, {
      'src/keep.ts': 'export {}',
      'src/generated/drop.ts': 'export {}',
      'src/generated/deep/drop2.ts': 'export {}',
    });
    const inventory = buildInventory(root, testConfig(['.'], ['src/generated']));
    assert.deepEqual(
      inventory.discoveredFiles.map((f) => f.relativeIdentity),
      ['src/keep.ts'],
    );
    assert.ok(
      inventory.withheldPaths
        .filter((w) => w.kind === 'explicit-exclusion')
        .some((w) => w.relativeIdentity === 'src/generated'),
    );
  });
});

test('applies the documented default exclusion policy to directories', async () => {
  await withFixture((root) => {
    writeTree(root, {
      'src/app.ts': 'export {}',
      'node_modules/pkg/index.js': 'export {}',
      'dist/out.js': 'export {}',
      '.git/config': '',
      'dist.js': 'export {}', // a FILE named like a default name is not excluded
    });
    const inventory = buildInventory(root, testConfig(['.']));
    const identities = inventory.discoveredFiles.map((f) => f.relativeIdentity);
    assert.deepEqual(identities, ['dist.js', 'src/app.ts']);
    const defaultWithheld = inventory.withheldPaths.filter((w) => w.kind === 'default-exclusion');
    assert.ok(defaultWithheld.some((w) => w.relativeIdentity === 'node_modules'));
    assert.ok(defaultWithheld.some((w) => w.relativeIdentity === 'dist'));
  });
});

test('an explicitly requested default-excluded directory is disclosed and not traversed', async () => {
  await withFixture((root) => {
    writeTree(root, {
      'dist/out.js': 'export {}',
    });
    const inventory = buildInventory(root, testConfig(['dist']));
    assert.equal(inventory.discoveredFiles.length, 0);
    assert.ok(
      inventory.discovery.summary.defaultExcludedTargets.includes('dist'),
    );
    assert.equal(inventory.status, 'fully-excluded-scope');
  });
});

test('an explicitly requested file beneath a default-excluded directory is withheld', async () => {
  await withFixture((root) => {
    writeTree(root, {
      'node_modules/pkg/index.js': 'export {}',
      'src/a.ts': 'export {}',
    });
    const inventory = buildInventory(
      root,
      testConfig(['node_modules/pkg/index.js', 'src']),
    );
    assert.deepEqual(
      inventory.discoveredFiles.map((f) => f.relativeIdentity),
      ['src/a.ts'],
    );
    assert.ok(
      inventory.discovery.summary.defaultExcludedTargets.includes(
        'node_modules/pkg/index.js',
      ),
    );
  });
});

test('default exclusion semantics do not change with overlapping targets', async () => {
  await withFixture((root) => {
    writeTree(root, {
      'src/app.ts': 'export {}',
      'src/node_modules/dep/index.js': 'export {}',
    });
    const first = buildInventory(root, testConfig(['src']));
    const second = buildInventory(
      root,
      testConfig(['src', 'src/node_modules', 'src/app.ts']),
    );
    assert.deepEqual(
      first.discoveredFiles.map((f) => f.relativeIdentity),
      second.discoveredFiles.map((f) => f.relativeIdentity),
    );
    assert.deepEqual(
      first.discoveredFiles.map((f) => f.relativeIdentity),
      ['src/app.ts'],
    );
  });
});

test('an explicitly excluded target is recorded and contributes nothing', async () => {
  await withFixture((root) => {
    writeTree(root, { 'src/a.ts': 'export {}' });
    const inventory = buildInventory(root, testConfig(['src'], ['src']));
    assert.equal(inventory.discoveredFiles.length, 0);
    assert.ok(inventory.discovery.summary.fullyExcludedTargets.includes('src'));
  });
});

test('symbolic links are withheld and never followed', async () => {
  await withFixture(async (root) => {
    writeTree(root, { 'real/deep/a.ts': 'export {}' });
    symlinkSync(join(root, 'real'), join(root, 'linked-dir'), 'dir');
    symlinkSync(join(root, 'real', 'deep', 'a.ts'), join(root, 'linked-file.ts'));
    const inventory = buildInventory(root, testConfig(['.']));
    const symlinks = inventory.withheldPaths.filter((w) => w.kind === 'symlink');
    assert.ok(symlinks.some((w) => w.relativeIdentity === 'linked-dir'));
    assert.ok(symlinks.some((w) => w.relativeIdentity === 'linked-file.ts'));
    assert.deepEqual(
      inventory.discoveredFiles.map((f) => f.relativeIdentity),
      ['real/deep/a.ts'],
    );
  });
});

test('inaccessible directories mark discovery partial and are never empty results', async (t) => {
  await withFixture(async (root) => {
    writeTree(root, { 'src/ok.ts': 'export {}' });
    const locked = join(root, 'locked');
    mkdirSync(locked);
    writeTree(root, { 'locked/secret.ts': 'export {}' });
    chmodSync(locked, 0o000);
    // Guard: only meaningful when the current user genuinely cannot access it.
    try {
      accessSync(locked, FS_CONSTANTS.R_OK);
      t.skip('running with privileges that bypass permission bits');
      return;
    } catch {
      // Expected: access denied.
    }
    const inventory = buildInventory(root, testConfig(['.']));
    assert.equal(inventory.discovery.completeness, 'partial');
    assert.equal(inventory.discovery.summary.inaccessiblePaths, 1);
    assert.ok(
      inventory.withheldPaths.some(
        (w) => w.kind === 'inaccessible' && w.relativeIdentity === 'locked',
      ),
    );
    // The accessible part is still discovered; the failure is not silence.
    assert.deepEqual(
      inventory.discoveredFiles.map((f) => f.relativeIdentity),
      ['src/ok.ts'],
    );
  });
});

test('an application with no supported source files completes with zero files', async () => {
  await withFixture((root) => {
    writeTree(root, { 'README.md': '# nothing', 'notes.txt': 'x' });
    const inventory = buildInventory(root, testConfig(['.']));
    assert.equal(inventory.discovery.completeness, 'complete');
    assert.equal(inventory.discoveredFiles.length, 0);
  });
});

test('discovery is deterministic and duplicate-free', async () => {
  await withFixture((root) => {
    writeTree(root, {
      'b.ts': 'export {}',
      'a/a.ts': 'export {}',
      'a/a.js': 'export {}',
    });
    const config = testConfig(['.', 'a', 'a/a.ts']);
    const first = buildInventory(root, config);
    const second = buildInventory(root, config);
    assert.deepEqual(first.discoveredFiles, second.discoveredFiles);
    const identities = first.discoveredFiles.map((f) => f.relativeIdentity);
    assert.equal(new Set(identities).size, identities.length);
  });
});

test('every discovered file belongs to the admitted application scope', async () => {
  await withFixture((root) => {
    writeTree(root, {
      'src/a.ts': 'export {}',
      'src/deep/b.ts': 'export {}',
      'outside-hint.ts': 'export {}',
    });
    const inventory = buildInventory(root, testConfig(['src']));
    const scope = establishScope(root, testConfig(['src']));
    for (const file of inventory.discoveredFiles) {
      assert.ok(file.absolutePath.startsWith(scope.root.canonical + '/'));
      assert.ok(
        scope.admitted.some((t) => file.absolutePath.startsWith(t.canonicalPath + '/')),
        `file ${file.relativeIdentity} outside admitted scope`,
      );
    }
    assert.ok(!inventory.discoveredFiles.some((f) => f.relativeIdentity === 'outside-hint.ts'));
  });
});

test('excluded or withheld files are never presented as discovered', async () => {
  await withFixture((root) => {
    writeTree(root, {
      'src/a.ts': 'export {}',
      'src/gen/drop.ts': 'export {}',
    });
    const inventory = buildInventory(root, testConfig(['.'], ['src/gen']));
    const discovered = new Set(inventory.discoveredFiles.map((f) => f.relativeIdentity));
    for (const withheld of inventory.withheldPaths) {
      assert.ok(!discovered.has(withheld.relativeIdentity));
    }
  });
});

test('order-independent scope reduction: same admitted scope and discovery for any request order', async () => {
  await withFixture((root) => {
    writeTree(root, {
      'index.ts': 'export {}',
      'src/a.ts': 'export {}',
      'src/util/b.ts': 'export {}',
      'lib/c.ts': 'export {}',
    });
    const resultFor = (targets: string[]) => {
      const inventory = buildInventory(root, testConfig(targets));
      return {
        admitted: inventory.admittedScope.map((t) => t.relativeIdentity),
        discovered: inventory.discoveredFiles.map((f) => f.relativeIdentity),
      };
    };
    const equivalentPairs: [string[], string[]][] = [
      [['.', 'src'], ['src', '.']],
      [['src/util', 'src', 'lib'], ['lib', 'src', 'src/util']],
      [['src/a.ts', 'src', 'lib'], ['lib', 'src/a.ts', 'src']],
      [['src/util', 'src/a.ts', 'lib', 'src', 'src'], ['src', 'src/a.ts', 'lib', 'src/util']],
    ];
    for (const [first, second] of equivalentPairs) {
      assert.deepEqual(resultFor(first), resultFor(second));
    }
    // A concrete expectation for one pair: children absorbed, siblings kept.
    assert.deepEqual(resultFor(['src/util', 'src', 'lib']), {
      admitted: ['lib', 'src'],
      discovered: ['lib/c.ts', 'src/a.ts', 'src/util/b.ts'],
    });
  });
});

test('unreadable source files are withheld and never eligible', async (t) => {
  await withFixture(async (root) => {
    writeTree(root, {
      'src/ok.ts': 'export {}',
      'src/locked.ts': 'export {}',
    });
    const locked = join(root, 'src', 'locked.ts');
    chmodSync(locked, 0o000);
    try {
      accessSync(locked, FS_CONSTANTS.R_OK);
      t.skip('running with privileges that bypass permission bits');
      return;
    } catch {
      // Expected: access denied.
    }
    const inventory = buildInventory(root, testConfig(['.']));
    assert.deepEqual(
      inventory.discoveredFiles.map((f) => f.relativeIdentity),
      ['src/ok.ts'],
    );
    assert.ok(
      inventory.withheldPaths.some(
        (w) => w.kind === 'inaccessible' && w.relativeIdentity === 'src/locked.ts',
      ),
    );
    assert.ok(inventory.discovery.summary.inaccessiblePaths >= 1);
    // An ineligible file is a real limitation: discovery is partial and the
    // inventory status reflects it.
    assert.equal(inventory.discovery.completeness, 'partial');
    assert.equal(inventory.status, 'partial-discovery');
  });
});

test('inventory status distinguishes the five authoritative outcomes', async (t) => {
  await withFixture(async (root) => {
    // Successfully admitted scope with no supported source files.
    writeTree(root, { 'README.md': '# nothing' });
    const empty = buildInventory(root, testConfig(['.']));
    assert.equal(empty.status, 'ready');
    assert.equal(empty.discoveredFiles.length, 0);

    // No admissible targets at all.
    const none = buildInventory(root, testConfig(['ghost']));
    assert.equal(none.status, 'no-admissible-targets');

    // Mixed successful and failed admission.
    mkdirSync(join(root, 'src'));
    writeTree(root, { 'src/a.ts': 'export {}' });
    const mixed = buildInventory(root, testConfig(['src', 'ghost']));
    assert.equal(mixed.status, 'partial-admission');

    // Incomplete discovery within the admitted scope.
    const lockedDir = join(root, 'locked-dir');
    mkdirSync(lockedDir);
    writeTree(root, { 'locked-dir/x.ts': 'export {}' });
    chmodSync(lockedDir, 0o000);
    try {
      accessSync(lockedDir, FS_CONSTANTS.R_OK);
      t.skip('running with privileges that bypass permission bits');
      return;
    } catch {
      // Expected.
    }
    const partial = buildInventory(root, testConfig(['.', 'locked-dir']));
    assert.equal(partial.status, 'partial-discovery');

    // Scope excluded under the declared policy.
    const excluded = buildInventory(root, testConfig(['src'], ['src']));
    assert.equal(excluded.status, 'fully-excluded-scope');

    // Excluded scope combined with failed admission: both facts survive and
    // the outcome never implies successful fulfillment.
    const excludedAndMissing = buildInventory(
      root,
      testConfig(['src', 'ghost'], ['src']),
    );
    assert.equal(excludedAndMissing.status, 'fully-excluded-scope');
    assert.ok(
      excludedAndMissing.statusDetail !== null &&
        excludedAndMissing.statusDetail.includes('failed admission'),
      `statusDetail must disclose the failed admission: ${excludedAndMissing.statusDetail}`,
    );
  });
});
