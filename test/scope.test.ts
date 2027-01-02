/**
 * @fileoverview Behavioral tests for application scope admission
 * (`src/scope.ts`): root authority, lexical and canonical containment,
 * typed target dispositions, fatal escaping targets, and overlap
 * deduplication that never suppresses siblings.
 */
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import assert from 'node:assert/strict';

import { parseConfig, type AppConfig } from '../src/config.js';
import { establishScope, ScopeError } from '../src/scope.js';

/**
 * Parses a test configuration with the given targets/excludes, using the
 * documented M1 defaults for everything else.
 *
 * @param targets - Requested targets.
 * @param exclude - Explicit exclusions.
 * @returns The validated test configuration.
 */
function testConfig(targets: string[], exclude: string[] = []): AppConfig {
  const outcome = parseConfig({
    version: 2,
    engine: '>=0.2.0',
    targets,
    exclude,
  });
  assert.equal(outcome.ok, true);
  if (!outcome.ok) throw new Error('test config must be valid');
  return outcome.config;
}

/**
 * Creates a temporary fixture directory for one test and removes it
 * afterwards.
 *
 * @param fn - The test body receiving the fixture root path.
 */
async function withFixture(fn: (root: string) => void | Promise<void>): Promise<void> {
  const root = mkdtempSync(join(tmpdir(), 'm1-scope-'));
  try {
    await fn(root);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
}

test('establishes the root and admits the default root target', async () => {
  await withFixture((root) => {
    const scope = establishScope(root, testConfig(['.']));
    assert.equal(scope.root.lexical, scope.root.canonical);
    assert.equal(scope.admitted.length, 1);
    assert.equal(scope.admitted[0]?.kind, 'directory');
    assert.equal(scope.admitted[0]?.relativeIdentity, '.');
    assert.equal(scope.targets[0]?.disposition, 'admitted');
  });
});

test('admits nested directory and individual file targets', async () => {
  await withFixture((root) => {
    mkdirSync(join(root, 'src'));
    writeFileSync(join(root, 'src', 'a.ts'), '');
    const scope = establishScope(root, testConfig(['src', 'src/a.ts']));
    const admitted = scope.admitted.map((t) => t.relativeIdentity);
    assert.deepEqual(admitted, ['src']);
    assert.ok(scope.targets.every((t) => t.disposition === 'admitted'));
  });
});

test('a lexical escaping target is a fatal error even with valid targets', async () => {
  await withFixture((root) => {
    assert.throws(
      () => establishScope(root, testConfig(['.', '../outside'])),
      ScopeError,
    );
    assert.throws(() => establishScope(root, testConfig(['../outside'])), ScopeError);
  });
});

test('an escaping target is not rescued by an exclusion', async () => {
  await withFixture((root) => {
    assert.throws(
      () => establishScope(root, testConfig(['../outside'], ['outside'])),
      ScopeError,
    );
  });
});

test('a canonical escaping target via symlink is a fatal error', async () => {
  await withFixture(async (root) => {
    const outside = mkdtempSync(join(tmpdir(), 'm1-outside-'));
    try {
      const link = join(root, 'linked');
      symlinkSync(outside, link, 'dir');
      assert.throws(() => establishScope(root, testConfig(['.', 'linked'])), ScopeError);
    } finally {
      rmSync(outside, { recursive: true, force: true });
    }
  });
});

test('an internal symlink target is withheld under the conservative policy', async () => {
  await withFixture((root) => {
    mkdirSync(join(root, 'real'));
    symlinkSync(join(root, 'real'), join(root, 'alias'), 'dir');
    const scope = establishScope(root, testConfig(['alias']));
    assert.equal(scope.targets[0]?.disposition, 'symlink-withheld');
    assert.equal(scope.admitted.length, 0);
  });
});

test('a target beneath a symlinked directory is withheld', async () => {
  await withFixture((root) => {
    mkdirSync(join(root, 'real'));
    writeFileSync(join(root, 'real', 'a.ts'), '');
    symlinkSync(join(root, 'real'), join(root, 'alias'), 'dir');
    const scope = establishScope(root, testConfig(['alias/a.ts', 'alias']));
    assert.ok(scope.targets.every((t) => t.disposition === 'symlink-withheld'));
    assert.equal(scope.admitted.length, 0);
  });
});

test('an excluded lexical path is not silently admitted through canonicalization', async () => {
  await withFixture((root) => {
    mkdirSync(join(root, 'real'));
    symlinkSync(join(root, 'real'), join(root, 'alias'), 'dir');
    // The canonical destination (`real`) is non-excluded; the requested
    // lexical path (`alias`) is. Neither may be admitted.
    const scope = establishScope(root, testConfig(['alias'], ['alias']));
    assert.equal(scope.targets[0]?.disposition, 'symlink-withheld');
    assert.equal(scope.admitted.length, 0);
    assert.ok(!scope.admitted.some((t) => t.relativeIdentity === 'real'));
  });
});

test('a root established through a symbolic link remains supported', async () => {
  await withFixture(async (root) => {
    const realRoot = mkdtempSync(join(tmpdir(), 'm1-realroot-'));
    try {
      mkdirSync(join(realRoot, 'src'));
      writeFileSync(join(realRoot, 'src', 'a.ts'), '');
      const linkedRoot = join(root, 'root-link');
      symlinkSync(realRoot, linkedRoot, 'dir');
      const scope = establishScope(linkedRoot, testConfig(['src']));
      assert.equal(scope.targets[0]?.disposition, 'admitted');
      assert.equal(scope.admitted[0]?.relativeIdentity, 'src');
      assert.equal(scope.root.canonical, realRoot);
    } finally {
      rmSync(realRoot, { recursive: true, force: true });
    }
  });
});

test('missing targets are accounted for without hiding successful admissions', async () => {
  await withFixture((root) => {
    mkdirSync(join(root, 'src'));
    const scope = establishScope(root, testConfig(['src', 'ghost']));
    const dispositions = Object.fromEntries(
      scope.targets.map((t) => [t.requested, t.disposition]),
    );
    assert.equal(dispositions['src'], 'admitted');
    assert.equal(dispositions['ghost'], 'missing');
    assert.deepEqual(scope.admitted.map((t) => t.relativeIdentity), ['src']);
  });
});

test('a symbolic-link cycle target is accounted for as a cycle', async () => {
  await withFixture((root) => {
    symlinkSync(join(root, 'b'), join(root, 'a'));
    symlinkSync(join(root, 'a'), join(root, 'b'));
    const scope = establishScope(root, testConfig(['a']));
    assert.equal(scope.targets[0]?.disposition, 'cycle');
    assert.equal(scope.admitted.length, 0);
  });
});

test('a dangling symbolic-link target is accounted for as dangling', async () => {
  await withFixture((root) => {
    symlinkSync(join(root, 'ghost-target'), join(root, 'dangling-link'));
    const scope = establishScope(root, testConfig(['dangling-link']));
    assert.equal(scope.targets[0]?.disposition, 'dangling');
    assert.equal(scope.admitted.length, 0);
  });
});

test('overlapping parent and child targets admit only the parent', async () => {
  await withFixture((root) => {
    mkdirSync(join(root, 'src', 'util'), { recursive: true });
    const scope = establishScope(root, testConfig(['src', 'src/util']));
    assert.deepEqual(scope.admitted.map((t) => t.relativeIdentity), ['src']);
  });
});

test('duplicate and file-under-directory requests produce no duplicate entries', async () => {
  await withFixture((root) => {
    mkdirSync(join(root, 'src'));
    writeFileSync(join(root, 'src', 'a.ts'), '');
    const scope = establishScope(root, testConfig(['src', 'src', 'src/a.ts', './src']));
    assert.deepEqual(scope.admitted.map((t) => t.relativeIdentity), ['src']);
  });
});

test('admission is deterministic across repeated calls', async () => {
  await withFixture((root) => {
    mkdirSync(join(root, 'b'));
    mkdirSync(join(root, 'a'));
    const first = establishScope(root, testConfig(['.', 'b', 'a']));
    const second = establishScope(root, testConfig(['.', 'b', 'a']));
    assert.deepEqual(
      first.admitted.map((t) => t.relativeIdentity),
      second.admitted.map((t) => t.relativeIdentity),
    );
  });
});

test('scope reduction is order-independent across permutations', async () => {
  await withFixture((root) => {
    mkdirSync(join(root, 'src', 'util'), { recursive: true });
    mkdirSync(join(root, 'lib'));
    writeFileSync(join(root, 'src', 'a.ts'), '');
    const admittedFor = (targets: string[]): string[] =>
      establishScope(root, testConfig(targets)).admitted.map((t) => t.relativeIdentity);
    const equivalentPairs: [string[], string[]][] = [
      [['.', 'src'], ['src', '.']],
      [['src', 'src/util', 'lib'], ['lib', 'src/util', 'src']],
      [['src/a.ts', 'src', 'lib'], ['lib', 'src', 'src/a.ts']],
      [['src', 'src', 'src/util', 'src/a.ts'], ['src/a.ts', 'src/util', 'src', 'src']],
    ];
    for (const [first, second] of equivalentPairs) {
      assert.deepEqual(admittedFor(first), admittedFor(second));
    }
    // The file-under-directory pair admits only the containing directory.
    assert.deepEqual(admittedFor(['src/a.ts', 'src', 'lib']), ['lib', 'src']);
  });
});

test('a root that cannot be established is a fatal error', () => {
  const missing = join(tmpdir(), 'does-not-exist-m1-root');
  assert.throws(() => establishScope(missing, testConfig(['.'])), ScopeError);
});

test('a file is rejected as the application root', async () => {
  await withFixture((root) => {
    const file = join(root, 'root.txt');
    writeFileSync(file, '');
    assert.throws(() => establishScope(file, testConfig(['.'])), ScopeError);
  });
});
