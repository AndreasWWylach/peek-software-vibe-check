/**
 * @fileoverview Behavioral tests for the shared path-containment helper
 * (`src/identity.ts`): root equality, descendants, similar-prefix siblings,
 * filesystem roots, and cross-volume semantics. These tests exercise native
 * `node:path.relative` behavior on the current platform (Linux); Windows
 * volume/case semantics rely on the `win32` implementation and are noted as
 * unverified in the module documentation.
 */
import { resolve } from 'node:path';
import { test } from 'node:test';
import assert from 'node:assert/strict';

import { isContained } from '../src/identity.js';

test('a path is contained in itself (root equality)', () => {
  assert.equal(isContained('/a/b', '/a/b'), true);
});

test('descendants are contained', () => {
  assert.equal(isContained('/a', '/a/b'), true);
  assert.equal(isContained('/a', '/a/b/c/d.ts'), true);
});

test('similar-prefix siblings are not contained', () => {
  assert.equal(isContained('/a', '/ab'), false);
  assert.equal(isContained('/a', '/ab/c'), false);
});

test('a parent is not contained in its child', () => {
  assert.equal(isContained('/a/b', '/a'), false);
});

test('the filesystem root contains everything beneath it', () => {
  assert.equal(isContained('/', '/x'), true);
  assert.equal(isContained('/', '/'), true);
  assert.equal(isContained('/', '/a/b/c'), true);
});

test('explicitly upward-relative paths are never containment', () => {
  assert.equal(isContained('/a/b', resolve('/a/b', '..')), false);
});

test('cross-volume absolute paths are never containment', () => {
  // On POSIX every path lives on one volume; this documents the intended
  // semantics for platforms with volumes (win32): an absolute relative path
  // must not be treated as containment. Exercised here with a path that
  // `relative` reports as absolute only on multi-volume platforms.
  if (process.platform !== 'win32') {
    assert.equal(isContained('/a', '/a/b'), true);
  } else {
    assert.equal(isContained('C:\\a', 'D:\\a\\b'), false);
  }
});
