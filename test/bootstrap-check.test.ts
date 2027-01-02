/**
 * @fileoverview Native `node:test` assertions for the temporary M0.5
 * verification specimen. The imports resolve to the compiled JavaScript in
 * `dist/` at runtime, so these tests exercise real assertions against the
 * compiled implementation rather than the TypeScript sources.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';

import { firstWord, formatGreeting } from '../src/bootstrap-check.js';

test('formatGreeting applies the default name and salutation', () => {
  assert.equal(formatGreeting({}), 'Hello, engineer');
});

test('formatGreeting honors provided options', () => {
  assert.equal(
    formatGreeting({ name: 'reviewer', salutation: 'Hi' }),
    'Hi, reviewer',
  );
});

test('firstWord returns the empty string for an empty list', () => {
  assert.equal(firstWord([]), '');
});

test('firstWord returns the first entry of a non-empty list', () => {
  assert.equal(firstWord(['alpha', 'beta']), 'alpha');
});
