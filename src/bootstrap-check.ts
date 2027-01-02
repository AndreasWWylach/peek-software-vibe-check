/**
 * @fileoverview Temporary M0.5 verification specimen. It exists only to
 * demonstrate that strict TypeScript compilation, native ESM module loading,
 * compiled-code execution under Node.js, and native `node:test` assertions
 * work in this development environment. It is bootstrap material, not scanner
 * functionality or an architectural commitment, and will be removed with the
 * first M1 implementation slice.
 */
import { pathToFileURL } from 'node:url';

/** The default name used when the caller provides none. */
const DEFAULT_NAME = 'engineer';

/** The default salutation used when the caller provides none. */
const DEFAULT_SALUTATION = 'Hello';

/**
 * Options accepted by {@link formatGreeting}. Every field is optional, so
 * callers may rely entirely on defaults.
 */
export interface GreetingOptions {
  /** The name to greet; defaults to {@link DEFAULT_NAME}. */
  readonly name?: string;
  /** The opening word; defaults to {@link DEFAULT_SALUTATION}. */
  readonly salutation?: string;
}

/**
 * Formats a single-line greeting from the given options, applying defaults
 * for any omitted field.
 *
 * @param options - Greeting configuration; all fields optional.
 * @returns The rendered greeting, e.g. `"Hello, engineer"`.
 */
export function formatGreeting(options: GreetingOptions = {}): string {
  const name = options.name ?? DEFAULT_NAME;
  const salutation = options.salutation ?? DEFAULT_SALUTATION;
  return `${salutation}, ${name}`;
}

/**
 * Returns the first entry of a word list, or the empty string when the list
 * is empty. The indexed access relies on `noUncheckedIndexedAccess`: the
 * result type is `string | undefined` and is narrowed explicitly.
 *
 * @param words - The list to inspect.
 * @returns The first word, or `""` for an empty list.
 */
export function firstWord(words: readonly string[]): string {
  return words[0] ?? '';
}

const invokedAsMain =
  process.argv[1] !== undefined &&
  import.meta.url === pathToFileURL(process.argv[1]).href;

if (invokedAsMain) {
  // Compiled-execution demonstration: prints one line when run directly.
  console.log(formatGreeting({ name: 'bootstrap' }));
}
