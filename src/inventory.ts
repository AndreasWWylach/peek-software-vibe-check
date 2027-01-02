/**
 * @fileoverview Authoritative application inventory: the single composed
 * result of configuration parsing, scope admission, and discovery that all
 * downstream analysis consumes.
 *
 * The inventory is the one authoritative interpretation of application scope.
 * M1.3 consumes it without repeating discovery or independently determining
 * scope:
 * - `root.canonical` — the root for lexical containment checks.
 * - `admittedScope[].canonicalPath` — native absolute paths eligible for
 *   analyzer submission (submission strategy, file batching, and
 *   container-to-host mapping are M1.3 concerns; the inventory never assumes
 *   them).
 * - `discoveredFiles[].relativeIdentity` + `absolutePath` — attribution
 *   identities and native access paths for eligibility decisions.
 * - `withheldPaths` / `discovery.summary` — truthful limitations for the
 *   coverage disclosure.
 *
 * Analyzer submission and analyzer-reported scanned files do not exist yet:
 * this module never populates later-stage facts with assumed values.
 */
import { readConfigFile, type AppConfig } from './config.js';
import {
  discoverApplication,
  type DiscoveredFile,
  type DiscoverySummary,
  type WithheldPath,
} from './discovery.js';
import {
  establishScope,
  type AdmittedTarget,
  type ApplicationRoot,
  type ScopeError,
  type TargetDisposition,
} from './scope.js';

/**
 * The authoritative inventory-level status. Downstream consumers use this
 * single determination instead of reconstructing it from target dispositions
 * and discovery facts.
 *
 * - `ready`: scope admitted, discovery complete within it (the discovered
 *   population may be empty — that is a real measurement, not failure).
 * - `partial-admission`: some requested targets failed admission, the rest
 *   were discovered completely.
 * - `partial-discovery`: discovery within the admitted scope is incomplete.
 * - `no-admissible-targets`: no requested target was admitted and nothing
 *   was withheld by the declared exclusion policy.
 * - `fully-excluded-scope`: admitted scope exists but every part of it is
 *   covered by the declared exclusion policy.
 */
export type InventoryStatus =
  | 'ready'
  | 'partial-admission'
  | 'partial-discovery'
  | 'no-admissible-targets'
  | 'fully-excluded-scope';

/**
 * The one authoritative application inventory for a scan.
 */
export interface ApplicationInventory {
  /** The established application root (lexical and canonical). */
  readonly root: ApplicationRoot;
  /** Dispositions of every requested target. */
  readonly requestedTargets: readonly TargetDisposition[];
  /** Deduplicated admitted scope. */
  readonly admittedScope: readonly AdmittedTarget[];
  /** Discovered supported source files within the admitted scope. */
  readonly discoveredFiles: readonly DiscoveredFile[];
  /** All withheld paths with reasons. */
  readonly withheldPaths: readonly WithheldPath[];
  /** Discovery completeness and aggregate counts. */
  readonly discovery: {
    readonly completeness: 'complete' | 'partial';
    readonly summary: DiscoverySummary;
  };
  /** The authoritative inventory-level status (single determination). */
  readonly status: InventoryStatus;
  /** Human-readable explanation of the status (`null` when `ready`). */
  readonly statusDetail: string | null;
  /** The validated configuration the inventory was built from. */
  readonly configuration: AppConfig;
}

/**
 * Builds the authoritative application inventory from a validated
 * configuration and an explicit application root.
 *
 * Admission failures of non-fatal kinds (missing, inaccessible, unsupported,
 * cyclic) are preserved in `requestedTargets` and disclosed; escaping targets
 * abort with a {@link ScopeError} before any traversal happens.
 *
 * @param rootPath - Explicit application root.
 * @param config - The validated M1 configuration.
 * @returns The {@link ApplicationInventory}.
 */
export function buildInventory(
  rootPath: string,
  config: AppConfig,
): ApplicationInventory {
  const scope = establishScope(rootPath, config);
  const discovery = discoverApplication(scope, config.exclude);

  const failedAdmissions = scope.targets.filter(
    (t) => t.disposition !== 'admitted',
  ).length;
  const excludedTargets = new Set([
    ...discovery.summary.fullyExcludedTargets,
    ...discovery.summary.defaultExcludedTargets,
  ]);
  const everyAdmittedTargetExcluded =
    scope.admitted.length > 0 &&
    discovery.files.length === 0 &&
    scope.admitted.every((t) => excludedTargets.has(t.relativeIdentity));

  let status: InventoryStatus;
  let statusDetail: string | null;
  if (scope.admitted.length === 0) {
    status = 'no-admissible-targets';
    statusDetail =
      'no requested target was admitted to the application scope';
  } else if (everyAdmittedTargetExcluded) {
    status = 'fully-excluded-scope';
    statusDetail =
      'every admitted target is covered by the declared exclusion policy' +
      (failedAdmissions > 0
        ? `; additionally ${failedAdmissions} requested target(s) failed admission`
        : '');
  } else if (discovery.completeness === 'partial') {
    status = 'partial-discovery';
    statusDetail =
      'discovery within the admitted scope is incomplete' +
      (failedAdmissions > 0 ? `; additionally ${failedAdmissions} target(s) failed admission` : '');
  } else if (failedAdmissions > 0) {
    status = 'partial-admission';
    statusDetail = `${failedAdmissions} requested target(s) failed admission`;
  } else {
    status = 'ready';
    statusDetail = null;
  }

  return {
    root: scope.root,
    requestedTargets: scope.targets,
    admittedScope: scope.admitted,
    discoveredFiles: discovery.files,
    withheldPaths: discovery.withheld,
    discovery: {
      completeness: discovery.completeness,
      summary: discovery.summary,
    },
    status,
    statusDetail,
    configuration: config,
  };
}

/**
 * Reads, validates, and builds the authoritative inventory from a
 * configuration file on disk — the single M1 entry point from raw input to
 * authoritative scope and file population.
 *
 * @param rootPath - Explicit application root.
 * @param configPath - Absolute path of the JSON configuration file.
 * @returns The {@link ApplicationInventory}.
 * @throws {Error} When the configuration is missing, malformed, invalid, or
 * a target escapes the authorized application boundary.
 */
export async function inventoryFromConfigFile(
  rootPath: string,
  configPath: string,
): Promise<ApplicationInventory> {
  const config = await readConfigFile(configPath);
  return buildInventory(rootPath, config);
}
