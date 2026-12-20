/**
 * Transactional key/value adapter for the durable delegation ledger.
 *
 * The delegation ledger already reduces every operation to one transaction
 * over requests, leases and attempts. This adapter stores those records under
 * scope-framed JSON tuple keys in a key/value backend that provides an atomic
 * transaction() method, matching Durable Object storage and local SQLite
 * fixtures. A backend without transaction() is refused: there is no
 * non-transactional fallback because admission must debit and record
 * atomically.
 *
 * Transactions preload the records in one scope, run the synchronous ledger
 * view, then write only dirty records through the backend transaction. A
 * failed work callback or write rolls the whole transaction back. The host may
 * supply recheckCurrent(binding, txn) so approval and admission check the
 * current credential and policy revision inside that same transaction.
 */

import { createTelemetry } from "@chester-hill-solutions/telemetry";

import type {
  DelegationAttempt,
  DelegationBinding,
  DelegationCurrent,
  DelegationLease,
  DelegationRequest,
} from "./delegation.js";
import type {
  DelegationStorePort,
  DelegationStoreTransaction,
  DelegationStoreView,
} from "./delegation-store.js";
import type { VaultKeyValueStorage } from "./key-value-store.js";

const telemetry = createTelemetry("@chester-hill-solutions/vault");

const DEFAULT_PREFIX = "delegation:";

/** Key/value storage that must provide an atomic transaction unit. */
export interface DelegationKeyValueStorage extends VaultKeyValueStorage {
  transaction<T>(closure: (txn: VaultKeyValueStorage) => Promise<T>): Promise<T>;
}

/**
 * Host current-state reader executed inside the admission/approval
 * transaction. Return null when current authority or the credential revision
 * cannot be confirmed; the ledger refuses the operation as stale.
 */
export type DelegationCurrentReader = (
  binding: DelegationBinding,
  txn: VaultKeyValueStorage,
) => DelegationCurrent | null | Promise<DelegationCurrent | null>;

export interface DelegationKeyValueStoreOptions {
  /** Verified workspace/agent scope included in every storage key. */
  scope: string;
  /** Optional key namespace prefix; defaults to "delegation:". */
  prefix?: string;
  /** Optional in-transaction current revision/policy check. */
  recheckCurrent?: DelegationCurrentReader;
}

type RecordKind = "request" | "lease" | "attempt";

interface LoadedRecords {
  requests: Map<string, DelegationRequest>;
  leases: Map<string, DelegationLease>;
  attempts: Map<string, DelegationAttempt>;
}

interface DirtyRecords {
  requests: Set<string>;
  leases: Set<string>;
  attempts: Set<string>;
}

function scopedKey(prefix: string, scope: string, kind: RecordKind, id: string): string {
  return JSON.stringify([prefix, scope, kind, id]);
}

function kindPrefix(prefix: string, scope: string, kind: RecordKind): string {
  return `${JSON.stringify([prefix, scope, kind]).slice(0, -1)},`;
}

function listedRecordId(key: string): string | null {
  try {
    const tuple: unknown = JSON.parse(key);
    if (Array.isArray(tuple) && typeof tuple[3] === "string") return tuple[3];
  } catch {
    // Not one of this adapter's keys.
  }
  return null;
}

async function loadKind<T extends { id: string }>(
  storage: VaultKeyValueStorage,
  prefix: string,
  scope: string,
  kind: RecordKind,
): Promise<Map<string, T>> {
  const entries = await storage.list<T>({ prefix: kindPrefix(prefix, scope, kind) });
  const records = new Map<string, T>();
  for (const [key, value] of entries) {
    const id = listedRecordId(key);
    if (
      id === null ||
      typeof value !== "object" ||
      value === null ||
      (value as { id?: unknown }).id !== id
    ) {
      throw new TypeError("Malformed delegation ledger record.");
    }
    records.set(id, value);
  }
  return records;
}

async function loadScopedRecords(
  storage: VaultKeyValueStorage,
  prefix: string,
  scope: string,
): Promise<LoadedRecords> {
  const [requests, leases, attempts] = await Promise.all([
    loadKind<DelegationRequest>(storage, prefix, scope, "request"),
    loadKind<DelegationLease>(storage, prefix, scope, "lease"),
    loadKind<DelegationAttempt>(storage, prefix, scope, "attempt"),
  ]);
  return { requests, leases, attempts };
}

function createView(loaded: LoadedRecords): DelegationStoreView {
  return {
    getRequest: (id) => loaded.requests.get(id),
    getLease: (id) => loaded.leases.get(id),
    getAttempt: (id) => loaded.attempts.get(id),
    findAttemptByOperationId: (operationId) => {
      for (const attempt of loaded.attempts.values()) {
        if (attempt.operationId === operationId) return attempt;
      }
      return undefined;
    },
    listRequests: () => [...loaded.requests.values()],
    listLeases: () => [...loaded.leases.values()],
    listAttempts: (requestId) =>
      [...loaded.attempts.values()].filter(
        (attempt) => requestId === undefined || attempt.requestId === requestId,
      ),
  };
}

function createTransactionView(
  loaded: LoadedRecords,
  recheckCurrent?: (binding: DelegationBinding) => DelegationCurrent | null | Promise<DelegationCurrent | null>,
): { view: DelegationStoreTransaction; dirty: DirtyRecords } {
  const dirty: DirtyRecords = {
    requests: new Set(),
    leases: new Set(),
    attempts: new Set(),
  };
  const view: DelegationStoreTransaction = {
    ...createView(loaded),
    putRequest: (request) => {
      loaded.requests.set(request.id, request);
      dirty.requests.add(request.id);
    },
    putLease: (lease) => {
      loaded.leases.set(lease.id, lease);
      dirty.leases.add(lease.id);
    },
    putAttempt: (attempt) => {
      loaded.attempts.set(attempt.id, attempt);
      dirty.attempts.add(attempt.id);
    },
    ...(recheckCurrent === undefined ? {} : { recheckCurrent }),
  };
  return { view, dirty };
}

async function flushRecords(
  txn: VaultKeyValueStorage,
  prefix: string,
  scope: string,
  loaded: LoadedRecords,
  dirty: DirtyRecords,
): Promise<void> {
  for (const id of dirty.requests) {
    const record = loaded.requests.get(id);
    if (record) await txn.put(scopedKey(prefix, scope, "request", id), record);
  }
  for (const id of dirty.leases) {
    const record = loaded.leases.get(id);
    if (record) await txn.put(scopedKey(prefix, scope, "lease", id), record);
  }
  for (const id of dirty.attempts) {
    const record = loaded.attempts.get(id);
    if (record) await txn.put(scopedKey(prefix, scope, "attempt", id), record);
  }
}

function requireText(value: unknown, name: string): string {
  if (typeof value !== "string" || value.length === 0 || value.length > 256 || /[\x00-\x1f\x7f]/u.test(value)) {
    throw new TypeError(`Delegation store ${name} must be a non-empty string without control characters.`);
  }
  return value;
}

/**
 * Build a durable delegation ledger port over atomic key/value storage.
 * Every ledger call becomes one storage transaction; reads use a transaction
 * snapshot as well. Storage keys are JSON tuples
 * ["prefix", scope, "request"|"lease"|"attempt", id], so punctuation in a
 * scope or id cannot cross a namespace boundary.
 */
export function createKeyValueDelegationStore(
  storage: DelegationKeyValueStorage,
  options: DelegationKeyValueStoreOptions,
): DelegationStorePort {
  if (
    typeof storage !== "object" ||
    storage === null ||
    typeof storage.transaction !== "function"
  ) {
    throw new TypeError("Delegation storage must provide an atomic transaction() method.");
  }
  if (typeof options !== "object" || options === null) {
    throw new TypeError("Delegation store options must be an object.");
  }
  const scope = requireText(options.scope, "scope");
  const prefix = options.prefix === undefined ? DEFAULT_PREFIX : requireText(options.prefix, "prefix");
  if (options.recheckCurrent !== undefined && typeof options.recheckCurrent !== "function") {
    throw new TypeError("Delegation store recheckCurrent must be a function.");
  }
  const hostCurrent = options.recheckCurrent;

  return {
    transaction(work) {
      return telemetry.withSpan("vault.delegation.kv_transaction", async () =>
        storage.transaction(async (txn) => {
          const loaded = await loadScopedRecords(txn, prefix, scope);
          const staged = createTransactionView(
            loaded,
            hostCurrent === undefined ? undefined : (binding) => hostCurrent(binding, txn),
          );
          const result = await work(staged.view);
          await flushRecords(txn, prefix, scope, loaded, staged.dirty);
          return result;
        }));
    },

    read(work) {
      return telemetry.withSpan("vault.delegation.kv_read", async () =>
        storage.transaction(async (txn) => {
          const loaded = await loadScopedRecords(txn, prefix, scope);
          return work(createView(loaded));
        }));
    },
  };
}
