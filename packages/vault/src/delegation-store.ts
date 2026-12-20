/**
 * Durable delegation ledger service over a minimal transaction port.
 *
 * Issue, approve/deny, admit, finish and release each run in one transaction.
 * A failed transaction leaves no debit; concurrent admissions serialize so a
 * single-use lease has at most one admission. The memory fixture clones state
 * per transaction and can snapshot/reopen to exercise restart visibility.
 */

import { createTelemetry } from "@chester-hill-solutions/telemetry";

import {
  admitDelegationLease,
  approveDelegation,
  cancelDelegation,
  checkDelegationCurrent,
  createDelegationRequest,
  denyDelegation,
  effectiveLeaseState,
  expireDelegationRequest,
  finishDelegationAttempt,
  releaseDelegationLease,
  sameDelegationBinding,
  type DelegationAttempt,
  type DelegationBinding,
  type DelegationCurrent,
  type DelegationLease,
  type DelegationRefusal,
  type DelegationRequest,
  type DelegationResult,
} from "./delegation.js";

const telemetry = createTelemetry("@chester-hill-solutions/vault");

export interface DelegationStoreView {
  getRequest(id: string): DelegationRequest | undefined;
  getLease(id: string): DelegationLease | undefined;
  getAttempt(id: string): DelegationAttempt | undefined;
  findAttemptByOperationId(operationId: string): DelegationAttempt | undefined;
  listRequests(): readonly DelegationRequest[];
  listLeases(): readonly DelegationLease[];
  listAttempts(requestId?: string): readonly DelegationAttempt[];
}

/**
 * Host-supplied current authority, revision and expiry check. A port that can
 * read the host's current state inside its transaction exposes this on the
 * transaction view so approval and admission use the fresh value.
 */
export type DelegationCurrentCheck = (
  binding: DelegationBinding,
) => DelegationCurrent | null | Promise<DelegationCurrent | null>;

export interface DelegationStoreTransaction extends DelegationStoreView {
  putRequest(request: DelegationRequest): void;
  putLease(lease: DelegationLease): void;
  putAttempt(attempt: DelegationAttempt): void;
  /**
   * Optional in-transaction current-state reader. When present, approval and
   * admission require both this result and the caller's snapshot to match.
   */
  recheckCurrent?: DelegationCurrentCheck;
}

export interface DelegationStorePort {
  transaction<T>(work: (txn: DelegationStoreTransaction) => T | Promise<T>): Promise<T>;
  read<T>(work: (view: DelegationStoreView) => T | Promise<T>): Promise<T>;
}

export interface IssueDelegationInput {
  id: string;
  binding: DelegationBinding;
  now: number;
  pendingTtlMs?: number;
}

export interface DecideDelegationInput {
  requestId: string;
  approverId: string;
  decision: "approve" | "deny";
  leaseId?: string;
  now: number;
  current: DelegationCurrent;
  leaseTtlMs?: number;
}

export interface AdmitDelegationInput {
  requestId: string;
  operationId: string;
  attemptId: string;
  now: number;
  current: DelegationCurrent;
}

export interface FinishDelegationInput {
  requestId: string;
  attemptId: string;
  state: "succeeded" | "refused" | "uncertain";
  now: number;
  reason?: string;
}

export type AdmissionOutcome =
  | { readonly ok: true; readonly kind: "admitted"; readonly lease: DelegationLease; readonly attempt: DelegationAttempt }
  | { readonly ok: true; readonly kind: "replay"; readonly lease?: DelegationLease; readonly attempt: DelegationAttempt }
  | { readonly ok: false; readonly reason: DelegationRefusal };

export interface DelegationStatus {
  readonly request: DelegationRequest;
  readonly lease?: DelegationLease;
  readonly attempts: readonly DelegationAttempt[];
  /** Admitted attempts without a terminal outcome; visible for reconciliation. */
  readonly unresolved: readonly DelegationAttempt[];
}

export interface DelegationLedger {
  issue(input: IssueDelegationInput): Promise<DelegationResult<DelegationRequest>>;
  decide(input: DecideDelegationInput): Promise<DelegationResult<{ request: DelegationRequest; lease?: DelegationLease }>>;
  cancel(input: { requestId: string; now: number }): Promise<DelegationResult<DelegationRequest>>;
  release(input: { leaseId: string; now: number }): Promise<DelegationResult<DelegationLease>>;
  admit(input: AdmitDelegationInput): Promise<AdmissionOutcome>;
  finish(input: FinishDelegationInput): Promise<DelegationResult<DelegationAttempt>>;
  status(requestId: string, now: number): Promise<DelegationStatus | undefined>;
  history(now: number): Promise<DelegationStatus[]>;
}

async function checkedCurrent(
  txn: DelegationStoreTransaction,
  binding: DelegationBinding,
  { current, now }: DecideDelegationInput | AdmitDelegationInput,
): Promise<DelegationResult<DelegationCurrent>> {
  const mismatch = checkDelegationCurrent(binding, current, now);
  if (mismatch !== null) return { ok: false, reason: mismatch };
  if (!txn.recheckCurrent) return { ok: true, value: current };
  const fresh = await txn.recheckCurrent(binding);
  if (!fresh) return { ok: false, reason: "stale" };
  const refusal = checkDelegationCurrent(binding, fresh, now);
  if (refusal !== null) return { ok: false, reason: refusal };

  // Neither source of authority may extend the other's lifetime.
  return {
    ok: true,
    value: {
      ...current,
      identity: {
        ...current.identity,
        authorityExpiresAt: Math.min(current.identity.authorityExpiresAt, fresh.identity.authorityExpiresAt),
      },
      credentialExpiresAt: current.credentialExpiresAt == null ? fresh.credentialExpiresAt ?? null
        : Math.min(current.credentialExpiresAt, fresh.credentialExpiresAt ?? current.credentialExpiresAt),
    },
  };
}

function effectiveRequest(request: DelegationRequest, now: number): DelegationRequest {
  if (request.state === "pending" && now >= request.expiresAt) {
    return Object.freeze({ ...request, state: "expired" as const, closedAt: request.expiresAt });
  }
  return request;
}

function effectiveLease(lease: DelegationLease, now: number): DelegationLease {
  if (effectiveLeaseState(lease, now) === "expired" && lease.state === "active") {
    return Object.freeze({ ...lease, state: "expired" as const });
  }
  return lease;
}

function statusFrom(view: DelegationStoreView, requestId: string, now: number): DelegationStatus | undefined {
  const raw = view.getRequest(requestId);
  if (!raw) return undefined;
  const request = effectiveRequest(raw, now);
  const rawLease = request.leaseId ? view.getLease(request.leaseId) : undefined;
  const lease = rawLease ? effectiveLease(rawLease, now) : undefined;
  const attempts = view.listAttempts(request.id).map((attempt) => Object.freeze({ ...attempt }));
  const unresolved = attempts.filter((attempt) => attempt.state === "admitted");
  return Object.freeze({
    request,
    ...(lease ? { lease } : {}),
    attempts: Object.freeze(attempts),
    unresolved: Object.freeze(unresolved),
  });
}

export function createDelegationLedger(port: DelegationStorePort): DelegationLedger {
  return {
    issue(input) {
      return telemetry.withSpan("vault.delegation.issue", async () => port.transaction((txn) => {
        if (txn.getRequest(input.id)) return { ok: false, reason: "duplicate_request" } as const;
        const request = createDelegationRequest(input);
        txn.putRequest(request);
        return { ok: true, value: request } as const;
      }));
    },

    decide(input) {
      return telemetry.withSpan("vault.delegation.decide", async () => {
        if (input.decision !== "approve" && input.decision !== "deny") {
          throw new TypeError("Invalid delegation decision.");
        }
        if (input.decision === "approve" && typeof input.leaseId !== "string") {
          throw new TypeError("Approving requires a lease id.");
        }
        return port.transaction(async (txn) => {
          const stored = txn.getRequest(input.requestId);
          if (!stored) return { ok: false, reason: "not_found" } as const;
          if (stored.state === "pending" && input.now >= stored.expiresAt) {
            txn.putRequest(expireDelegationRequest(stored, input.now));
            return { ok: false, reason: "expired" } as const;
          }
          if (input.decision === "deny") {
            const denied = denyDelegation({ request: stored, approverId: input.approverId, now: input.now });
            if (!denied.ok) return denied;
            txn.putRequest(denied.value.request);
            return { ok: true, value: { request: denied.value.request } } as const;
          }
          const checked = await checkedCurrent(txn, stored.binding, input);
          if (!checked.ok) return checked;
          const approved = approveDelegation({
            request: stored,
            approverId: input.approverId,
            leaseId: input.leaseId!,
            now: input.now,
            current: checked.value,
            ...(input.leaseTtlMs === undefined ? {} : { leaseTtlMs: input.leaseTtlMs }),
          });
          if (!approved.ok) return approved;
          txn.putRequest(approved.value.request);
          txn.putLease(approved.value.lease);
          return { ok: true, value: approved.value } as const;
        });
      });
    },

    cancel(input) {
      return telemetry.withSpan("vault.delegation.cancel", async () => port.transaction((txn) => {
        const stored = txn.getRequest(input.requestId);
        if (!stored) return { ok: false, reason: "not_found" } as const;
        if (stored.state === "pending" && input.now >= stored.expiresAt) {
          txn.putRequest(expireDelegationRequest(stored, input.now));
          return { ok: false, reason: "expired" } as const;
        }
        const cancelled = cancelDelegation({ request: stored, now: input.now });
        if (!cancelled.ok) return cancelled;
        txn.putRequest(cancelled.value.request);
        return { ok: true, value: cancelled.value.request } as const;
      }));
    },

    release(input) {
      return telemetry.withSpan("vault.delegation.release", async () => port.transaction((txn) => {
        const lease = txn.getLease(input.leaseId);
        if (!lease) return { ok: false, reason: "not_found" } as const;
        const released = releaseDelegationLease({ lease, now: input.now });
        if (!released.ok) return released;
        txn.putLease(released.value.lease);
        return { ok: true, value: released.value.lease } as const;
      }));
    },

    admit(input) {
      return telemetry.withSpan("vault.delegation.admit", async () => port.transaction(async (txn): Promise<AdmissionOutcome> => {
        const request = txn.getRequest(input.requestId);
        if (!request) return { ok: false, reason: "not_found" };
        const existing = txn.findAttemptByOperationId(input.operationId);
        if (existing) {
          if (
            existing.requestId !== request.id ||
            !sameDelegationBinding(existing.binding, request.binding)
          ) {
            return { ok: false, reason: "duplicate_operation" };
          }
          const checked = await checkedCurrent(txn, request.binding, input);
          if (!checked.ok) return checked;
          const lease = txn.getLease(existing.leaseId);
          return {
            ok: true,
            kind: "replay",
            attempt: existing,
            ...(lease ? { lease: effectiveLease(lease, input.now) } : {}),
          };
        }
        if (txn.getAttempt(input.attemptId)) return { ok: false, reason: "duplicate_operation" };
        const lease = request.leaseId ? txn.getLease(request.leaseId) : undefined;
        if (!lease) {
          if (request.state === "pending" && input.now >= request.expiresAt) {
            txn.putRequest(expireDelegationRequest(request, input.now));
            return { ok: false, reason: "expired" };
          }
          return {
            ok: false,
            reason: request.state === "pending" ? "not_approved" :
              request.state === "expired" ? "expired" : "lease_inactive",
          };
        }
        const checked = await checkedCurrent(txn, request.binding, input);
        if (!checked.ok) return checked;
        const admitted = admitDelegationLease({
          request,
          lease,
          attemptId: input.attemptId,
          operationId: input.operationId,
          now: input.now,
          current: checked.value,
        });
        if (!admitted.ok) return admitted;
        txn.putLease(admitted.value.lease);
        txn.putAttempt(admitted.value.attempt);
        return { ok: true, kind: "admitted", lease: admitted.value.lease, attempt: admitted.value.attempt };
      }));
    },

    finish(input) {
      return telemetry.withSpan("vault.delegation.finish", async () => port.transaction((txn) => {
        const attempt = txn.getAttempt(input.attemptId);
        if (!attempt || attempt.requestId !== input.requestId) {
          return { ok: false, reason: "not_found" } as const;
        }
        const finished = finishDelegationAttempt({
          attempt,
          state: input.state,
          at: input.now,
          ...(input.reason === undefined ? {} : { reason: input.reason }),
        });
        if (!finished.ok) return finished;
        txn.putAttempt(finished.value.attempt);
        return { ok: true, value: finished.value.attempt } as const;
      }));
    },

    status(requestId, now) {
      return telemetry.withSpan("vault.delegation.status", async () =>
        port.read((view) => statusFrom(view, requestId, now)));
    },

    history(now) {
      return telemetry.withSpan("vault.delegation.history", async () =>
        port.read((view) =>
          view.listRequests()
            .map((request) => statusFrom(view, request.id, now)!)
            .sort((left, right) =>
              left.request.createdAt - right.request.createdAt ||
              left.request.id.localeCompare(right.request.id))));
    },
  };
}

export interface DelegationSnapshot {
  readonly requests: DelegationRequest[];
  readonly leases: DelegationLease[];
  readonly attempts: DelegationAttempt[];
}

export interface MemoryDelegationStore extends DelegationStorePort {
  snapshot(): DelegationSnapshot;
  /** Open a fresh store from the same persisted records, as after a restart. */
  reopen(): MemoryDelegationStore;
}

interface MemoryState {
  requests: Map<string, DelegationRequest>;
  leases: Map<string, DelegationLease>;
  attempts: Map<string, DelegationAttempt>;
}

function clone<T>(value: T): T {
  return structuredClone(value);
}

function cloneState(state: MemoryState): MemoryState {
  return {
    requests: new Map([...state.requests].map(([key, value]) => [key, clone(value)])),
    leases: new Map([...state.leases].map(([key, value]) => [key, clone(value)])),
    attempts: new Map([...state.attempts].map(([key, value]) => [key, clone(value)])),
  };
}

function viewOf(state: MemoryState): DelegationStoreView {
  return {
    getRequest: (id) => state.requests.get(id),
    getLease: (id) => state.leases.get(id),
    getAttempt: (id) => state.attempts.get(id),
    findAttemptByOperationId: (operationId) =>
      [...state.attempts.values()].find((attempt) => attempt.operationId === operationId),
    listRequests: () => [...state.requests.values()],
    listLeases: () => [...state.leases.values()],
    listAttempts: (requestId) =>
      [...state.attempts.values()].filter((attempt) => requestId === undefined || attempt.requestId === requestId),
  };
}

function transactionViewOf(state: MemoryState): DelegationStoreTransaction {
  return {
    ...viewOf(state),
    putRequest: (request) => { state.requests.set(request.id, clone(request)); },
    putLease: (lease) => { state.leases.set(lease.id, clone(lease)); },
    putAttempt: (attempt) => { state.attempts.set(attempt.id, clone(attempt)); },
  };
}

function stateFromSnapshot(snapshot?: DelegationSnapshot): MemoryState {
  const state: MemoryState = { requests: new Map(), leases: new Map(), attempts: new Map() };
  if (!snapshot) return state;
  for (const request of snapshot.requests) state.requests.set(request.id, clone(request));
  for (const lease of snapshot.leases) state.leases.set(lease.id, clone(lease));
  for (const attempt of snapshot.attempts) state.attempts.set(attempt.id, clone(attempt));
  return state;
}

/**
 * Deterministic in-memory fixture with serialized transactions and snapshot
 * isolation. A transaction that throws commits nothing.
 */
export function createMemoryDelegationStore(snapshot?: DelegationSnapshot): MemoryDelegationStore {
  let records = stateFromSnapshot(snapshot);
  let tail: Promise<unknown> = Promise.resolve();

  const store: MemoryDelegationStore = {
    transaction<T>(work: (txn: DelegationStoreTransaction) => T | Promise<T>): Promise<T> {
      return telemetry.withSpan("vault.delegation.memory_transaction", async () => {
        const run = tail.then(async () => {
          const draft = cloneState(records);
          const result = await work(transactionViewOf(draft));
          records = draft;
          return result;
        });
        tail = run.then(() => undefined, () => undefined);
        return run;
      });
    },

    read<T>(work: (view: DelegationStoreView) => T | Promise<T>): Promise<T> {
      return telemetry.withSpan("vault.delegation.memory_read", async () => {
        await tail;
        return work(viewOf(cloneState(records)));
      });
    },

    snapshot(): DelegationSnapshot {
      return {
        requests: [...records.requests.values()].map(clone),
        leases: [...records.leases.values()].map(clone),
        attempts: [...records.attempts.values()].map(clone),
      };
    },

    reopen(): MemoryDelegationStore {
      return createMemoryDelegationStore(store.snapshot());
    },
  };
  return store;
}
