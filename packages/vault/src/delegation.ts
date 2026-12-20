/**
 * Pure delegation state machine for approved single-use credential operations.
 *
 * A request binds verified identity, internal credential reference/revision,
 * operation, canonical resource and policy revision immutably. The connection
 * owner approves or denies; approval issues one lease capped by every earlier
 * authority and credential expiry. Admission is the point after which a
 * revocation cannot recall a dispatch: admission debits the lease once and
 * appends an attempt. Finish records the terminal outcome without ever
 * refunding. All transitions take an injected clock and identifiers.
 */

export const PILOT_PENDING_TTL_MS = 5 * 60_000;
export const PILOT_LEASE_TTL_MS = 5 * 60_000;
export const PILOT_MAX_USES = 1;
/** Receipt and attempt retention; deduplication covers the same window. */
export const DELEGATION_RETENTION_MS = 30 * 24 * 60 * 60 * 1_000;
export const DELEGATION_DEDUPE_WINDOW_MS = DELEGATION_RETENTION_MS;

export interface DelegationIdentity {
  readonly tenantId: string;
  readonly workspaceId: string;
  readonly agentId: string;
  /** The human delegating the task. */
  readonly userId: string;
  readonly sessionId: string;
  /** Absolute Unix milliseconds from the trusted host. */
  readonly authorityExpiresAt: number;
}

export interface DelegationBinding {
  readonly identity: DelegationIdentity;
  /** Human connection owner allowed to decide this request. */
  readonly approverId: string;
  /** Trusted host issuer of the decision. */
  readonly issuer: string;
  /** Public host-registered alias, e.g. vault://connection/github. */
  readonly reference: string;
  /** Internal vault key inside the verified workspace. */
  readonly credentialRef: string;
  /** Logical credential revision; re-encryption alone does not change it. */
  readonly credentialRevision: string;
  readonly policyRevision: string;
  readonly operation: string;
  /** Canonical resource identifier, e.g. owner/repo. */
  readonly resource: string;
  readonly credentialExpiresAt?: number | null;
}

const delegationRequestStateList = ["pending", "approved", "denied", "cancelled", "expired"] as const;
export type DelegationRequestState = "pending" | "approved" | "denied" | "cancelled" | "expired";
export { delegationRequestStateList as DelegationRequestState };

export interface DelegationRequest {
  readonly id: string;
  readonly binding: DelegationBinding;
  readonly createdAt: number;
  readonly expiresAt: number;
  readonly state: DelegationRequestState;
  readonly decidedAt?: number;
  readonly decidedBy?: string;
  readonly closedAt?: number;
  readonly leaseId?: string;
}

const delegationLeaseStateList = ["active", "consumed", "revoked", "expired"] as const;
export type DelegationLeaseState = "active" | "consumed" | "revoked" | "expired";
export { delegationLeaseStateList as DelegationLeaseState };

export interface DelegationLease {
  readonly id: string;
  readonly requestId: string;
  readonly binding: DelegationBinding;
  readonly issuedAt: number;
  readonly expiresAt: number;
  readonly remainingUses: number;
  readonly state: DelegationLeaseState;
  readonly consumedAt?: number;
  readonly revokedAt?: number;
}

const delegationAttemptStateList = ["admitted", "succeeded", "refused", "uncertain"] as const;
export type DelegationAttemptState = "admitted" | "succeeded" | "refused" | "uncertain";
export { delegationAttemptStateList as DelegationAttemptState };

export interface DelegationAttempt {
  readonly id: string;
  /** Host-scoped operation ID used for deduplication. */
  readonly operationId: string;
  readonly requestId: string;
  readonly leaseId: string;
  readonly binding: DelegationBinding;
  readonly admittedAt: number;
  readonly state: DelegationAttemptState;
  readonly finishedAt?: number;
  /** Coarse safe reason code, never free text. */
  readonly reason?: string;
}

export interface DelegationCurrent {
  readonly identity: DelegationIdentity;
  readonly credentialRevision: string;
  readonly policyRevision: string;
  readonly credentialExpiresAt?: number | null;
}

export type DelegationRefusal =
  | "not_found"
  | "duplicate_request"
  | "not_pending"
  | "not_approved"
  | "expired"
  | "wrong_approver"
  | "binding_mismatch"
  | "stale"
  | "consumed"
  | "revoked"
  | "lease_inactive"
  | "already_finished"
  | "duplicate_operation";

export type DelegationResult<T> = { readonly ok: true; readonly value: T } | { readonly ok: false; readonly reason: DelegationRefusal };

const IDENTIFIER_FIELDS = [
  "issuer",
  "reference",
  "credentialRef",
  "credentialRevision",
  "policyRevision",
  "operation",
  "resource",
  "approverId",
] as const;

const DELEGATION_TRANSITIONS: Readonly<Record<string, readonly string[]>> = Object.freeze({
  pending: Object.freeze(["approved", "denied", "cancelled", "expired"]),
  approved: Object.freeze([]),
  denied: Object.freeze([]),
  cancelled: Object.freeze([]),
  expired: Object.freeze([]),
  active: Object.freeze(["consumed", "revoked", "expired"]),
  consumed: Object.freeze([]),
  revoked: Object.freeze([]),
  admitted: Object.freeze(["succeeded", "refused", "uncertain"]),
  succeeded: Object.freeze([]),
  refused: Object.freeze([]),
  uncertain: Object.freeze([]),
});

/** Legal next states for any delegation request, lease or attempt state. */
export function nextDelegationState(state: string): readonly string[] {
  return Object.hasOwn(DELEGATION_TRANSITIONS, state) ? DELEGATION_TRANSITIONS[state]! : [];
}

/** Whether a delegation state transition is part of the declared machine. */
export function allowsDelegationTransition(from: string, to: string): boolean {
  return nextDelegationState(from).includes(to);
}

function refuseDelegationTransition(from: string, to: string): never {
  throw new Error(`Invalid delegation transition: ${from} -> ${to}`);
}

/** Guard for the declared delegation state machine. */
export function guardDelegationTransition(from: string, to: string): void {
  if (!allowsDelegationTransition(from, to)) refuseDelegationTransition(from, to);
}

const SAFE_REASON = /^[a-z][a-z0-9_.-]{0,31}$/;

function identifier(value: unknown, name: string): string {
  if (typeof value !== "string" || value.length === 0 || value.length > 512 || /[\s\x00-\x1f\x7f]/u.test(value)) {
    throw new TypeError(`Invalid delegation ${name}.`);
  }
  return value;
}

function integer(value: unknown, name: string): number {
  if (!Number.isSafeInteger(value)) throw new TypeError(`Invalid delegation ${name}.`);
  return value as number;
}

function optionalExpiry(value: unknown, name: string): number | null | undefined {
  if (value === undefined || value === null) return value;
  return integer(value, name);
}

function freezeIdentity(source: DelegationIdentity): DelegationIdentity {
  if (typeof source !== "object" || source === null) throw new TypeError("Invalid delegation identity.");
  return Object.freeze({
    tenantId: identifier(source.tenantId, "tenantId"),
    workspaceId: identifier(source.workspaceId, "workspaceId"),
    agentId: identifier(source.agentId, "agentId"),
    userId: identifier(source.userId, "userId"),
    sessionId: identifier(source.sessionId, "sessionId"),
    authorityExpiresAt: integer(source.authorityExpiresAt, "authorityExpiresAt"),
  });
}

export function snapshotDelegationBinding(source: DelegationBinding): DelegationBinding {
  if (typeof source !== "object" || source === null) throw new TypeError("Invalid delegation binding.");
  const binding: Record<string, unknown> = {
    identity: freezeIdentity(source.identity),
    approverId: identifier(source.approverId, "approverId"),
  };
  for (const field of IDENTIFIER_FIELDS) {
    if (field === "approverId") continue;
    binding[field] = identifier((source as unknown as Record<string, unknown>)[field], field);
  }
  const credentialExpiresAt = optionalExpiry(source.credentialExpiresAt, "credentialExpiresAt");
  if (credentialExpiresAt !== undefined) binding.credentialExpiresAt = credentialExpiresAt;
  return Object.freeze(binding) as unknown as DelegationBinding;
}

export function sameDelegationBinding(left: DelegationBinding, right: DelegationBinding): boolean {
  const leftIdentity = left.identity;
  const rightIdentity = right.identity;
  return leftIdentity.tenantId === rightIdentity.tenantId &&
    leftIdentity.workspaceId === rightIdentity.workspaceId &&
    leftIdentity.agentId === rightIdentity.agentId &&
    leftIdentity.userId === rightIdentity.userId &&
    leftIdentity.sessionId === rightIdentity.sessionId &&
    leftIdentity.authorityExpiresAt === rightIdentity.authorityExpiresAt &&
    left.approverId === right.approverId &&
    left.issuer === right.issuer &&
    left.reference === right.reference &&
    left.credentialRef === right.credentialRef &&
    left.credentialRevision === right.credentialRevision &&
    left.policyRevision === right.policyRevision &&
    left.operation === right.operation &&
    left.resource === right.resource &&
    (left.credentialExpiresAt ?? null) === (right.credentialExpiresAt ?? null);
}

function clampTtl(value: number | undefined, fallback: number): number {
  if (value === undefined) return fallback;
  if (!Number.isFinite(value) || value <= 0) throw new TypeError("Invalid delegation lifetime.");
  return Math.min(Math.floor(value), fallback);
}

export function createDelegationRequest(input: {
  id: string;
  binding: DelegationBinding;
  now: number;
  pendingTtlMs?: number;
}): DelegationRequest {
  const id = identifier(input.id, "id");
  const now = integer(input.now, "now");
  const ttl = clampTtl(input.pendingTtlMs, PILOT_PENDING_TTL_MS);
  const binding = snapshotDelegationBinding(input.binding);
  return Object.freeze({
    id,
    binding,
    createdAt: now,
    expiresAt: Math.min(now + ttl, binding.identity.authorityExpiresAt),
    state: "pending" as const,
  });
}

export function effectiveRequestState(request: DelegationRequest, now: number): DelegationRequestState {
  return request.state === "pending" && now >= request.expiresAt ? "expired" : request.state;
}

export function expireDelegationRequest(request: DelegationRequest, now: number): DelegationRequest {
  if (effectiveRequestState(request, now) !== "expired" || request.state === "expired") return request;
  return Object.freeze({ ...request, state: "expired" as const, closedAt: request.expiresAt });
}

export function checkDelegationCurrent(
  binding: DelegationBinding,
  current: DelegationCurrent,
  now: number,
): DelegationRefusal | null {
  if (typeof current !== "object" || current === null) return "binding_mismatch";
  const identity = current.identity;
  if (!identity || typeof identity !== "object") return "binding_mismatch";
  const bound = binding.identity;
  if (
    identity.tenantId !== bound.tenantId ||
    identity.workspaceId !== bound.workspaceId ||
    identity.agentId !== bound.agentId ||
    identity.userId !== bound.userId ||
    identity.sessionId !== bound.sessionId
  ) {
    return "binding_mismatch";
  }
  if (now >= bound.authorityExpiresAt || now >= identity.authorityExpiresAt) return "expired";
  if (current.credentialRevision !== binding.credentialRevision || current.policyRevision !== binding.policyRevision) {
    return "stale";
  }
  const expiries = [binding.credentialExpiresAt, current.credentialExpiresAt]
    .filter((value): value is number => typeof value === "number");
  for (const expiry of expiries) if (now >= expiry) return "expired";
  return null;
}

export function approveDelegation(input: {
  request: DelegationRequest;
  approverId: string;
  leaseId: string;
  now: number;
  current: DelegationCurrent;
  leaseTtlMs?: number;
}): DelegationResult<{ request: DelegationRequest; lease: DelegationLease }> {
  const { request, current } = input;
  const now = integer(input.now, "now");
  const approverId = identifier(input.approverId, "approverId");
  const leaseId = identifier(input.leaseId, "leaseId");
  if (!allowsDelegationTransition(request.state, "approved")) return { ok: false, reason: "not_pending" };
  if (now >= request.expiresAt) return { ok: false, reason: "expired" };
  if (approverId !== request.binding.approverId) return { ok: false, reason: "wrong_approver" };
  const mismatch = checkDelegationCurrent(request.binding, current, now);
  if (mismatch !== null) return { ok: false, reason: mismatch };
  const ttl = clampTtl(input.leaseTtlMs, PILOT_LEASE_TTL_MS);
  const expiries = [
    now + ttl,
    request.binding.identity.authorityExpiresAt,
    current.identity.authorityExpiresAt,
    request.binding.credentialExpiresAt,
    current.credentialExpiresAt,
  ].filter((value): value is number => typeof value === "number");
  const expiresAt = Math.min(...expiries);
  if (expiresAt <= now) return { ok: false, reason: "expired" };
  const lease: DelegationLease = Object.freeze({
    id: leaseId,
    requestId: request.id,
    binding: request.binding,
    issuedAt: now,
    expiresAt,
    remainingUses: PILOT_MAX_USES,
    state: "active" as const,
  });
  const approved: DelegationRequest = Object.freeze({
    ...request,
    state: "approved" as const,
    decidedAt: now,
    decidedBy: approverId,
    leaseId,
  });
  return { ok: true, value: { request: approved, lease } };
}

export function denyDelegation(input: {
  request: DelegationRequest;
  approverId: string;
  now: number;
}): DelegationResult<{ request: DelegationRequest }> {
  const { request } = input;
  const now = integer(input.now, "now");
  const approverId = identifier(input.approverId, "approverId");
  if (!allowsDelegationTransition(request.state, "denied")) return { ok: false, reason: "not_pending" };
  if (now >= request.expiresAt) return { ok: false, reason: "expired" };
  if (approverId !== request.binding.approverId) return { ok: false, reason: "wrong_approver" };
  return {
    ok: true,
    value: {
      request: Object.freeze({
        ...request,
        state: "denied" as const,
        decidedAt: now,
        decidedBy: approverId,
      }),
    },
  };
}

export function cancelDelegation(input: {
  request: DelegationRequest;
  now: number;
}): DelegationResult<{ request: DelegationRequest }> {
  const { request } = input;
  const now = integer(input.now, "now");
  if (!allowsDelegationTransition(request.state, "cancelled")) return { ok: false, reason: "not_pending" };
  if (now >= request.expiresAt) return { ok: false, reason: "expired" };
  return {
    ok: true,
    value: { request: Object.freeze({ ...request, state: "cancelled" as const, closedAt: now }) },
  };
}

export function effectiveLeaseState(lease: DelegationLease, now: number): DelegationLeaseState {
  return lease.state === "active" && now >= lease.expiresAt ? "expired" : lease.state;
}

export function releaseDelegationLease(input: {
  lease: DelegationLease;
  now: number;
}): DelegationResult<{ lease: DelegationLease }> {
  const { lease } = input;
  if (!Number.isSafeInteger(input.now)) throw new TypeError("Invalid delegation now.");
  const now = input.now;
  const effective = effectiveLeaseState(lease, now);
  if (allowsDelegationTransition(effective, "revoked")) {
    return { ok: true, value: { lease: Object.freeze({ ...lease, state: "revoked" as const, revokedAt: now }) } };
  }
  if (effective === "revoked" || effective === "expired") return { ok: true, value: { lease } };
  return { ok: false, reason: "consumed" };
}

export function admitDelegationLease(input: {
  request: DelegationRequest;
  lease: DelegationLease;
  attemptId: string;
  operationId: string;
  now: number;
  current: DelegationCurrent;
}): DelegationResult<{ lease: DelegationLease; attempt: DelegationAttempt }> {
  const { request, lease, current } = input;
  if (!Number.isSafeInteger(input.now)) throw new TypeError("Invalid delegation now.");
  const now = input.now;
  const attemptId = identifier(input.attemptId, "attemptId");
  const operationId = identifier(input.operationId, "operationId");
  if (request.state !== "approved" || request.leaseId !== lease.id || lease.requestId !== request.id ||
    !sameDelegationBinding(request.binding, lease.binding)) {
    return { ok: false, reason: request.state === "pending" ? "not_approved" : "lease_inactive" };
  }
  const effective = effectiveLeaseState(lease, now);
  if (!allowsDelegationTransition(effective, "consumed")) {
    return { ok: false, reason: effective === "consumed" ? "consumed" : effective === "revoked" ? "revoked" : "expired" };
  }
  if (lease.remainingUses <= 0) return { ok: false, reason: "consumed" };
  const mismatch = checkDelegationCurrent(lease.binding, current, now);
  if (mismatch !== null) return { ok: false, reason: mismatch };
  if (now >= lease.expiresAt) return { ok: false, reason: "expired" };
  const remainingUses = lease.remainingUses - 1;
  const consumed = remainingUses === 0;
  const nextLease: DelegationLease = Object.freeze({
    ...lease,
    remainingUses,
    state: consumed ? "consumed" as const : "active" as const,
    ...(consumed ? { consumedAt: now } : {}),
  });
  const attempt: DelegationAttempt = Object.freeze({
    id: attemptId,
    operationId,
    requestId: request.id,
    leaseId: lease.id,
    binding: lease.binding,
    admittedAt: now,
    state: "admitted" as const,
  });
  return { ok: true, value: { lease: nextLease, attempt } };
}

export function finishDelegationAttempt(input: {
  attempt: DelegationAttempt;
  state: "succeeded" | "refused" | "uncertain";
  at: number;
  reason?: string;
}): DelegationResult<{ attempt: DelegationAttempt }> {
  const { attempt } = input;
  const at = integer(input.at, "at");
  if (attempt.state !== "admitted") return { ok: false, reason: "already_finished" };
  if (!allowsDelegationTransition(attempt.state, input.state)) {
    throw new TypeError("Invalid delegation attempt state.");
  }
  if (input.reason !== undefined && (typeof input.reason !== "string" || !SAFE_REASON.test(input.reason))) {
    throw new TypeError("Invalid delegation attempt reason.");
  }
  if (input.state === "succeeded" && input.reason !== undefined) {
    throw new TypeError("A succeeded attempt must not carry a refusal reason.");
  }
  return {
    ok: true,
    value: {
      attempt: Object.freeze({
        ...attempt,
        state: input.state,
        finishedAt: at,
        ...(input.reason === undefined ? {} : { reason: input.reason }),
      }),
    },
  };
}
