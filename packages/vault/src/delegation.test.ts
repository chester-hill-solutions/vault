import { describe, expect, test } from "bun:test";

import {
  PILOT_LEASE_TTL_MS,
  PILOT_PENDING_TTL_MS,
  admitDelegationLease,
  approveDelegation,
  cancelDelegation,
  createDelegationRequest,
  denyDelegation,
  effectiveLeaseState,
  effectiveRequestState,
  expireDelegationRequest,
  finishDelegationAttempt,
  releaseDelegationLease,
  sameDelegationBinding,
  type DelegationBinding,
  type DelegationCurrent,
} from "./delegation.js";

const now = 1_800_000_000_000;

function binding(overrides: Partial<DelegationBinding> = {}): DelegationBinding {
  const { identity: identityOverrides, ...rest } = overrides;
  return {
    identity: {
      tenantId: "tenant-a",
      workspaceId: "tenant-a:agent-1",
      agentId: "agent-1",
      userId: "user-1",
      sessionId: "session-1",
      authorityExpiresAt: now + 30_000,
      ...identityOverrides,
    },
    approverId: "owner-1",
    issuer: "synthetic-host",
    reference: "vault://connection/github",
    credentialRef: "connection.github",
    credentialRevision: "rev-1",
    policyRevision: "policy-1",
    operation: "github.repository.inspect",
    resource: "chester-hill-solutions/vault",
    credentialExpiresAt: now + 25_000,
    ...rest,
  };
}

function current(overrides: Partial<DelegationCurrent> = {}): DelegationCurrent {
  const base = binding();
  return {
    identity: { ...base.identity, authorityExpiresAt: now + 30_000 },
    credentialRevision: "rev-1",
    policyRevision: "policy-1",
    credentialExpiresAt: now + 25_000,
    ...overrides,
  };
}

function request(at = now, patch: Partial<DelegationBinding> = {}) {
  return createDelegationRequest({ id: "req-1", binding: binding(patch), now: at });
}

function approved(at = now) {
  const result = approveDelegation({
    request: request(at),
    approverId: "owner-1",
    leaseId: "lease-1",
    now: at,
    current: current(),
  });
  if (!result.ok) throw new Error(result.reason);
  return result.value;
}

describe("delegation transitions", () => {
  test("creates an immutable binding with deterministic expiry caps", () => {
    const req = request();
    expect(req.expiresAt).toBe(now + 30_000);
    expect(Object.isFrozen(req)).toBe(true);
    expect(Object.isFrozen(req.binding)).toBe(true);
    expect(Object.isFrozen(req.binding.identity)).toBe(true);
    const longAuthority = binding({ identity: { ...binding().identity, authorityExpiresAt: now + 600_000 } });
    expect(createDelegationRequest({ id: "r-long", binding: longAuthority, now }).expiresAt).toBe(now + PILOT_PENDING_TTL_MS);
    const tight = request(now, { credentialExpiresAt: null, identity: { ...binding().identity, authorityExpiresAt: now + 1_000 } });
    expect(tight.expiresAt).toBe(now + 1_000);
    const capped = createDelegationRequest({ id: "r2", binding: longAuthority, now, pendingTtlMs: 999_999 });
    expect(capped.expiresAt).toBe(now + PILOT_PENDING_TTL_MS);
    expect(() => createDelegationRequest({ id: "bad id", binding: binding(), now })).toThrow(TypeError);
    expect(() => createDelegationRequest({ id: "r3", binding: binding({ resource: "a\nb" }), now })).toThrow(TypeError);
    expect(() => createDelegationRequest({ id: "r4", binding: binding(), now, pendingTtlMs: 0 })).toThrow(TypeError);
  });

  test("approves once and issues a lease capped by the earliest expiry", () => {
    const result = approveDelegation({
      request: request(),
      approverId: "owner-1",
      leaseId: "lease-1",
      now,
      current: current(),
    });
    expect(result.ok).toBe(true);
    if (!result.ok) return;
    expect(result.value.request).toMatchObject({
      state: "approved",
      decidedAt: now,
      decidedBy: "owner-1",
      leaseId: "lease-1",
    });
    expect(result.value.lease).toMatchObject({
      id: "lease-1",
      requestId: "req-1",
      issuedAt: now,
      expiresAt: now + 25_000,
      remainingUses: 1,
      state: "active",
    });
    expect(result.value.lease.expiresAt).toBeLessThan(now + PILOT_LEASE_TTL_MS);
  });

  test("refuses duplicate decisions, wrong approvers and approve-after-cancel", () => {
    const req = request();
    const first = approveDelegation({
      request: req,
      approverId: "owner-1",
      leaseId: "lease-1",
      now,
      current: current(),
    });
    expect(first.ok).toBe(true);
    if (!first.ok) return;
    expect(approveDelegation({
      request: first.value.request,
      approverId: "owner-1",
      leaseId: "lease-2",
      now: now + 1,
      current: current(),
    })).toEqual({ ok: false, reason: "not_pending" });
    expect(denyDelegation({ request: first.value.request, approverId: "owner-1", now: now + 1 })).toEqual({
      ok: false,
      reason: "not_pending",
    });
    expect(approveDelegation({
      request: req,
      approverId: "owner-2",
      leaseId: "lease-2",
      now,
      current: current(),
    })).toEqual({ ok: false, reason: "wrong_approver" });
    expect(denyDelegation({ request: req, approverId: "owner-2", now })).toEqual({
      ok: false,
      reason: "wrong_approver",
    });
    const cancelled = cancelDelegation({ request: req, now });
    expect(cancelled.ok).toBe(true);
    if (!cancelled.ok) return;
    expect(cancelled.value.request.state).toBe("cancelled");
    expect(approveDelegation({
      request: cancelled.value.request,
      approverId: "owner-1",
      leaseId: "lease-2",
      now,
      current: current(),
    })).toEqual({ ok: false, reason: "not_pending" });
    expect(cancelDelegation({ request: cancelled.value.request, now: now + 1 })).toEqual({
      ok: false,
      reason: "not_pending",
    });
  });

  test("enforces expiry exactly at the deadline for decisions and status", () => {
    const req = request();
    expect(effectiveRequestState(req, req.expiresAt - 1)).toBe("pending");
    expect(effectiveRequestState(req, req.expiresAt)).toBe("expired");
    expect(approveDelegation({
      request: req,
      approverId: "owner-1",
      leaseId: "lease-1",
      now: req.expiresAt,
      current: current(),
    })).toEqual({ ok: false, reason: "expired" });
    expect(denyDelegation({ request: req, approverId: "owner-1", now: req.expiresAt })).toEqual({
      ok: false,
      reason: "expired",
    });
    expect(cancelDelegation({ request: req, now: req.expiresAt })).toEqual({ ok: false, reason: "expired" });
    const expired = expireDelegationRequest(req, req.expiresAt);
    expect(expired.state).toBe("expired");
    expect(expired.closedAt).toBe(req.expiresAt);
    expect(expireDelegationRequest(expired, req.expiresAt + 1)).toBe(expired);
    expect(effectiveRequestState(req, req.expiresAt - 1)).toBe("pending");
  });

  test("refuses stale revisions, changed identities, expired authority and expired credentials", () => {
    const req = request();
    const base = { request: req, approverId: "owner-1", leaseId: "lease-1", now, current: current() };
    expect(approveDelegation({ ...base, current: current({ credentialRevision: "rev-2" }) })).toEqual({
      ok: false, reason: "stale",
    });
    expect(approveDelegation({ ...base, current: current({ policyRevision: "policy-2" }) })).toEqual({
      ok: false, reason: "stale",
    });
    const baseBinding = binding();
    const identityMutations = {
      tenantId: "tenant-b",
      workspaceId: "tenant-b:agent-1",
      agentId: "agent-2",
      userId: "user-2",
      sessionId: "session-2",
    };
    for (const [field, value] of Object.entries(identityMutations)) {
      const changed = current({ identity: { ...baseBinding.identity, [field]: value } });
      expect(approveDelegation({ ...base, current: changed })).toEqual({ ok: false, reason: "binding_mismatch" });
    }
    expect(approveDelegation({ ...base, now: now + 30_000, current: current({ identity: { ...current().identity, authorityExpiresAt: now + 60_000 } }) })).toEqual({
      ok: false, reason: "expired",
    });
    expect(approveDelegation({ ...base, now: now + 25_000, current: current({ identity: { ...current().identity, authorityExpiresAt: now + 60_000 }, credentialExpiresAt: now + 60_000 }) })).toEqual({
      ok: false, reason: "expired",
    });
    expect(approveDelegation({ ...base, request: request(now, { credentialExpiresAt: now + 10 }), now: now + 10, current: current({ identity: { ...current().identity, authorityExpiresAt: now + 60_000 }, credentialExpiresAt: now + 60_000 }) })).toEqual({
      ok: false, reason: "expired",
    });
  });

  test("release is idempotent revocation and consumed or expired leases stay closed", () => {
    const { lease } = approved();
    const released = releaseDelegationLease({ lease, now: now + 1 });
    expect(released.ok).toBe(true);
    if (!released.ok) return;
    expect(released.value.lease.state).toBe("revoked");
    expect(released.value.lease.revokedAt).toBe(now + 1);
    expect(releaseDelegationLease({ lease: released.value.lease, now: now + 2 })).toEqual(released);
    expect(effectiveLeaseState(lease, lease.expiresAt)).toBe("expired");
    expect(releaseDelegationLease({ lease, now: lease.expiresAt })).toEqual({ ok: true, value: { lease } });

    const admitted = admitDelegationLease({
      request: approved().request,
      lease,
      attemptId: "att-1",
      operationId: "op-1",
      now,
      current: current(),
    });
    expect(admitted.ok).toBe(true);
    if (!admitted.ok) return;
    expect(admitted.value.lease).toMatchObject({ state: "consumed", remainingUses: 0, consumedAt: now });
    expect(releaseDelegationLease({ lease: admitted.value.lease, now: now + 1 })).toEqual({
      ok: false,
      reason: "consumed",
    });
  });

  test("admission debits once, rechecks binding/time/revision, and finish never refunds", () => {
    const { request: req, lease } = approved();
    const base = { request: req, lease, attemptId: "att-1", operationId: "op-1", now, current: current() };
    expect(admitDelegationLease({ ...base, current: current({ credentialRevision: "rev-2" }) })).toEqual({
      ok: false, reason: "stale",
    });
    expect(admitDelegationLease({ ...base, current: current({ identity: { ...current().identity, userId: "user-2" } }) })).toEqual({
      ok: false, reason: "binding_mismatch",
    });
    expect(admitDelegationLease({ ...base, now: lease.expiresAt })).toEqual({ ok: false, reason: "expired" });
    const first = admitDelegationLease(base);
    expect(first.ok).toBe(true);
    if (!first.ok) return;
    expect(first.value.attempt).toMatchObject({
      id: "att-1",
      operationId: "op-1",
      requestId: req.id,
      leaseId: lease.id,
      state: "admitted",
      admittedAt: now,
    });
    expect(admitDelegationLease({ ...base, request: req, lease: first.value.lease })).toEqual({
      ok: false, reason: "consumed",
    });

    expect(finishDelegationAttempt({ attempt: first.value.attempt, state: "succeeded", at: now + 1 }).ok).toBe(true);
    const finished = finishDelegationAttempt({ attempt: first.value.attempt, state: "refused", reason: "insufficient_scope", at: now + 1 });
    expect(finished.ok).toBe(true);
    if (!finished.ok) return;
    expect(finished.value.attempt).toMatchObject({
      state: "refused",
      reason: "insufficient_scope",
      finishedAt: now + 1,
    });
    expect(finishDelegationAttempt({ attempt: finished.value.attempt, state: "uncertain", at: now + 2 })).toEqual({
      ok: false, reason: "already_finished",
    });
    expect(() => finishDelegationAttempt({ attempt: first.value.attempt, state: "uncertain", at: now + 1, reason: "free text with spaces" })).toThrow(TypeError);
    expect(() => finishDelegationAttempt({ attempt: first.value.attempt, state: "succeeded", at: now + 1, reason: "unexpected" })).toThrow(TypeError);

    const releasedLease = releaseDelegationLease({ lease, now: now + 1 });
    if (!releasedLease.ok) throw new Error(releasedLease.reason);
    expect(admitDelegationLease({ ...base, lease: releasedLease.value.lease })).toEqual({
      ok: false, reason: "revoked",
    });
    expect(admitDelegationLease({ ...base, request: request(now), lease: releasedLease.value.lease })).toEqual({
      ok: false, reason: "not_approved",
    });
  });

  test("compares bindings field by field", () => {
    const left = binding();
    expect(sameDelegationBinding(left, { ...left })).toBe(true);
    expect(sameDelegationBinding(left, { ...left, resource: "a/b" })).toBe(false);
    expect(sameDelegationBinding(left, { ...left, credentialExpiresAt: null })).toBe(false);
    expect(sameDelegationBinding(left, { ...left, identity: { ...left.identity, sessionId: "session-2" } })).toBe(false);
  });
});
