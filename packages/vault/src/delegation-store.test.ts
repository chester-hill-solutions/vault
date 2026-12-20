import { describe, expect, test } from "bun:test";

import type { DelegationBinding, DelegationCurrent } from "./delegation.js";
import {
  createDelegationLedger,
  createMemoryDelegationStore,
  type DelegationStorePort,
} from "./delegation-store.js";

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
    identity: { ...base.identity },
    credentialRevision: "rev-1",
    policyRevision: "policy-1",
    credentialExpiresAt: now + 25_000,
    ...overrides,
  };
}

async function issued(ledger = createDelegationLedger(createMemoryDelegationStore()), patch: Partial<DelegationBinding> = {}) {
  const issuedRequest = await ledger.issue({ id: "req-1", binding: binding(patch), now });
  if (!issuedRequest.ok) throw new Error(issuedRequest.reason);
  return { ledger, request: issuedRequest.value };
}

async function approvedSetup() {
  const { ledger, request } = await issued();
  const decided = await ledger.decide({
    requestId: request.id,
    approverId: "owner-1",
    decision: "approve",
    leaseId: "lease-1",
    now,
    current: current(),
  });
  if (!decided.ok) throw new Error(decided.reason);
  return { ledger, request, lease: decided.value.lease! };
}

describe("delegation store", () => {
  test("issues, decides, admits and finishes one use transactionally", async () => {
    const { ledger, request, lease } = await approvedSetup();
    expect(lease.state).toBe("active");
    const admitted = await ledger.admit({
      requestId: request.id,
      operationId: "op-1",
      attemptId: "att-1",
      now: now + 1,
      current: current(),
    });
    expect(admitted.ok).toBe(true);
    if (!admitted.ok || admitted.kind !== "admitted") throw new Error("expected admitted");
    expect(admitted.lease).toMatchObject({ state: "consumed", remainingUses: 0, consumedAt: now + 1 });
    expect(admitted.attempt.state).toBe("admitted");
    const finished = await ledger.finish({
      requestId: request.id,
      attemptId: "att-1",
      state: "succeeded",
      now: now + 2,
    });
    expect(finished.ok).toBe(true);
    if (!finished.ok) return;
    expect(finished.value).toMatchObject({ state: "succeeded", finishedAt: now + 2 });
    const status = await ledger.status(request.id, now + 3);
    expect(status?.attempts).toHaveLength(1);
    expect(status?.unresolved).toHaveLength(0);
    expect(status?.lease?.state).toBe("consumed");
    expect((await ledger.history(now + 3))).toHaveLength(1);
  });

  test("refuses duplicate request IDs and duplicate/wrong decisions", async () => {
    const { ledger, request } = await issued();
    expect(await ledger.issue({ id: "req-1", binding: binding(), now })).toEqual({
      ok: false, reason: "duplicate_request",
    });
    expect(await ledger.decide({
      requestId: "missing",
      approverId: "owner-1",
      decision: "approve",
      leaseId: "lease-x",
      now,
      current: current(),
    })).toEqual({ ok: false, reason: "not_found" });
    expect(await ledger.decide({
      requestId: request.id,
      approverId: "owner-2",
      decision: "approve",
      leaseId: "lease-x",
      now,
      current: current(),
    })).toEqual({ ok: false, reason: "wrong_approver" });
    const approved = await ledger.decide({
      requestId: request.id,
      approverId: "owner-1",
      decision: "approve",
      leaseId: "lease-1",
      now,
      current: current(),
    });
    expect(approved.ok).toBe(true);
    expect(await ledger.decide({
      requestId: request.id,
      approverId: "owner-1",
      decision: "deny",
      now: now + 1,
      current: current(),
    })).toEqual({ ok: false, reason: "not_pending" });
    expect(await ledger.admit({
      requestId: "missing",
      operationId: "op-1",
      attemptId: "att-1",
      now,
      current: current(),
    })).toEqual({ ok: false, reason: "not_found" });
  });

  test("persists deterministic expiry and refuses decisions at the deadline", async () => {
    const { ledger, request } = await issued();
    expect(await ledger.decide({
      requestId: request.id,
      approverId: "owner-1",
      decision: "approve",
      leaseId: "lease-1",
      now: request.expiresAt,
      current: current(),
    })).toEqual({ ok: false, reason: "expired" });
    const status = await ledger.status(request.id, request.expiresAt);
    expect(status?.request.state).toBe("expired");
    expect(status?.request.closedAt).toBe(request.expiresAt);
  });

  test("deny and cancel race with approve; only the first transition commits", async () => {
    const { ledger, request } = await issued();
    const approve = ledger.decide({
      requestId: request.id,
      approverId: "owner-1",
      decision: "approve",
      leaseId: "lease-1",
      now,
      current: current(),
    });
    const cancel = ledger.cancel({ requestId: request.id, now: now + 1 });
    const [left, right] = await Promise.all([approve, cancel]);
    const outcomes = [left.ok, right.ok].filter(Boolean);
    expect(outcomes).toHaveLength(1);
    const status = await ledger.status(request.id, now + 2);
    expect(["approved", "cancelled"]).toContain(status?.request.state);
    if (status?.request.state === "cancelled") {
      expect((await ledger.admit({
        requestId: request.id,
        operationId: "op-1",
        attemptId: "att-1",
        now: now + 3,
        current: current(),
      })).ok).toBe(false);
    }
  });

  test("concurrent admissions for different operation IDs have one winner", async () => {
    const { ledger, request } = await approvedSetup();
    const [first, second] = await Promise.all([
      ledger.admit({ requestId: request.id, operationId: "op-1", attemptId: "att-1", now: now + 1, current: current() }),
      ledger.admit({ requestId: request.id, operationId: "op-2", attemptId: "att-2", now: now + 1, current: current() }),
    ]);
    expect([first, second].filter((outcome) => outcome.ok && outcome.kind === "admitted")).toHaveLength(1);
    const loser = first.ok && first.kind === "admitted" ? second : first;
    expect(loser).toEqual({ ok: false, reason: "consumed" });
    const status = await ledger.status(request.id, now + 2);
    expect(status?.lease?.state).toBe("consumed");
    expect(status?.attempts).toHaveLength(1);
  });

  test("a replayed operation ID returns the existing status without a second debit", async () => {
    const { ledger, request } = await approvedSetup();
    const first = await ledger.admit({
      requestId: request.id,
      operationId: "op-1",
      attemptId: "att-1",
      now: now + 1,
      current: current(),
    });
    expect(first.ok && first.kind).toBe("admitted");
    await ledger.finish({ requestId: request.id, attemptId: "att-1", state: "succeeded", now: now + 2 });

    const replay = await ledger.admit({
      requestId: request.id,
      operationId: "op-1",
      attemptId: "att-2",
      now: now + 3,
      current: current(),
    });
    expect(replay).toMatchObject({ ok: true, kind: "replay", attempt: { id: "att-1", state: "succeeded" } });
    const status = await ledger.status(request.id, now + 4);
    expect(status?.attempts).toHaveLength(1);

    // Same operation ID with a different identity/binding is refused.
    expect(await ledger.admit({
      requestId: request.id,
      operationId: "op-1",
      attemptId: "att-3",
      now: now + 3,
      current: current({ identity: { ...current().identity, userId: "user-2" } }),
    })).toEqual({ ok: false, reason: "binding_mismatch" });
  });

  test("an operation ID cannot be replayed under a different request", async () => {
    const fixture = createMemoryDelegationStore();
    const ledger = createDelegationLedger(fixture);
    const first = await ledger.issue({ id: "req-1", binding: binding(), now });
    const second = await ledger.issue({
      id: "req-2",
      binding: binding({ resource: "other/repo" }),
      now,
    });
    if (!first.ok || !second.ok) throw new Error("issue failed");
    for (const [id, leaseId] of [["req-1", "lease-1"], ["req-2", "lease-2"]] as const) {
      const decided = await ledger.decide({
        requestId: id,
        approverId: "owner-1",
        decision: "approve",
        leaseId,
        now,
        current: current(),
      });
      if (!decided.ok) throw new Error(decided.reason);
    }
    const admitted = await ledger.admit({
      requestId: "req-1", operationId: "op-shared", attemptId: "att-1", now: now + 1, current: current(),
    });
    expect(admitted.ok).toBe(true);
    expect(await ledger.admit({
      requestId: "req-2", operationId: "op-shared", attemptId: "att-2", now: now + 1, current: current(),
    })).toEqual({ ok: false, reason: "duplicate_operation" });
    expect((await ledger.status("req-2", now + 2))?.lease?.state).toBe("active");
  });

  test("a failed transaction debits nothing and the retry admits once", async () => {
    const fixture = createMemoryDelegationStore();
    let failAttemptWrite = true;
    const flaky: DelegationStorePort = {
      transaction: (work) => fixture.transaction(async (txn) => work({
        ...txn,
        putAttempt: (attempt) => {
          if (failAttemptWrite) {
            failAttemptWrite = false;
            throw new Error("receipt storage unavailable");
          }
          txn.putAttempt(attempt);
        },
      })),
      read: (work) => fixture.read(work),
    };
    const ledger = createDelegationLedger(flaky);
    const req = await ledger.issue({ id: "req-1", binding: binding(), now });
    if (!req.ok) throw new Error(req.reason);
    const decided = await ledger.decide({
      requestId: "req-1", approverId: "owner-1", decision: "approve", leaseId: "lease-1", now, current: current(),
    });
    if (!decided.ok) throw new Error(decided.reason);

    await expect(ledger.admit({
      requestId: "req-1", operationId: "op-1", attemptId: "att-1", now: now + 1, current: current(),
    })).rejects.toThrow("receipt storage unavailable");
    const afterFailure = await ledger.status("req-1", now + 1);
    expect(afterFailure?.lease).toMatchObject({ state: "active", remainingUses: 1 });
    expect(afterFailure?.attempts).toHaveLength(0);

    const retried = await ledger.admit({
      requestId: "req-1", operationId: "op-1", attemptId: "att-1", now: now + 2, current: current(),
    });
    expect(retried.ok && retried.kind).toBe("admitted");
    const status = await ledger.status("req-1", now + 3);
    expect(status?.lease).toMatchObject({ state: "consumed", remainingUses: 0 });
    expect(status?.attempts).toHaveLength(1);
  });

  test("an interrupted completion stays unresolved after reopen and can be finished", async () => {
    // Reopen from the original store's persisted records.
    const firstFixture = createMemoryDelegationStore();
    const firstLedger = createDelegationLedger(firstFixture);
    const req = await firstLedger.issue({ id: "req-9", binding: binding(), now });
    if (!req.ok) throw new Error(req.reason);
    const decided = await firstLedger.decide({
      requestId: "req-9", approverId: "owner-1", decision: "approve", leaseId: "lease-9", now, current: current(),
    });
    if (!decided.ok) throw new Error(decided.reason);
    await firstLedger.admit({
      requestId: "req-9", operationId: "op-9", attemptId: "att-9", now: now + 1, current: current(),
    });
    const reopened = firstFixture.reopen();
    const ledger2 = createDelegationLedger(reopened);
    const interrupted = await ledger2.status("req-9", now + 2);
    expect(interrupted?.attempts).toHaveLength(1);
    expect(interrupted?.unresolved).toHaveLength(1);
    expect(interrupted?.unresolved[0]).toMatchObject({ state: "admitted", operationId: "op-9" });
    expect(await ledger2.admit({
      requestId: "req-9", operationId: "op-9", attemptId: "att-10", now: now + 3, current: current(),
    })).toMatchObject({ ok: true, kind: "replay", attempt: { id: "att-9", state: "admitted" } });
    const finished = await ledger2.finish({
      requestId: "req-9", attemptId: "att-9", state: "uncertain", now: now + 4, reason: "timeout",
    });
    expect(finished.ok).toBe(true);
    const resolved = await ledger2.status("req-9", now + 5);
    expect(resolved?.unresolved).toHaveLength(0);
    expect(resolved?.attempts[0]).toMatchObject({ state: "uncertain", reason: "timeout", finishedAt: now + 4 });
  });

  test("release revokes idempotently and stale revisions cannot admit", async () => {
    const { ledger, request, lease } = await approvedSetup();
    const released = await ledger.release({ leaseId: lease.id, now: now + 1 });
    expect(released.ok).toBe(true);
    if (!released.ok) return;
    expect(released.value.state).toBe("revoked");
    const again = await ledger.release({ leaseId: lease.id, now: now + 2 });
    expect(again).toEqual({ ok: true, value: released.value });
    expect(await ledger.release({ leaseId: "missing", now: now + 2 })).toEqual({ ok: false, reason: "not_found" });
    expect(await ledger.admit({
      requestId: request.id, operationId: "op-1", attemptId: "att-1", now: now + 2, current: current(),
    })).toEqual({ ok: false, reason: "revoked" });

    const fresh = await approvedSetup();
    expect(await fresh.ledger.admit({
      requestId: fresh.request.id,
      operationId: "op-2",
      attemptId: "att-2",
      now: now + 1,
      current: current({ credentialRevision: "rev-2" }),
    })).toEqual({ ok: false, reason: "stale" });
    expect(await fresh.ledger.admit({
      requestId: fresh.request.id,
      operationId: "op-2",
      attemptId: "att-2",
      now: lease.expiresAt + 100,
      current: current({ identity: { ...current().identity, authorityExpiresAt: now + 90_000 } }),
    })).toEqual({ ok: false, reason: "expired" });
    const status = await fresh.ledger.status(fresh.request.id, lease.expiresAt + 100);
    expect(status?.lease?.state).toBe("expired");
  });
});
