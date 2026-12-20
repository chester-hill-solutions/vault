import { describe, expect, test } from "bun:test";
import {
  Vault,
  createCredentialOperation,
  createDelegationLedger,
  createInMemoryVaultStore,
  createMemoryDelegationStore,
  type CredentialOperationAudit,
  type DelegationAttempt,
  type DelegationBinding,
  type DelegationCurrent,
  type DelegationIdentity,
  type DelegationLedger,
  type MemoryDelegationStore,
} from "@chester-hill-solutions/vault/core";

import {
  GITHUB_INSPECT_OPERATION,
  PILOT_REFERENCE,
  classifyInspectResult,
  createGitHubInspectExecutor,
  listCredentialDescriptors,
  parseGitHubInspectRequest,
  type SafeInspectReason,
  type SafeInspectResult,
} from "./index.js";

const MASTER_KEY = "a1".repeat(32);
const NOW = 2_000_000_000_000;
const WORKSPACE = "tenant-a:agent-1";
const SECRET = "github_pat_synthetic_marker_1234567890";
const RESOURCE = "chester-hill-solutions/vault";

type HostMode = "ok" | "provider_false" | "throw" | "account_label";

interface HostOptions {
  fixture?: MemoryDelegationStore;
  ledger?: DelegationLedger;
  vault?: Vault;
  now?: number;
  secret?: string | null;
  authorityTtlMs?: number;
  credentialTtlMs?: number;
  failFinish?: () => boolean;
}

type UseResult =
  | { readonly accessible: true; readonly receiptId: string }
  | { readonly accessible: false; readonly reason: string; readonly receiptId?: string };

interface SyntheticReceipt {
  readonly requestId: string;
  readonly leaseId: string | null;
  readonly attemptId: string | null;
  readonly agentId: string;
  readonly actorId: string;
  readonly decidedBy: string | null;
  readonly operation: string;
  readonly resource: string;
  readonly revision: string;
  readonly createdAt: number;
  readonly decidedAt: number | null;
  readonly expiresAt: number;
  readonly outcome: string;
  readonly reason: string | null;
}

class SyntheticPilotHost {
  readonly clock: { now: number };
  readonly fixture: MemoryDelegationStore;
  readonly ledger: DelegationLedger;
  readonly vault: Vault;
  readonly approverId = "owner-1";
  readonly ownerWorkspace = WORKSPACE;
  identity: DelegationIdentity;
  credentialRevision = "credential-rev-1";
  policyRevision = "policy-1";
  connectionResource: string | null = RESOURCE;
  connected = true;
  credentialExpiresAt: number | null;
  mode: HostMode = "ok";
  providerCalls = 0;
  authorizeCalls = 0;
  auditEvents: CredentialOperationAudit[] = [];
  readonly providerSecretsSeen: string[] = [];
  private seq = 0;
  private readonly failFinish: () => boolean;

  constructor(options: HostOptions = {}) {
    this.clock = { now: options.now ?? NOW };
    this.fixture = options.fixture ?? createMemoryDelegationStore();
    this.ledger = options.ledger ?? createDelegationLedger(this.fixture);
    this.vault = options.vault ?? new Vault(createInMemoryVaultStore(), MASTER_KEY);
    this.identity = {
      tenantId: "tenant-a",
      workspaceId: WORKSPACE,
      agentId: "agent-1",
      userId: "user-1",
      sessionId: "session-1",
      authorityExpiresAt: this.clock.now + (options.authorityTtlMs ?? 600_000),
    };
    this.credentialExpiresAt = this.clock.now + (options.credentialTtlMs ?? 300_000);
    this.failFinish = options.failFinish ?? (() => false);
    this.secret = options.secret === undefined ? SECRET : options.secret;
  }

  private secret: string | null;

  async setup(): Promise<void> {
    if (this.secret !== null) await this.vault.setSecret(WORKSPACE, "connection.github", this.secret);
  }

  discover() {
    return {
      references: listCredentialDescriptors(),
      connection: this.connected && this.connectionResource !== null
        ? { connected: true, resource: this.connectionResource }
        : { connected: false, resource: null },
    };
  }

  current(): DelegationCurrent {
    return {
      identity: { ...this.identity },
      credentialRevision: this.credentialRevision,
      policyRevision: this.policyRevision,
      credentialExpiresAt: this.credentialExpiresAt,
    };
  }

  async request(input: unknown, pendingTtlMs?: number): Promise<
    | { ok: true; requestId: string; expiresAt: number }
    | { ok: false; reason: string }
  > {
    const parsed = parseGitHubInspectRequest(input, this.identity.workspaceId);
    if (!parsed.ok) return { ok: false, reason: parsed.reason };
    const binding: DelegationBinding = {
      identity: { ...this.identity },
      approverId: this.approverId,
      issuer: "synthetic-host",
      reference: parsed.request.reference.ref,
      credentialRef: parsed.request.reference.credentialRef,
      credentialRevision: this.credentialRevision,
      policyRevision: this.policyRevision,
      operation: parsed.request.operation,
      resource: parsed.request.resource,
      credentialExpiresAt: this.credentialExpiresAt,
    };
    const requestId = `req-${++this.seq}`;
    const issued = await this.ledger.issue({
      id: requestId,
      binding,
      now: this.clock.now,
      ...(pendingTtlMs === undefined ? {} : { pendingTtlMs }),
    });
    if (!issued.ok) return { ok: false, reason: issued.reason };
    return { ok: true, requestId, expiresAt: issued.value.expiresAt };
  }

  async decide(requestId: string, approverId: string, decision: "approve" | "deny") {
    const leaseId = `lease-${++this.seq}`;
    return this.ledger.decide({
      requestId,
      approverId,
      decision,
      ...(decision === "approve" ? { leaseId } : {}),
      now: this.clock.now,
      current: this.current(),
    });
  }

  async release(requestId: string, actorId: string): Promise<boolean> {
    const status = await this.ledger.status(requestId, this.clock.now);
    const lease = status?.lease;
    if (!status || !lease) return false;
    const binding = status.request.binding;
    if (actorId !== binding.identity.userId && actorId !== binding.approverId) return false;
    const released = await this.ledger.release({ leaseId: lease.id, now: this.clock.now });
    return released.ok;
  }

  async statusForAgent(requestId: string, viewer: DelegationIdentity = this.identity) {
    const status = await this.ledger.status(requestId, this.clock.now);
    if (!status) return undefined;
    const bound = status.request.binding.identity;
    if (
      viewer.tenantId !== bound.tenantId ||
      viewer.workspaceId !== bound.workspaceId ||
      viewer.agentId !== bound.agentId ||
      viewer.userId !== bound.userId ||
      viewer.sessionId !== bound.sessionId
    ) {
      return undefined;
    }
    const latest = status.attempts.at(-1);
    return {
      requestId: status.request.id,
      state: status.request.state,
      operation: status.request.binding.operation,
      resource: status.request.binding.resource,
      expiresAt: status.lease?.expiresAt ?? status.request.expiresAt,
      receiptId: latest?.id ?? null,
      outcome: latest?.state ?? status.request.state,
      ...(latest?.reason === undefined ? {} : { reason: latest.reason }),
    };
  }

  async ownerHistory(viewerId: string, workspaceId: string): Promise<SyntheticReceipt[] | null> {
    if (viewerId !== this.approverId || workspaceId !== this.ownerWorkspace) return null;
    const statuses = await this.ledger.history(this.clock.now);
    return statuses.map((status) => {
      const binding = status.request.binding;
      const latest = status.attempts.at(-1);
      return {
        requestId: status.request.id,
        leaseId: status.lease?.id ?? null,
        attemptId: latest?.id ?? null,
        agentId: binding.identity.agentId,
        actorId: binding.identity.userId,
        decidedBy: status.request.decidedBy ?? null,
        operation: binding.operation,
        resource: binding.resource,
        revision: binding.credentialRevision,
        createdAt: status.request.createdAt,
        decidedAt: status.request.decidedAt ?? null,
        expiresAt: status.lease?.expiresAt ?? status.request.expiresAt,
        outcome: latest?.state ?? status.request.state,
        reason: latest?.reason ?? null,
      };
    });
  }

  private authorize(binding: DelegationBinding, expiresAt: number): boolean {
    this.authorizeCalls += 1;
    const id = this.identity;
    const bound = binding.identity;
    const now = this.clock.now;
    return this.connected && this.connectionResource === binding.resource &&
      id.tenantId === bound.tenantId && id.workspaceId === bound.workspaceId &&
      id.agentId === bound.agentId && id.userId === bound.userId && id.sessionId === bound.sessionId &&
      now < id.authorityExpiresAt && now < bound.authorityExpiresAt && now < expiresAt &&
      this.credentialRevision === binding.credentialRevision &&
      this.policyRevision === binding.policyRevision &&
      (binding.credentialExpiresAt === null || binding.credentialExpiresAt === undefined || now < binding.credentialExpiresAt) &&
      (this.credentialExpiresAt === null || now < this.credentialExpiresAt);
  }

  private replayResult(attempt: DelegationAttempt) {
    if (attempt.state === "succeeded") {
      return { ok: true as const, value: { accessible: true } satisfies SafeInspectResult };
    }
    if (attempt.state === "refused") {
      const reason = (attempt.reason ?? "bad_response") as SafeInspectReason;
      return {
        ok: true as const,
        value: { accessible: false, reason } satisfies SafeInspectResult,
      };
    }
    return { ok: false as const, reason: "uncertain" as const };
  }

  async use(requestId: string, operationId: string): Promise<UseResult> {
    const status = await this.ledger.status(requestId, this.clock.now);
    if (!status) return { accessible: false, reason: "denied" };
    if (status.request.state !== "approved" || !status.lease) {
      return {
        accessible: false,
        reason: status.request.state === "expired" ? "expired" : "denied",
      };
    }
    const binding = status.request.binding;
    const lease = status.lease;
    const request = {
      actorId: binding.identity.userId,
      workspaceId: binding.identity.workspaceId,
      operation: binding.operation,
      credentialRef: binding.credentialRef,
      resource: binding.resource,
      revision: binding.credentialRevision,
    };
    let persistedAttemptId: string | undefined;
    const host = this;
    const execute = createGitHubInspectExecutor(
      async (context) => {
        host.providerCalls += 1;
        host.providerSecretsSeen.push(context.secret);
        if (host.mode === "throw") throw new Error("synthetic provider timeout");
        if (context.secret !== host.secret) return { ok: false, reason: "unauthorized" };
        if (host.mode === "provider_false") return { ok: false, reason: "insufficient_scope" };
        if (host.mode === "account_label") return { ok: true, accountLabel: context.secret };
        return { ok: true };
      },
      {
        operation: binding.operation,
        resource: binding.resource,
        workspaceId: binding.identity.workspaceId,
        credentialRef: binding.credentialRef,
        revision: binding.credentialRevision,
      },
    );
    const operation = createCredentialOperation<SafeInspectResult>({
      vault: this.vault,
      grant: { ...request, expiresAt: lease.expiresAt },
      authorize: () => host.authorize(binding, lease.expiresAt),
      audit: (event) => {
        host.auditEvents.push(event);
      },
      execute,
      classify: classifyInspectResult,
      admission: {
        admit: async () => {
          const candidate = `att-${++host.seq}`;
          const admitted = await host.ledger.admit({
            requestId,
            operationId,
            attemptId: candidate,
            now: host.clock.now,
            current: host.current(),
          });
          if (!admitted.ok) throw new Error(admitted.reason);
          persistedAttemptId = admitted.attempt.id;
          if (admitted.kind === "replay") {
            return { kind: "replay", result: host.replayResult(admitted.attempt) };
          }
          return undefined;
        },
        complete: async (outcome, _grant, reason) => {
          if (!persistedAttemptId) throw new Error("missing admission");
          if (host.failFinish()) throw new Error("receipt storage unavailable");
          const finished = await host.ledger.finish({
            requestId,
            attemptId: persistedAttemptId,
            state: outcome,
            now: host.clock.now,
            ...(reason === undefined ? {} : { reason }),
          });
          if (!finished.ok) throw new Error(finished.reason);
        },
      },
    });
    const result = await operation(request);
    if (result.ok) {
      if (!persistedAttemptId) return { accessible: false, reason: "unavailable" };
      if (result.value.accessible) {
        return { accessible: true, receiptId: persistedAttemptId };
      }
      return {
        accessible: false,
        reason: result.value.reason,
        receiptId: persistedAttemptId,
      };
    }
    if (result.reason === "uncertain") {
      return {
        accessible: false,
        reason: "uncertain",
        ...(persistedAttemptId === undefined ? {} : { receiptId: persistedAttemptId }),
      };
    }
    if (result.reason === "denied") {
      const after = await host.ledger.status(requestId, host.clock.now);
      if (after?.request.state === "expired" || after?.lease?.state === "expired") {
        return { accessible: false, reason: "expired" };
      }
      return { accessible: false, reason: "denied" };
    }
    const after = await host.ledger.status(requestId, host.clock.now);
    if (after?.lease?.state === "revoked") return { accessible: false, reason: "revoked" };
    if (after?.lease?.state === "expired") return { accessible: false, reason: "expired" };
    if (after?.lease?.state === "consumed") return { accessible: false, reason: "consumed" };
    return { accessible: false, reason: "unavailable" };
  }
}

const validRequest = {
  ref: PILOT_REFERENCE,
  operation: GITHUB_INSPECT_OPERATION,
  resource: RESOURCE,
};

async function enrolledHost(options: HostOptions = {}) {
  const host = new SyntheticPilotHost(options);
  await host.setup();
  return host;
}

async function approvedHost(options: HostOptions = {}) {
  const host = await enrolledHost(options);
  const requested = await host.request(validRequest);
  if (!requested.ok) throw new Error(requested.reason);
  const approved = await host.decide(requested.requestId, "owner-1", "approve");
  if (!approved.ok) throw new Error(approved.reason);
  return { host, requestId: requested.requestId, lease: approved.value.lease! };
}

function assertNoMarker(value: unknown, marker: string = SECRET): void {
  expect(JSON.stringify(value)).not.toContain(marker);
  expect(JSON.stringify(value)).not.toContain("connection.github");
}

describe("synthetic host pilot", () => {
  test("discovers only metadata, approves once, returns only accessible and receipt, and consumes the lease", async () => {
    const { host, requestId } = await approvedHost();
    const discovery = host.discover();
    expect(discovery.references.map((entry) => entry.ref)).toEqual([PILOT_REFERENCE]);
    expect(discovery.connection).toEqual({ connected: true, resource: RESOURCE });
    assertNoMarker(discovery);

    const first = await host.use(requestId, "op-1");
    expect(first.accessible).toBe(true);
    const firstReceiptId = (first as { receiptId: string }).receiptId;
    expect(typeof firstReceiptId).toBe("string");
    expect(Object.keys(first).sort()).toEqual(["accessible", "receiptId"]);
    expect(host.providerCalls).toBe(1);
    assertNoMarker(first);
    assertNoMarker(host.auditEvents);

    const status = await host.statusForAgent(requestId);
    expect(status).toMatchObject({
      requestId,
      state: "approved",
      operation: GITHUB_INSPECT_OPERATION,
      resource: RESOURCE,
      outcome: "succeeded",
      receiptId: firstReceiptId,
    });
    assertNoMarker(status);
    expect(status).not.toHaveProperty("credentialRef");

    const history = await host.ownerHistory("owner-1", WORKSPACE);
    expect(history).toHaveLength(1);
    expect(history?.[0]).toMatchObject({
      requestId,
      attemptId: firstReceiptId,
      agentId: "agent-1",
      actorId: "user-1",
      decidedBy: "owner-1",
      operation: GITHUB_INSPECT_OPERATION,
      resource: RESOURCE,
      revision: "credential-rev-1",
      outcome: "succeeded",
      reason: null,
    });
    assertNoMarker(history);
    expect(await host.ownerHistory("user-1", WORKSPACE)).toBeNull();
    expect(await host.ownerHistory("owner-1", "tenant-b:agent-2")).toBeNull();
    expect(await host.statusForAgent(requestId, { ...host.identity, userId: "user-2" })).toBeUndefined();

    // A new operation ID after consumption is refused with zero provider calls.
    expect(await host.use(requestId, "op-2")).toMatchObject({ accessible: false, reason: "consumed" });
    expect(host.providerCalls).toBe(1);
    // Replaying the same operation ID returns the existing status without dispatch.
    expect(await host.use(requestId, "op-1")).toEqual({ accessible: true, receiptId: firstReceiptId });
    expect(host.providerCalls).toBe(1);
    const finalHistory = await host.ownerHistory("owner-1", WORKSPACE);
    expect(finalHistory).toHaveLength(1);
  });

  test("denial, pending expiry and lease expiry return no provider call", async () => {
    const denied = await enrolledHost();
    const deniedRequest = await denied.request(validRequest);
    if (!deniedRequest.ok) throw new Error(deniedRequest.reason);
    expect(await denied.decide(deniedRequest.requestId, "owner-2", "approve")).toEqual({
      ok: false, reason: "wrong_approver",
    });
    expect(await denied.decide(deniedRequest.requestId, "owner-1", "deny")).toMatchObject({ ok: true });
    expect(await denied.use(deniedRequest.requestId, "op-1")).toEqual({ accessible: false, reason: "denied" });
    expect(denied.providerCalls).toBe(0);
    expect(await denied.ownerHistory("owner-1", WORKSPACE)).toMatchObject([{ outcome: "denied", attemptId: null }]);

    const pending = await enrolledHost();
    const pendingRequest = await pending.request(validRequest, 1_000);
    if (!pendingRequest.ok) throw new Error(pendingRequest.reason);
    pending.clock.now += 1_000;
    expect(await pending.decide(pendingRequest.requestId, "owner-1", "approve")).toEqual({
      ok: false, reason: "expired",
    });
    expect(await pending.use(pendingRequest.requestId, "op-1")).toEqual({ accessible: false, reason: "expired" });
    expect(pending.providerCalls).toBe(0);
    assertNoMarker(await pending.ownerHistory("owner-1", WORKSPACE));

    const leaseExpiry = await approvedHost({ credentialTtlMs: 500 });
    leaseExpiry.host.clock.now += 500;
    expect(await leaseExpiry.host.use(leaseExpiry.requestId, "op-1")).toEqual({
      accessible: false, reason: "expired",
    });
    expect(leaseExpiry.host.providerCalls).toBe(0);
    expect((await leaseExpiry.host.ownerHistory("owner-1", WORKSPACE))?.[0]).toMatchObject({
      outcome: "approved",
      reason: null,
    });
  });

  test("owner or agent revoke blocks use and release is idempotent", async () => {
    const { host, requestId } = await approvedHost();
    expect(await host.release(requestId, "stranger")).toBe(false);
    expect(await host.release(requestId, "owner-1")).toBe(true);
    expect(await host.release(requestId, "owner-1")).toBe(true);
    expect(await host.use(requestId, "op-1")).toEqual({ accessible: false, reason: "revoked" });
    expect(host.providerCalls).toBe(0);
  });

  test("concurrent uses admit and dispatch at most once across different or duplicate operation IDs", async () => {
    const different = await approvedHost();
    const [left, right] = await Promise.all([
      different.host.use(different.requestId, "op-a"),
      different.host.use(different.requestId, "op-b"),
    ]);
    const winners = [left, right].filter((result) => result.accessible);
    expect(winners).toHaveLength(1);
    expect(different.host.providerCalls).toBe(1);
    expect((await different.host.statusForAgent(different.requestId))?.outcome).toBe("succeeded");

    const duplicate = await approvedHost();
    const [first, second] = await Promise.all([
      duplicate.host.use(duplicate.requestId, "op-same"),
      duplicate.host.use(duplicate.requestId, "op-same"),
    ]);
    expect(first.accessible).toBe(true);
    expect(second.accessible).toBe(true);
    expect(first).toEqual(second);
    expect(duplicate.host.providerCalls).toBe(1);
    const history = await duplicate.host.ownerHistory("owner-1", WORKSPACE);
    expect(history?.[0]?.attemptId).toBe(first.accessible ? first.receiptId : "");
  });

  test("a negative provider result is refused, never an accessible receipt", async () => {
    const { host, requestId } = await approvedHost();
    host.mode = "provider_false";
    const result = await host.use(requestId, "op-1");
    expect(result.accessible).toBe(false);
    const receiptId = (result as { receiptId?: string }).receiptId;
    expect(typeof receiptId).toBe("string");
    expect(result).toMatchObject({
      accessible: false,
      reason: "insufficient_scope",
    });
    expect(host.providerCalls).toBe(1);
    assertNoMarker(result);
    const history = await host.ownerHistory("owner-1", WORKSPACE);
    expect(history?.[0]).toMatchObject({
      outcome: "refused",
      reason: "insufficient_scope",
      attemptId: receiptId,
    });
    assertNoMarker(history);
  });

  test("a handler failure after admission yields uncertain without retry", async () => {
    const { host, requestId } = await approvedHost();
    host.mode = "throw";
    const result = await host.use(requestId, "op-1");
    const receiptId = (result as { receiptId?: string }).receiptId;
    expect(typeof receiptId).toBe("string");
    expect(result).toMatchObject({
      accessible: false,
      reason: "uncertain",
    });
    expect(host.providerCalls).toBe(1);
    expect(await host.use(requestId, "op-1")).toMatchObject({
      accessible: false,
      reason: "uncertain",
    });
    expect(host.providerCalls).toBe(1);
    expect((await host.ownerHistory("owner-1", WORKSPACE))?.[0]).toMatchObject({
      outcome: "uncertain",
      attemptId: receiptId,
    });
    assertNoMarker(result);
  });

  test("failed admission storage fails closed before dispatch and a retry debits once", async () => {
    const fixture = createMemoryDelegationStore();
    let failAdmission = true;
    const flakyLedger = createDelegationLedger({
      transaction: (work) => fixture.transaction(async (txn) => work({
        ...txn,
        putAttempt: (attempt) => {
          if (failAdmission) {
            failAdmission = false;
            throw new Error("admission storage unavailable");
          }
          txn.putAttempt(attempt);
        },
      })),
      read: (work) => fixture.read(work),
    });
    const host = await enrolledHost({ fixture, ledger: flakyLedger });
    const requested = await host.request(validRequest);
    if (!requested.ok) throw new Error(requested.reason);
    const approved = await host.decide(requested.requestId, "owner-1", "approve");
    if (!approved.ok) throw new Error(approved.reason);
    const failed = await host.use(requested.requestId, "op-1");
    expect(failed).toMatchObject({ accessible: false, reason: "unavailable" });
    expect(failed).not.toHaveProperty("receiptId");
    expect(host.providerCalls).toBe(0);
    const afterFailure = await host.statusForAgent(requested.requestId);
    expect(afterFailure).toMatchObject({ outcome: "approved" });
    expect((await fixture.snapshot()).attempts).toHaveLength(0);

    const retried = await host.use(requested.requestId, "op-1");
    expect(retried.accessible).toBe(true);
    expect(typeof (retried as { receiptId?: string }).receiptId).toBe("string");
    expect(host.providerCalls).toBe(1);
    expect((await host.ownerHistory("owner-1", WORKSPACE))?.[0]).toMatchObject({ outcome: "succeeded" });
  });

  test("an interrupted completion stays unresolved across a store reopen and blocks replay dispatch", async () => {
    let fail = true;
    const first = await approvedHost({ failFinish: () => fail });
    const crashed = await first.host.use(first.requestId, "op-1");
    const crashedReceiptId = crashed.receiptId;
    expect(typeof crashedReceiptId).toBe("string");
    expect(crashed).toMatchObject({
      accessible: false,
      reason: "uncertain",
      receiptId: expect.any(String),
    });
    expect(first.host.providerCalls).toBe(1);

    const reopenedFixture = first.host.fixture.reopen();
    const reopened = new SyntheticPilotHost({
      fixture: reopenedFixture,
      vault: first.host.vault,
      now: first.host.clock.now,
    });
    reopened.identity = { ...first.host.identity };
    reopened.credentialExpiresAt = first.host.credentialExpiresAt;
    fail = false;
    const status = await reopened.ledger.status(first.requestId, reopened.clock.now);
    expect(status?.unresolved).toHaveLength(1);
    expect(status?.attempts[0]).toMatchObject({ state: "admitted", operationId: "op-1" });

    const replay = await reopened.use(first.requestId, "op-1");
    expect(replay).toMatchObject({ accessible: false, reason: "uncertain" });
    expect(reopened.providerCalls).toBe(0);
    const history = await reopened.ownerHistory("owner-1", WORKSPACE);
    expect(history?.[0]).toMatchObject({ outcome: "admitted", attemptId: crashedReceiptId });

    const reconciled = await reopened.ledger.finish({
      requestId: first.requestId,
      attemptId: crashedReceiptId!,
      state: "uncertain",
      now: reopened.clock.now + 1,
      reason: "timeout",
    });
    expect(reconciled.ok).toBe(true);
    expect((await reopened.ownerHistory("owner-1", WORKSPACE))?.[0]).toMatchObject({
      outcome: "uncertain",
      reason: "timeout",
    });
  });

  test("changing each binding independently fails before any provider call", async () => {
    const mutations: Array<[string, (host: SyntheticPilotHost) => void]> = [
      ["tenant", (host) => { host.identity = { ...host.identity, tenantId: "tenant-b" }; }],
      ["workspace", (host) => { host.identity = { ...host.identity, workspaceId: "tenant-b:agent-2" }; }],
      ["agent", (host) => { host.identity = { ...host.identity, agentId: "agent-2" }; }],
      ["user", (host) => { host.identity = { ...host.identity, userId: "user-2" }; }],
      ["session", (host) => { host.identity = { ...host.identity, sessionId: "session-2" }; }],
      ["credential revision", (host) => { host.credentialRevision = "credential-rev-2"; }],
      ["policy revision", (host) => { host.policyRevision = "policy-2"; }],
      ["resource", (host) => { host.connectionResource = "other/repo"; }],
      ["credential expiry", (host) => { host.credentialExpiresAt = host.clock.now; }],
      ["authority expiry", (host) => { host.identity = { ...host.identity, authorityExpiresAt: host.clock.now }; }],
      ["disconnect", (host) => { host.connected = false; }],
    ];
    for (const [label, mutate] of mutations) {
      const { host, requestId } = await approvedHost();
      mutate(host);
      const result = await host.use(requestId, "op-1");
      expect(result.accessible, label).toBe(false);
      expect(host.providerCalls, label).toBe(0);
      expect(JSON.stringify(result)).not.toContain(SECRET);
    }
    const { host, requestId } = await approvedHost();
    host.mode = "account_label";
    const result = await host.use(requestId, "op-1");
    expect(result.accessible).toBe(true);
    expect(typeof (result as { receiptId?: string }).receiptId).toBe("string");
    expect(JSON.stringify(result)).not.toContain(SECRET);
  });

  test("wrong operation, resource and extra request fields are rejected before a request exists", async () => {
    const host = await enrolledHost();
    expect(await host.request({ ...validRequest, operation: "github.repository.delete" })).toEqual({
      ok: false, reason: "unsupported_operation",
    });
    expect(await host.request({ ...validRequest, resource: "https://evil.example/x" })).toEqual({
      ok: false, reason: "invalid_resource",
    });
    expect(await host.request({ ...validRequest, body: "{}" })).toEqual({
      ok: false, reason: "invalid_request",
    });
    expect(await host.request({ ...validRequest, ref: "vault://connection/gitlab" })).toEqual({
      ok: false, reason: "unknown_reference",
    });
    expect(await host.ledger.history(host.clock.now)).toHaveLength(0);
    expect(host.providerCalls).toBe(0);

    const approved = await approvedHost();
    approved.host.connected = false;
    expect(approved.host.discover().connection).toEqual({ connected: false, resource: null });
    expect(approved.host.discover().references).toHaveLength(1);
    assertNoMarker(approved.host.discover());
  });

  test("re-encrypting the stored credential keeps the same logical revision usable", async () => {
    const store = createInMemoryVaultStore();
    const originalKey = "a1".repeat(32);
    const nextKey = "b2".repeat(32);
    const before = new Vault(store, { activeKeyId: "old", keys: { old: originalKey } });
    const host = await enrolledHost({ vault: before });
    const requested = await host.request(validRequest);
    if (!requested.ok) throw new Error(requested.reason);
    const approved = await host.decide(requested.requestId, "owner-1", "approve");
    if (!approved.ok) throw new Error(approved.reason);

    const rotated = new Vault(store, { activeKeyId: "new", keys: { new: nextKey, old: originalKey } });
    expect(await rotated.reencryptSecret(WORKSPACE, "connection.github")).toBe(true);
    expect(await store.get(WORKSPACE, "connection.github")).toStartWith("v3:");

    const after = new SyntheticPilotHost({
      fixture: host.fixture,
      ledger: host.ledger,
      vault: rotated,
      now: host.clock.now,
    });
    after.identity = { ...host.identity };
    after.credentialExpiresAt = host.credentialExpiresAt;
    const result = await after.use(requested.requestId, "op-reencrypted");
    expect(result.accessible).toBe(true);
    expect(after.providerCalls).toBe(1);
    expect((await after.ownerHistory("owner-1", WORKSPACE))?.[0]).toMatchObject({
      outcome: "succeeded",
      revision: "credential-rev-1",
    });
  });

  test("a missing stored credential is unavailable with zero provider calls and no value in audit", async () => {
    const host = await enrolledHost({ secret: null });
    const requested = await host.request(validRequest);
    if (!requested.ok) throw new Error(requested.reason);
    const approved = await host.decide(requested.requestId, "owner-1", "approve");
    expect(approved.ok).toBe(true);
    const result = await host.use(requested.requestId, "op-1");
    expect(result).toEqual({ accessible: false, reason: "unavailable" });
    expect(host.providerCalls).toBe(0);
    expect(host.auditEvents.map((event) => event.outcome)).toEqual(["attempt", "unavailable"]);
    assertNoMarker(host.auditEvents);
  });
});
