import { Database } from "bun:sqlite";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, test } from "bun:test";

import type { DelegationBinding, DelegationCurrent } from "./delegation.js";
import {
  createDelegationLedger,
  type DelegationStorePort,
} from "./delegation-store.js";
import {
  createKeyValueDelegationStore,
  type DelegationKeyValueStorage,
} from "./delegation-key-value-store.js";
import type { VaultKeyValueStorage } from "./key-value-store.js";

const now = 1_800_000_000_000;
const SCOPE = "tenant-a:agent-1";

function binding(overrides: Partial<DelegationBinding> = {}): DelegationBinding {
  const { identity: identityOverrides, ...rest } = overrides;
  return {
    identity: {
      tenantId: "tenant-a",
      workspaceId: SCOPE,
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

interface SqliteKvFixture {
  storage: DelegationKeyValueStorage;
  /** Run a probe inside the next storage transaction (for host callbacks). */
  isInTransaction(): boolean;
  failNextPutMatching(fragment: string): void;
  keys(): string[];
  close(): void;
}

/**
 * Real local transactional key/value fixture over bun:sqlite. Transactions are
 * serialized and span the awaited closure, so concurrency and rollback are
 * exercised by SQLite BEGIN IMMEDIATE / ROLLBACK rather than a mock.
 */
function openSqliteStorage(filename = ":memory:"): SqliteKvFixture {
  const db = new Database(filename);
  db.exec('CREATE TABLE IF NOT EXISTS kv (key TEXT PRIMARY KEY NOT NULL, value TEXT NOT NULL)');
  const getRow = db.query("SELECT value FROM kv WHERE key = ?");
  const putRow = db.query("INSERT INTO kv (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value");
  const deleteRow = db.query("DELETE FROM kv WHERE key = ?");
  const listRows = db.query("SELECT key, value FROM kv");
  let active = false;
  let failFragment: string | undefined;
  let queue: Promise<unknown> = Promise.resolve();

  const view: VaultKeyValueStorage = {
    async get<T>(key: string): Promise<T | undefined> {
      const row = getRow.get(key) as { value: string } | null;
      return row ? (JSON.parse(row.value) as T) : undefined;
    },
    async put(key, value) {
      if (failFragment !== undefined && key.includes(failFragment)) {
        failFragment = undefined;
        throw new Error("injected storage put failure");
      }
      putRow.run(key, JSON.stringify(value));
    },
    async delete(key) {
      return deleteRow.run(key).changes > 0;
    },
    async list<T>({ prefix }: { prefix: string }): Promise<Map<string, T>> {
      const entries = new Map<string, T>();
      for (const row of listRows.all() as Array<{ key: string; value: string }>) {
        if (row.key.startsWith(prefix)) entries.set(row.key, JSON.parse(row.value) as T);
      }
      return entries;
    },
  };

  const storage: DelegationKeyValueStorage = {
    ...view,
    transaction<T>(closure: (txn: VaultKeyValueStorage) => Promise<T>): Promise<T> {
      const run = queue.then(async () => {
        db.exec("BEGIN IMMEDIATE");
        active = true;
        try {
          const result = await closure(view);
          db.exec("COMMIT");
          return result;
        } catch (error) {
          try {
            db.exec("ROLLBACK");
          } catch {
            // Preserve the original failure.
          }
          throw error;
        } finally {
          active = false;
        }
      });
      queue = run.then(() => undefined, () => undefined);
      return run;
    },
  };

  return {
    storage,
    isInTransaction: () => active,
    failNextPutMatching(fragment) {
      failFragment = fragment;
    },
    keys() {
      return (listRows.all() as Array<{ key: string }>).map((row) => row.key).sort();
    },
    close() {
      db.close();
    },
  };
}

async function approveRequest(ledger: ReturnType<typeof createDelegationLedger>, requestId = "req-1", leaseId = "lease-1") {
  const decided = await ledger.decide({
    requestId,
    approverId: "owner-1",
    decision: "approve",
    leaseId,
    now,
    current: current(),
  });
  if (!decided.ok) throw new Error(decided.reason);
  return decided.value;
}

describe("key/value delegation store", () => {
  test("scopes keys as JSON tuples and isolates stores sharing one backend", async () => {
    const fixture = openSqliteStorage();
    const storeA = createKeyValueDelegationStore(fixture.storage, { scope: "tenant-a:agent-1" });
    const storeB = createKeyValueDelegationStore(fixture.storage, { scope: "tenant-a:agent-1x" });
    const ledgerA = createDelegationLedger(storeA);
    const ledgerB = createDelegationLedger(storeB);
    const otherBinding = binding({
      identity: { ...binding().identity, workspaceId: "tenant-a:agent-1x" },
      resource: "other/repo",
    });

    expect((await ledgerA.issue({ id: "req-1", binding: binding(), now })).ok).toBe(true);
    expect((await ledgerB.issue({ id: "req-1", binding: otherBinding, now })).ok).toBe(true);

    expect(await storeA.read((view) => view.getRequest("req-1")?.binding.resource)).toBe("chester-hill-solutions/vault");
    expect(await storeB.read((view) => view.getRequest("req-1")?.binding.resource)).toBe("other/repo");
    expect((await ledgerA.history(now)).map((status) => status.request.binding.resource)).toEqual([
      "chester-hill-solutions/vault",
    ]);
    expect((await ledgerB.history(now)).map((status) => status.request.binding.resource)).toEqual(["other/repo"]);
    expect(fixture.keys()).toEqual([
      JSON.stringify(["delegation:", "tenant-a:agent-1", "request", "req-1"]),
      JSON.stringify(["delegation:", "tenant-a:agent-1x", "request", "req-1"]),
    ]);
    fixture.close();
  });

  test("concurrent admissions on the SQLite transaction fixture have one winner", async () => {
    const fixture = openSqliteStorage();
    const ledger = createDelegationLedger(
      createKeyValueDelegationStore(fixture.storage, { scope: SCOPE }),
    );
    expect((await ledger.issue({ id: "req-1", binding: binding(), now })).ok).toBe(true);
    await approveRequest(ledger);

    const [left, right] = await Promise.all([
      ledger.admit({ requestId: "req-1", operationId: "op-1", attemptId: "att-1", now: now + 1, current: current() }),
      ledger.admit({ requestId: "req-1", operationId: "op-2", attemptId: "att-2", now: now + 1, current: current() }),
    ]);
    const admitted = [left, right].filter((outcome) => outcome.ok && outcome.kind === "admitted");
    expect(admitted).toHaveLength(1);
    const loser = left.ok && left.kind === "admitted" ? right : left;
    expect(loser).toEqual({ ok: false, reason: "consumed" });

    const status = await ledger.status("req-1", now + 2);
    expect(status?.lease).toMatchObject({ state: "consumed", remainingUses: 0 });
    expect(status?.attempts).toHaveLength(1);
    expect(fixture.keys().filter((key) => key.includes('"attempt"'))).toHaveLength(1);
    fixture.close();
  });

  test("dedupe and unresolved receipts survive closing and reopening the database", async () => {
    const directory = await mkdtemp(join(tmpdir(), "vault-durable-ledger-"));
    const file = join(directory, "ledger.sqlite");
    try {
      let fixture = openSqliteStorage(file);
      let ledger = createDelegationLedger(
        createKeyValueDelegationStore(fixture.storage, { scope: SCOPE }),
      );
      expect((await ledger.issue({ id: "req-1", binding: binding(), now })).ok).toBe(true);
      await approveRequest(ledger);
      const admitted = await ledger.admit({
        requestId: "req-1",
        operationId: "op-1",
        attemptId: "att-1",
        now: now + 1,
        current: current(),
      });
      expect(admitted.ok && admitted.kind).toBe("admitted");
      fixture.close();

      fixture = openSqliteStorage(file);
      ledger = createDelegationLedger(
        createKeyValueDelegationStore(fixture.storage, { scope: SCOPE }),
      );
      const interrupted = await ledger.status("req-1", now + 2);
      expect(interrupted?.request.state).toBe("approved");
      expect(interrupted?.lease).toMatchObject({ state: "consumed", remainingUses: 0 });
      expect(interrupted?.attempts).toHaveLength(1);
      expect(interrupted?.unresolved[0]).toMatchObject({
        id: "att-1",
        operationId: "op-1",
        state: "admitted",
      });

      const replay = await ledger.admit({
        requestId: "req-1",
        operationId: "op-1",
        attemptId: "att-2",
        now: now + 2,
        current: current(),
      });
      expect(replay).toMatchObject({
        ok: true,
        kind: "replay",
        attempt: { id: "att-1", state: "admitted" },
      });
      expect((await ledger.status("req-1", now + 2))?.attempts).toHaveLength(1);

      const finished = await ledger.finish({
        requestId: "req-1",
        attemptId: "att-1",
        state: "succeeded",
        now: now + 3,
      });
      expect(finished.ok).toBe(true);
      fixture.close();

      fixture = openSqliteStorage(file);
      ledger = createDelegationLedger(
        createKeyValueDelegationStore(fixture.storage, { scope: SCOPE }),
      );
      const durable = await ledger.status("req-1", now + 4);
      expect(durable?.unresolved).toHaveLength(0);
      expect(durable?.attempts[0]).toMatchObject({ state: "succeeded", finishedAt: now + 3 });
      const replayAfterFinish = await ledger.admit({
        requestId: "req-1",
        operationId: "op-1",
        attemptId: "att-3",
        now: now + 4,
        current: current(),
      });
      expect(replayAfterFinish).toMatchObject({
        ok: true,
        kind: "replay",
        attempt: { id: "att-1", state: "succeeded" },
      });
      expect(await ledger.history(now + 4)).toHaveLength(1);
      fixture.close();
    } finally {
      await rm(directory, { recursive: true, force: true });
    }
  });

  test("host recheckCurrent runs inside approval and admission transactions and refuses stale revisions", async () => {
    const fixture = openSqliteStorage();
    await fixture.storage.put("host:connection", { revision: "rev-1" });
    let checks = 0;
    let checksInsideTransaction = 0;
    const store: DelegationStorePort = createKeyValueDelegationStore(fixture.storage, {
      scope: SCOPE,
      recheckCurrent: async (bound, txn) => {
        checks += 1;
        if (fixture.isInTransaction()) checksInsideTransaction += 1;
        const metadata = await txn.get<{ revision: string }>("host:connection");
        if (!metadata || metadata.revision !== bound.credentialRevision) return null;
        return {
          identity: { ...bound.identity },
          credentialRevision: metadata.revision,
          policyRevision: bound.policyRevision,
          credentialExpiresAt: bound.credentialExpiresAt ?? null,
        };
      },
    });
    const ledger = createDelegationLedger(store);
    expect((await ledger.issue({ id: "req-1", binding: binding(), now })).ok).toBe(true);

    await fixture.storage.put("host:connection", { revision: "rev-2" });
    expect(await ledger.decide({
      requestId: "req-1",
      approverId: "owner-1",
      decision: "approve",
      leaseId: "lease-1",
      now,
      current: current(),
    })).toEqual({ ok: false, reason: "stale" });
    expect(checks).toBe(1);
    expect(checksInsideTransaction).toBe(1);
    expect((await ledger.status("req-1", now))?.request.state).toBe("pending");

    await fixture.storage.put("host:connection", { revision: "rev-1" });
    await approveRequest(ledger);
    await fixture.storage.put("host:connection", { revision: "rev-2" });
    expect(await ledger.admit({
      requestId: "req-1",
      operationId: "op-1",
      attemptId: "att-1",
      now: now + 1,
      current: current(),
    })).toEqual({ ok: false, reason: "stale" });
    const afterStale = await ledger.status("req-1", now + 2);
    expect(afterStale?.lease).toMatchObject({ state: "active", remainingUses: 1 });
    expect(afterStale?.attempts).toHaveLength(0);

    await fixture.storage.put("host:connection", { revision: "rev-1" });
    const admitted = await ledger.admit({
      requestId: "req-1",
      operationId: "op-1",
      attemptId: "att-1",
      now: now + 2,
      current: current(),
    });
    expect(admitted.ok && admitted.kind).toBe("admitted");
    expect(checks).toBe(4);
    expect(checksInsideTransaction).toBe(4);
    fixture.close();
  });

  test("a matching storage revision cannot replace caller identity or extend expiry", async () => {
    const fixture = openSqliteStorage();
    const ledger = createDelegationLedger(createKeyValueDelegationStore(fixture.storage, {
      scope: SCOPE,
      recheckCurrent: () => current(),
    }));
    try {
      await ledger.issue({ id: "req", binding: binding(), now });
      const other = current({ identity: { ...current().identity, sessionId: "other" } });
      const decision = { requestId: "req", approverId: "owner-1", decision: "approve" as const, leaseId: "lease", now };
      const denied = { ok: false, reason: "binding_mismatch" };
      expect(await ledger.decide({ ...decision, current: other })).toEqual(denied);
      const granted = await ledger.decide({ ...decision, current: current({ credentialExpiresAt: now + 500 }) });
      expect(granted.ok && granted.value.lease?.expiresAt).toBe(now + 500);
      const use = { requestId: "req", operationId: "op", attemptId: "att", now: now + 1 };
      expect(await ledger.admit({ ...use, current: other })).toEqual(denied);
      expect(await ledger.admit({ ...use, current: current() })).toMatchObject({ kind: "admitted" });
      expect(await ledger.admit({ ...use, current: other })).toEqual(denied);
    } finally {
      fixture.close();
    }
  });

  test("a failed write rolls back the debit and the retry admits once", async () => {
    const fixture = openSqliteStorage();
    const ledger = createDelegationLedger(
      createKeyValueDelegationStore(fixture.storage, { scope: SCOPE }),
    );
    expect((await ledger.issue({ id: "req-1", binding: binding(), now })).ok).toBe(true);
    await approveRequest(ledger);

    fixture.failNextPutMatching('"attempt"');
    await expect(ledger.admit({
      requestId: "req-1",
      operationId: "op-1",
      attemptId: "att-1",
      now: now + 1,
      current: current(),
    })).rejects.toThrow("injected storage put failure");

    const rolledBack = await ledger.status("req-1", now + 2);
    expect(rolledBack?.lease).toMatchObject({ state: "active", remainingUses: 1 });
    expect(rolledBack?.attempts).toHaveLength(0);
    expect(fixture.keys().filter((key) => key.includes('"lease"'))).toHaveLength(1);

    const retried = await ledger.admit({
      requestId: "req-1",
      operationId: "op-1",
      attemptId: "att-1",
      now: now + 2,
      current: current(),
    });
    expect(retried.ok && retried.kind).toBe("admitted");
    const committed = await ledger.status("req-1", now + 3);
    expect(committed?.lease).toMatchObject({ state: "consumed", remainingUses: 0 });
    expect(committed?.attempts).toHaveLength(1);
    fixture.close();
  });

  test("a throwing host revision check rolls back before dispatch", async () => {
    const fixture = openSqliteStorage();
    let unavailable = false;
    const ledger = createDelegationLedger(createKeyValueDelegationStore(fixture.storage, {
      scope: SCOPE,
      recheckCurrent: () => {
        if (unavailable) throw new Error("authority unavailable");
        return current();
      },
    }));
    expect((await ledger.issue({ id: "req-1", binding: binding(), now })).ok).toBe(true);
    await approveRequest(ledger);
    unavailable = true;
    await expect(ledger.admit({
      requestId: "req-1",
      operationId: "op-1",
      attemptId: "att-1",
      now: now + 1,
      current: current(),
    })).rejects.toThrow("authority unavailable");
    const rolledBack = await ledger.status("req-1", now + 2);
    expect(rolledBack?.lease).toMatchObject({ state: "active", remainingUses: 1 });
    expect(rolledBack?.attempts).toHaveLength(0);

    unavailable = false;
    const retried = await ledger.admit({
      requestId: "req-1",
      operationId: "op-1",
      attemptId: "att-1",
      now: now + 2,
      current: current(),
    });
    expect(retried.ok && retried.kind).toBe("admitted");
    fixture.close();
  });

  test("refuses nontransactional storage and invalid options without fallback", () => {
    const records = new Map<string, unknown>();
    const plain = {
      async get<T>(key: string) { return records.get(key) as T | undefined; },
      async put(key: string, value: unknown) { records.set(key, value); },
      async delete(key: string) { return records.delete(key); },
      async list<T>() { return new Map<string, T>(); },
    };
    expect(() => createKeyValueDelegationStore(plain as never, { scope: SCOPE })).toThrow(/transaction/);
    const fixture = openSqliteStorage();
    const invalidOptions: unknown[] = [
      null,
      { scope: "" },
      { scope: "tenant\n:agent" },
      { scope: SCOPE, prefix: "" },
      { scope: SCOPE, prefix: "prefix\n" },
      { scope: SCOPE, recheckCurrent: "not-a-function" },
    ];
    for (const options of invalidOptions) {
      expect(() => createKeyValueDelegationStore(fixture.storage, options as never)).toThrow(TypeError);
    }
    fixture.close();
  });
});
