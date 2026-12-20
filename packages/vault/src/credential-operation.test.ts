import { expect, it, spyOn } from "bun:test";
import {
  createCredentialOperation,
  createInMemoryVaultStore,
  Vault,
  type CredentialOperationAudit,
  type CredentialOperationOptions,
} from "./core.js";

const request = {
  actorId: "user-42", workspaceId: "tenant:agent",
  operation: "repository.inspect", credentialRef: "connection.token",
  resource: "team/project", revision: "v1",
};
const secret = "synthetic-private-value";
const fail = () => { throw new Error(secret); };

function fixture(overrides: Partial<CredentialOperationOptions<unknown>> = {}) {
  const events: CredentialOperationAudit[] = [];
  const grant = { ...request, expiresAt: Date.now() + 30_000 };
  const calls: string[] = [];
  const options: CredentialOperationOptions<unknown> = {
    vault: { async getSecret() { calls.push("read"); return secret; } },
    grant,
    audit: event => { events.push(event); },
    authorize: () => { calls.push("authorize"); return true; },
    execute: async () => { calls.push("execute"); return { connected: true }; },
    ...overrides,
  };
  return { calls, events, grant, options, use: createCredentialOperation(options) };
}

it("uses only the captured workspace, handler and revision with a real encrypted Vault", async () => {
  const vault = new Vault(createInMemoryVaultStore(), "a1".repeat(32));
  await vault.setSecret(request.workspaceId, request.credentialRef, secret);
  const op = fixture({ vault, execute: async token => token === secret });
  op.options.execute = fail;
  op.options.authorize = fail;
  op.grant.workspaceId = "other";
  op.grant.revision = "v2";

  expect(await op.use(request)).toEqual({ ok: true, value: true });
  expect(op.calls).toEqual(["authorize", "authorize"]);
  expect(op.events.map(e => e.outcome)).toEqual(["attempt", "ok"]);
  for (const event of op.events) {
    expect(event).toEqual({
      actorId: "user-42", workspaceId: "tenant:agent", operation: "repository.inspect",
      revision: "v1", outcome: expect.any(String), at: expect.any(Number),
    });
  }
});

it.each(Object.keys(request))("refuses mismatched %s before reading", async field => {
  const op = fixture();
  expect(await op.use({ ...request, [field]: secret })).toEqual({ ok: false, reason: "denied" });
  expect(op.calls).toEqual([]);
  expect(JSON.stringify(op.events)).not.toContain(secret);
});

it("refuses extra fields, inherited properties and accessors without executing them", async () => {
  const op = fixture();
  const malicious = Object.defineProperty({ ...request }, "operation", { get: fail });
  for (const candidate of [{ ...request, extra: secret }, Object.create(request), malicious]) {
    expect(await op.use(candidate)).toEqual({ ok: false, reason: "denied" });
  }
  expect(op.calls).toEqual([]);
});

it("rejects invalid grants and expires exactly at the deadline", async () => {
  for (const invalid of [{ actorId: "" }, { resource: "a\nb" }, { expiresAt: Infinity }]) {
    expect(() => fixture({ grant: { ...request, expiresAt: 1, ...invalid } })).toThrow(TypeError);
  }
  const op = fixture({ grant: { ...request, expiresAt: Date.now() } });
  expect(await op.use(request)).toEqual({ ok: false, reason: "denied" });
  expect(op.calls).toEqual([]);
});

it("checks time again after asynchronous authorization", async () => {
  const now = spyOn(Date, "now").mockReturnValue(100);
  try {
    const op = fixture({
      grant: { ...request, expiresAt: 200 },
      vault: { async getSecret() { now.mockReturnValue(200); return secret; } },
    });
    expect(await op.use(request)).toEqual({ ok: false, reason: "denied" });
    expect(op.calls).toEqual(["authorize", "authorize"]);
  } finally {
    now.mockRestore();
  }
});

it("does not treat a truthy result or a rejected authority check as approval", async () => {
  for (const authorize of [() => false, () => "yes" as unknown as boolean, fail]) {
    const op = fixture({ authorize });
    const result = await op.use(request);
    expect(result.ok).toBe(false);
    expect(op.calls).toEqual([]);
    expect(JSON.stringify({ result, events: op.events })).not.toContain(secret);
  }
});

it("blocks rotation while reading, even if caller and original grant still match", async () => {
  let current = "v1";
  const op = fixture({
    authorize: async grant => grant.revision === current,
    vault: { async getSecret() { current = "v2"; return secret; } },
  });
  expect(await op.use(request)).toEqual({ ok: false, reason: "denied" });
  expect(op.calls).toEqual([]);
  expect(op.events.map(e => e.outcome)).toEqual(["attempt", "denied"]);
});

it("requires a working audit sink before use and a nonempty credential", async () => {
  for (const options of [{ audit: fail }, { vault: { getSecret: fail } }, { vault: { getSecret: async () => null } }]) {
    const op = fixture(options);
    expect(await op.use(request)).toEqual({ ok: false, reason: "unavailable" });
    expect(op.calls).not.toContain("execute");
    expect(JSON.stringify(op.events)).not.toContain(secret);
  }
});

it("does not leak a raw return, thrown cause or uncertain dispatch through the result or audit", async () => {
  for (const execute of [async (token: string) => token, fail]) {
    const op = fixture({ execute });
    expect(await op.use(request)).toEqual({ ok: false, reason: "uncertain" });
    expect(op.events.map(e => e.outcome)).toEqual(["attempt", "uncertain"]);
    expect(JSON.stringify(op.events)).not.toContain(secret);
  }
});

it("never repeats a dispatched call after an audit failure", async () => {
  const op = fixture({ audit: event => { if (event.outcome !== "attempt") fail(); } });
  expect(await op.use(request)).toEqual({ ok: false, reason: "uncertain" });
  expect(op.calls).toEqual(["authorize", "read", "authorize", "execute"]);
});

it("admits once after two authority checks and before the handler, then completes once", async () => {
  const trace: string[] = [];
  let debits = 0;
  const op = fixture({
    vault: { async getSecret() { trace.push("read"); return secret; } },
    authorize: () => { trace.push("authorize"); return true; },
    admission: {
      admit: (grant) => {
        trace.push("admit");
        debits += 1;
        expect(grant.credentialRef).toBe(request.credentialRef);
      },
      complete: (outcome, _grant, reason) => {
        trace.push("complete:" + outcome);
        expect(reason).toBeUndefined();
      },
    },
    execute: async () => { trace.push("execute"); return { connected: true }; },
  });
  expect(await op.use(request)).toEqual({ ok: true, value: { connected: true } });
  expect(trace).toEqual(["authorize", "read", "authorize", "admit", "execute", "complete:succeeded"]);
  expect(debits).toBe(1);
  expect(op.events.map((event) => event.outcome)).toEqual(["attempt", "ok"]);
});

it("refuses before dispatch when final admission or receipt storage fails", async () => {
  let executed = 0;
  let completed = 0;
  const op = fixture({
    admission: {
      admit: () => { throw new Error(secret); },
      complete: () => { completed += 1; },
    },
    execute: async () => { executed += 1; return { connected: true }; },
  });
  expect(await op.use(request)).toEqual({ ok: false, reason: "unavailable" });
  expect(executed).toBe(0);
  expect(completed).toBe(0);
  expect(op.events.map((event) => event.outcome)).toEqual(["attempt", "unavailable"]);
  expect(JSON.stringify({ result: await op.use(request), events: op.events })).not.toContain(secret);
});

it("classifies a negative provider outcome as refused while keeping the safe result", async () => {
  const completed: Array<{ outcome: string; reason?: string }> = [];
  const op = fixture({
    admission: {
      admit: () => undefined,
      complete: (outcome, _grant, reason) => { completed.push({ outcome, ...(reason ? { reason } : {}) }); },
    },
    classify: (value) => (value as { accessible?: boolean }).accessible === true
      ? { outcome: "succeeded" }
      : { outcome: "refused", reason: "insufficient_scope" },
    execute: async () => ({ accessible: false, reason: "insufficient_scope" }),
  });
  expect(await op.use(request)).toEqual({
    ok: true,
    value: { accessible: false, reason: "insufficient_scope" },
  });
  expect(completed).toEqual([{ outcome: "refused", reason: "insufficient_scope" }]);
  expect(op.events.map((event) => event.outcome)).toEqual(["attempt", "ok"]);
});

it("completes uncertain exactly once when the handler throws after admission", async () => {
  const completed: string[] = [];
  let executed = 0;
  const op = fixture({
    admission: {
      admit: () => undefined,
      complete: (outcome) => { completed.push(outcome); },
    },
    execute: async () => { executed += 1; throw new Error(secret); },
  });
  expect(await op.use(request)).toEqual({ ok: false, reason: "uncertain" });
  expect(executed).toBe(1);
  expect(completed).toEqual(["uncertain"]);
  expect(op.events.map((event) => event.outcome)).toEqual(["attempt", "uncertain"]);
  expect(JSON.stringify(op.events)).not.toContain(secret);
});

it("returns uncertain without retry when the terminal attempt write fails", async () => {
  const completed: string[] = [];
  let executes = 0;
  const op = fixture({
    admission: {
      admit: () => undefined,
      complete: (outcome) => { completed.push(outcome); throw new Error("receipt write failed"); },
    },
    execute: async () => { executes += 1; return { connected: true }; },
  });
  expect(await op.use(request)).toEqual({ ok: false, reason: "uncertain" });
  expect(executes).toBe(1);
  expect(completed).toEqual(["succeeded"]);
  expect(op.events.map((event) => event.outcome)).toEqual(["attempt", "uncertain"]);
});

it("does not complete twice when audit fails after a durable completion", async () => {
  const completed: string[] = [];
  const op = fixture({
    admission: {
      admit: () => undefined,
      complete: (outcome) => { completed.push(outcome); },
    },
    audit: (event) => { if (event.outcome !== "attempt") fail(); },
  });
  expect(await op.use(request)).toEqual({ ok: false, reason: "uncertain" });
  expect(completed).toEqual(["succeeded"]);
  expect(op.calls).toEqual(["authorize", "read", "authorize", "execute"]);
});

it("marks an invalid classification uncertain and never returns a raw secret", async () => {
  const completed: Array<{ outcome: string; reason?: string }> = [];
  const op = fixture({
    admission: {
      admit: () => undefined,
      complete: (outcome, _grant, reason) => { completed.push({ outcome, ...(reason ? { reason } : {}) }); },
    },
    classify: () => { throw new Error(secret); },
    execute: async () => ({ connected: true }),
  });
  expect(await op.use(request)).toEqual({ ok: false, reason: "uncertain" });
  expect(completed).toEqual([{ outcome: "uncertain", reason: "classification_failed" }]);
  expect(op.events.map((event) => event.outcome)).toEqual(["attempt", "uncertain"]);
});

it("returns the existing status on a replayed operation ID without invoking the handler", async () => {
  let executed = 0;
  let completed = 0;
  let admitted = 0;
  const op = fixture({
    admission: {
      admit: () => {
        admitted += 1;
        return { kind: "replay", result: { ok: true, value: { accessible: true } } };
      },
      complete: () => { completed += 1; },
    },
    execute: async () => { executed += 1; return { connected: true }; },
  });
  expect(await op.use(request)).toEqual({ ok: true, value: { accessible: true } });
  expect(admitted).toBe(1);
  expect(executed).toBe(0);
  expect(completed).toBe(0);
  expect(op.events.map((event) => event.outcome)).toEqual(["attempt"]);
});

it("rejects malformed admission hooks at construction", () => {
  expect(() => fixture({ admission: null as never })).toThrow(TypeError);
  expect(() => fixture({ admission: { admit: () => true } as never })).toThrow(TypeError);
  expect(() => fixture({ classify: "yes" as never })).toThrow(TypeError);
});
