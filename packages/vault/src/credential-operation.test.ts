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
