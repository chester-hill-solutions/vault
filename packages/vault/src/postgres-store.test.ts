import { afterAll, beforeAll, describe, expect, it, spyOn } from "bun:test";
import { trace } from "@opentelemetry/api";
import { createTestDb, type PGlite } from "@chester-hill-solutions/pglite";

import { Vault } from "./vault.js";
import { createPostgresVaultStore, vaultSecrets } from "./postgres-store.js";
import { VAULT_DDL } from "./ddl.js";
import { keyFingerprint } from "./encryption.js";

const TEST_MASTER_KEY = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const testSchema = { vaultSecrets };

// One database for the whole run. Opening a PGlite instance per test was enough to push the
// first test past Bun's five-second timeout, and a timed-out test leaves global state behind.
let pglite: PGlite;
let db: typeof testSchema;

beforeAll(async () => {
  const created = await createTestDb({ ddl: VAULT_DDL, schema: testSchema });
  pglite = created.pglite;
  db = created.db as typeof testSchema;
});

afterAll(async () => {
  await pglite.close();
});

describe("createPostgresVaultStore", () => {
  it("stores and retrieves encrypted secrets via Vault", async () => {
    const vault = new Vault(createPostgresVaultStore(db), TEST_MASTER_KEY);

    await vault.setSecret("ws-store", "resend-api-key", "re_abc123");

    expect(await vault.getSecret("ws-store", "resend-api-key")).toBe("re_abc123");
  });

  it("returns null for missing key", async () => {
    const vault = new Vault(createPostgresVaultStore(db), TEST_MASTER_KEY);

    expect(await vault.getSecret("ws-store", "missing")).toBeNull();
  });

  it("upserts on duplicate workspace + key", async () => {
    const vault = new Vault(createPostgresVaultStore(db), TEST_MASTER_KEY);

    await vault.setSecret("ws-upsert", "api-key", "first");
    await vault.setSecret("ws-upsert", "api-key", "second");

    expect(await vault.getSecret("ws-upsert", "api-key")).toBe("second");
  });

  it("deletes secrets", async () => {
    const vault = new Vault(createPostgresVaultStore(db), TEST_MASTER_KEY);
    await vault.setSecret("ws-delete", "key", "value");

    await vault.deleteSecret("ws-delete", "key");

    expect(await vault.getSecret("ws-delete", "key")).toBeNull();
  });

  it("isolates workspaces", async () => {
    const vault = new Vault(createPostgresVaultStore(db), TEST_MASTER_KEY);

    await vault.setSecret("ws-iso-1", "secret", "value1");
    await vault.setSecret("ws-iso-2", "secret", "value2");

    expect(await vault.getSecret("ws-iso-1", "secret")).toBe("value1");
    expect(await vault.getSecret("ws-iso-2", "secret")).toBe("value2");
  });

  it("lists keys for a workspace", async () => {
    const vault = new Vault(createPostgresVaultStore(db), TEST_MASTER_KEY);

    await vault.setSecret("ws-list", "key-b", "val2");
    await vault.setSecret("ws-list", "key-a", "val1");

    expect((await vault.listSecrets("ws-list")).sort()).toEqual(["key-a", "key-b"]);
  });

  it("compare-and-set replaces only the matching ciphertext", async () => {
    const store = createPostgresVaultStore(db);
    expect(await store.compareAndSet!("ws-cas", "api", "v3:a:old", "v3:a:new")).toBe(false);
    await store.set("ws-cas", "api", "v3:a:old");
    expect(await store.compareAndSet!("ws-cas", "api", "v3:a:stale", "v3:a:new")).toBe(false);
    expect(await store.get("ws-cas", "api")).toBe("v3:a:old");
    expect(await store.compareAndSet!("ws-cas", "api", "v3:a:old", "v3:a:new")).toBe(true);
    expect(await store.get("ws-cas", "api")).toBe("v3:a:new");
  });

  it("stores ciphertext rather than plaintext", async () => {
    const vault = new Vault(createPostgresVaultStore(db), TEST_MASTER_KEY);

    await vault.setSecret("ws-cipher", "api-key", "re_abc123");

    const stored = await createPostgresVaultStore(db).get("ws-cipher", "api-key");
    expect(stored).not.toContain("re_abc123");
    expect(stored).toStartWith("v3:");
  });

  it("describes a secret without its value", async () => {
    const vault = new Vault(createPostgresVaultStore(db), TEST_MASTER_KEY);

    await vault.setSecret("ws-meta", "api-key", "re_abc123");
    const [metadata] = await vault.listSecretMetadata("ws-meta");

    expect(metadata).toMatchObject({
      key: "api-key",
      keyRef: await keyFingerprint(TEST_MASTER_KEY),
      lastUsedAt: null,
      expiresAt: null,
    });
    expect(new Date(metadata.createdAt).toString()).not.toBe("Invalid Date");
    expect(new Date(metadata.updatedAt).toString()).not.toBe("Invalid Date");
    expect(JSON.stringify(metadata)).not.toContain("re_abc123");
  });

  it("filters metadata by literal prefixes, including SQL LIKE characters", async () => {
    const vault = new Vault(createPostgresVaultStore(db), TEST_MASTER_KEY);
    const workspaceId = "ws-prefix";
    for (const key of [
      "provider:resend:apiKey",
      "provider:resendx:apiKey",
      "api%key",
      "apiXkey",
      "api_key",
      "api\\key",
    ]) {
      await vault.setSecret(workspaceId, key, `value-for-${key}`);
    }
    const store = createPostgresVaultStore(db);

    expect(
      (await store.listMetadata(workspaceId, { prefix: "provider:resend:" })).map(({ key }) => key),
    ).toEqual(["provider:resend:apiKey"]);
    expect(
      (await store.listMetadata(workspaceId, { prefix: "api%" })).map(({ key }) => key),
    ).toEqual(["api%key"]);
    expect(
      (await store.listMetadata(workspaceId, { prefix: "api_" })).map(({ key }) => key),
    ).toEqual(["api_key"]);
    expect(
      (await store.listMetadata(workspaceId, { prefix: "api\\" })).map(({ key }) => key),
    ).toEqual(["api\\key"]);
  });

  it("moves the updated time when a secret is overwritten", async () => {
    const vault = new Vault(createPostgresVaultStore(db), TEST_MASTER_KEY);

    await vault.setSecret("ws-meta2", "api-key", "first");
    const before = (await vault.listSecretMetadata("ws-meta2"))[0];
    await vault.setSecret("ws-meta2", "api-key", "second");
    const after = (await vault.listSecretMetadata("ws-meta2"))[0];

    expect(after.createdAt).toBe(before.createdAt);
    expect(new Date(after.updatedAt).getTime()).toBeGreaterThanOrEqual(
      new Date(before.updatedAt).getTime(),
    );
  });

  it("preserves results and database errors when tracing is unavailable", async () => {
    const tracer = spyOn(trace, "getTracer").mockImplementation(() => {
      throw new Error("provider unavailable");
    });
    const error = new Error("database unavailable");
    const failingDb = new Proxy(db, {
      get(target, property, receiver) {
        if (property === "select") return () => { throw error; };
        return Reflect.get(target, property, receiver);
      },
    });
    try {
      const store = createPostgresVaultStore(db);
      await store.set("ws-tracing-fallback", "api", "v2:abcd1234:AAAA");
      expect(await store.get("ws-tracing-fallback", "api")).toBe("v2:abcd1234:AAAA");

      await expect(
        createPostgresVaultStore(failingDb).get("ws-tracing-fallback", "api"),
      ).rejects.toBe(error);
    } finally {
      tracer.mockRestore();
    }
  });
});
