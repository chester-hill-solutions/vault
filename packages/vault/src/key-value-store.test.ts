import { afterEach, describe, expect, it, setSystemTime, spyOn } from "bun:test";
import { trace } from "@opentelemetry/api";

import { createKeyValueVaultStore, type VaultKeyValueStorage } from "./key-value-store.js";
import { Vault } from "./vault.js";

function memoryStorage() {
  const records = new Map<string, unknown>();
  const storage: VaultKeyValueStorage = {
    async get<T>(key: string) { return structuredClone(records.get(key)) as T | undefined; },
    async put(key, value) { records.set(key, structuredClone(value)); },
    async delete(key) { return records.delete(key); },
    async list<T>({ prefix }: { prefix: string }) {
      return new Map([...records].filter(([key]) => key.startsWith(prefix))) as Map<string, T>;
    },
  };
  return { storage, records };
}

afterEach(() => setSystemTime());

describe("key/value vault store", () => {
  it("stores, lists, overwrites and deletes ciphertext without leaking it in metadata", async () => {
    const { storage, records } = memoryStorage();
    const store = createKeyValueVaultStore(storage);
    setSystemTime(new Date("2026-11-08T10:00:00Z"));
    await store.set("ws", "api", "v2:abcd1234:AAAA");
    setSystemTime(new Date("2026-11-08T11:00:00Z"));
    await store.set("ws", "api", "v2:abcd5678:BBBB");

    expect(await store.get("ws", "api")).toBe("v2:abcd5678:BBBB");
    const [stored] = records.values();
    expect(stored).toHaveProperty("encryptedValue", "v2:abcd5678:BBBB");
    expect(stored).not.toHaveProperty("keyRef");
    expect(await store.listMetadata("ws")).toEqual([{
      key: "api",
      keyRef: "abcd5678",
      createdAt: "2026-11-08T10:00:00.000Z",
      updatedAt: "2026-11-08T11:00:00.000Z",
      lastUsedAt: null,
      expiresAt: null,
    }]);
    await store.delete("ws", "api");
    await store.delete("ws", "api");
    expect(await store.get("ws", "api")).toBeNull();
    expect(await store.listMetadata("ws")).toEqual([]);
  });

  it("requires atomic storage for reader-first writes and checks absence inside the transaction", async () => {
    const { storage } = memoryStorage();
    const master = "ab".repeat(32);
    expect(() => new Vault(createKeyValueVaultStore(storage), master, "reader-first")).toThrow("atomic");
    const winner = new Vault(createKeyValueVaultStore(storage), master);
    const store = createKeyValueVaultStore({
      ...storage,
      async transaction(closure) {
        await winner.setSecret("ws", "api", "concurrent");
        return closure(storage);
      },
    });
    const reader = new Vault(store, master, "reader-first");
    await expect(reader.setSecret("ws", "api", "stale")).rejects.toMatchObject({ code: "VAULT_CONFLICT" });
    expect(await reader.getSecret("ws", "api")).toBe("concurrent");
    expect(await store.get("ws", "api")).toStartWith("v3:");
  });

  it("compare-and-set replaces only the matching ciphertext", async () => {
    const { storage } = memoryStorage();
    const store = createKeyValueVaultStore(storage);
    expect(await store.compareAndSet!("ws", "api", "v3:abcd1234:old", "v3:abcd1234:new")).toBe(false);
    await store.set("ws", "api", "v3:abcd1234:old");
    expect(await store.compareAndSet!("ws", "api", "v3:abcd1234:stale", "v3:abcd1234:new")).toBe(false);
    expect(await store.get("ws", "api")).toBe("v3:abcd1234:old");
    expect(await store.compareAndSet!("ws", "api", "v3:abcd1234:old", "v3:abcd1234:new")).toBe(true);
    expect(await store.get("ws", "api")).toBe("v3:abcd1234:new");
  });

  it("runs compare-and-set inside storage.transaction when the storage provides one", async () => {
    const { storage } = memoryStorage();
    let transactions = 0;
    const transactional: VaultKeyValueStorage = {
      ...storage,
      async transaction<T>(closure: (txn: VaultKeyValueStorage) => Promise<T>): Promise<T> {
        transactions += 1;
        return closure(storage);
      },
    };
    const store = createKeyValueVaultStore(transactional);
    await store.set("ws", "api", "v3:abcd1234:old");
    expect(await store.compareAndSet!("ws", "api", "v3:abcd1234:old", "v3:abcd1234:new")).toBe(true);
    expect(transactions).toBe(1);
    expect(await store.get("ws", "api")).toBe("v3:abcd1234:new");
  });

  it("reads old-shaped records with null timestamps and filters literal prefixes", async () => {
    const { storage, records } = memoryStorage();
    const store = createKeyValueVaultStore(storage);
    const createdAt = "2026-11-08T10:00:00.000Z";
    const updatedAt = "2026-11-08T11:00:00.000Z";
    records.set(JSON.stringify(["vault:", "ws", "provider:resend:apiKey"]), {
      key: "provider:resend:apiKey",
      encryptedValue: "v2:abcd1234:AAAA",
      createdAt,
      updatedAt,
    });
    records.set(JSON.stringify(["vault:", "ws", "provider:resendx:apiKey"]), {
      key: "provider:resendx:apiKey",
      encryptedValue: "v2:abcd1234:BBBB",
      createdAt,
      updatedAt,
    });

    expect(await store.listMetadata("ws", { prefix: "provider:resend:" })).toEqual([{
      key: "provider:resend:apiKey",
      keyRef: "abcd1234",
      createdAt,
      updatedAt,
      lastUsedAt: null,
      expiresAt: null,
    }]);
    expect(
      (await store.listMetadata("ws", { prefix: "provider:resendx:" })).map(entry => entry.key),
    ).toEqual(["provider:resendx:apiKey"]);
  });

  it("keeps delimiter-containing workspace and key names isolated", async () => {
    const { storage } = memoryStorage();
    const store = createKeyValueVaultStore(storage);
    await store.set("a", "b:c", "v2:abcd1234:AAAA");
    await store.set("a:b", "c", "v2:abcd1234:BBBB");
    await store.set('a\",\"b', "c", "v2:abcd1234:CCCC");
    await store.set("a", "", "v2:abcd1234:DDDD");
    await store.set("", "a", "v2:abcd1234:EEEE");
    await store.set("Élodie\n王", "\\\"\ud800", "v2:abcd1234:FFFF");

    expect(await store.get("a", "b:c")).toBe("v2:abcd1234:AAAA");
    expect(await store.get("a:b", "c")).toBe("v2:abcd1234:BBBB");
    expect(await store.get('a\",\"b', "c")).toBe("v2:abcd1234:CCCC");
    expect((await store.listMetadata("a")).map(entry => entry.key).sort()).toEqual(["", "b:c"]);
    expect((await store.listMetadata("a:b")).map(entry => entry.key)).toEqual(["c"]);
    expect(await store.get("", "a")).toBe("v2:abcd1234:EEEE");
    expect(await store.get("Élodie\n王", "\\\"\ud800")).toBe("v2:abcd1234:FFFF");
    await store.delete("a", "b:c");
    expect(await store.get("a:b", "c")).toBe("v2:abcd1234:BBBB");
  });

  it("keeps separate adapter namespaces isolated", async () => {
    const { storage } = memoryStorage();
    const first = createKeyValueVaultStore(storage, "a");
    const second = createKeyValueVaultStore(storage, "a:b");
    await first.set("b:c", "d", "v2:abcd1234:AAAA");
    await second.set("c", "d", "v2:abcd1234:BBBB");
    expect(await first.get("b:c", "d")).toBe("v2:abcd1234:AAAA");
    expect(await second.get("c", "d")).toBe("v2:abcd1234:BBBB");
    expect((await second.listMetadata("c")).map(entry => entry.key)).toEqual(["d"]);
  });

  it("stores only current v2 ciphertext and retains key rotation", async () => {
    const { storage, records } = memoryStorage();
    const store = createKeyValueVaultStore(storage);
    const first = new Vault(store, "a".repeat(64));
    await first.setSecret("ws", "api", "secret-before-rotation");
    const raw = JSON.stringify([...records.values()]);
    expect(raw).not.toContain("secret-before-rotation");
    expect(raw).toContain("v3:");
    expect(await first.getSecret("other", "api")).toBeNull();

    const rotated = new Vault(store, { activeKeyId: "next", keys: { previous: "a".repeat(64), next: "b".repeat(64) } });
    expect(await rotated.getSecret("ws", "api")).toBe("secret-before-rotation");
    expect(await rotated.reencryptWorkspace("ws")).toBe(1);
    const currentOnly = new Vault(store, "b".repeat(64));
    expect(await currentOnly.getSecret("ws", "api")).toBe("secret-before-rotation");
    expect(await new Vault(store, "c".repeat(64)).getSecret("ws", "missing")).toBeNull();
    await expect(new Vault(store, "c".repeat(64)).getSecret("ws", "api")).rejects.toThrow(/not in the keyring/);
  });

  it("propagates storage errors unchanged without completing a partial write", async () => {
    const { storage, records } = memoryStorage();
    const error = new Error("storage unavailable");
    const broken = createKeyValueVaultStore({
      ...storage,
      async get() { throw error; },
    });
    await expect(broken.set("ws", "api", "ciphertext")).rejects.toBe(error);
    await expect(broken.get("ws", "api")).rejects.toBe(error);
    expect(records.size).toBe(0);
  });

  it("propagates failed writes, deletes and metadata reads", async () => {
    const { storage } = memoryStorage();
    const error = new Error("write refused");
    const broken = createKeyValueVaultStore({
      ...storage,
      async put() { throw error; },
      async delete() { throw error; },
      async list() { throw error; },
    });
    await expect(broken.set("ws", "api", "ciphertext")).rejects.toBe(error);
    await expect(broken.delete("ws", "api")).rejects.toBe(error);
    await expect(broken.listMetadata("ws")).rejects.toBe(error);
    expect(await storage.get(JSON.stringify(["vault:", "ws", "api"]))).toBeUndefined();
  });

  it("performs storage work once when a tracing provider fails", async () => {
    const { storage } = memoryStorage();
    let writes = 0;
    const store = createKeyValueVaultStore({
      ...storage,
      async put(key, value) { writes++; await storage.put(key, value); },
    });
    const tracer = spyOn(trace, "getTracer").mockImplementation(() => { throw new Error("provider unavailable"); });
    try {
      await store.set("ws", "api", "ciphertext");
      expect(await store.get("ws", "api")).toBe("ciphertext");
      expect(writes).toBe(1);
    } finally {
      tracer.mockRestore();
    }
  });
});
