import { parseCiphertext } from "./encryption.js";
import { vaultStoreOperation } from "./store-span.js";
import type { SecretMetadata, VaultStore } from "./vault.js";

/** Structural subset of Durable Object storage used by the ciphertext adapter. */
export interface VaultKeyValueStorage {
  get<T>(key: string): Promise<T | undefined>;
  put(key: string, value: unknown): Promise<void>;
  delete(key: string): Promise<boolean>;
  list<T>(options: { prefix: string }): Promise<Map<string, T>>;
  /**
   * Optional atomic unit, matching Durable Object storage. When present,
   * rotation reads and replaces a record inside one transaction so a
   * concurrent write cannot be lost.
   */
  transaction?<T>(closure: (txn: VaultKeyValueStorage) => Promise<T>): Promise<T>;
}

interface StoredSecret {
  key: string;
  encryptedValue: string;
  createdAt: string;
  updatedAt: string;
  lastUsedAt?: string | null;
  expiresAt?: string | null;
}

export function createKeyValueVaultStore(
  storage: VaultKeyValueStorage,
  prefix = "vault:",
  // Only for views already inside a transaction or an exclusive writer.
  access?: "serialized",
): VaultStore {
  const recordKey = (workspaceId: string, key: string) => JSON.stringify([prefix, workspaceId, key]);
  const workspacePrefix = (workspaceId: string) => `${JSON.stringify([prefix, workspaceId]).slice(0, -1)},`;

  function operation<T>(execute: () => Promise<T>): Promise<T> {
    return vaultStoreOperation("vault.key_value", execute);
  }

  function put(workspaceId: string, key: string, encryptedValue: string, expected?: string | null) {
    return operation(async () => {
      const name = recordKey(workspaceId, key);
      const write = async (view: VaultKeyValueStorage) => {
        const existing = await view.get<StoredSecret>(name);
        if (expected !== undefined && (existing ? existing.encryptedValue : null) !== expected) return false;
        const now = new Date().toISOString();
        await view.put(name, {
          ...existing,
          key,
          encryptedValue,
          createdAt: existing?.createdAt ?? now,
          updatedAt: now,
          lastUsedAt: existing?.lastUsedAt ?? null,
          expiresAt: existing?.expiresAt ?? null,
        } satisfies StoredSecret);
        return true;
      };
      return expected !== undefined && storage.transaction ? storage.transaction(write) : write(storage);
    });
  }

  return {
    get(workspaceId, key) {
      return operation(async () => {
        const entry = await storage.get<StoredSecret>(recordKey(workspaceId, key));
        return entry?.encryptedValue ?? null;
      });
    },
    async set(workspaceId, key, encryptedValue) {
      await put(workspaceId, key, encryptedValue);
    },
    insertIfAbsent: storage.transaction || access === "serialized"
      ? (workspaceId, key, encryptedValue) => put(workspaceId, key, encryptedValue, null)
      : undefined,
    delete(workspaceId, key) {
      return operation(async () => { await storage.delete(recordKey(workspaceId, key)); });
    },
    compareAndSet(workspaceId, key, expected, value) {
      return put(workspaceId, key, value, expected);
    },
    listMetadata(workspaceId, options) {
      return operation(async () => {
        const entries = await storage.list<StoredSecret>({ prefix: workspacePrefix(workspaceId) });
        return Array.from(entries.values())
          .filter(entry => options?.prefix === undefined || entry.key.startsWith(options.prefix))
          .map(entry => ({
            key: entry.key,
            keyRef: parseCiphertext(entry.encryptedValue).keyRef,
            createdAt: entry.createdAt,
            updatedAt: entry.updatedAt,
            lastUsedAt: entry.lastUsedAt ?? null,
            expiresAt: entry.expiresAt ?? null,
          } satisfies SecretMetadata));
      });
    },
  };
}
