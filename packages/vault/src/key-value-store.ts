import { parseCiphertext } from "./encryption.js";
import { vaultStoreOperation } from "./store-span.js";
import type { SecretMetadata, VaultStore } from "./vault.js";

/** Structural subset of Durable Object storage used by the ciphertext adapter. */
export interface VaultKeyValueStorage {
  get<T>(key: string): Promise<T | undefined>;
  put(key: string, value: unknown): Promise<void>;
  delete(key: string): Promise<boolean>;
  list<T>(options: { prefix: string }): Promise<Map<string, T>>;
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
): VaultStore {
  const recordKey = (workspaceId: string, key: string) => JSON.stringify([prefix, workspaceId, key]);
  const workspacePrefix = (workspaceId: string) => `${JSON.stringify([prefix, workspaceId]).slice(0, -1)},`;

  function operation<T>(execute: () => Promise<T>): Promise<T> {
    return vaultStoreOperation("vault.key_value", execute);
  }

  return {
    get(workspaceId, key) {
      return operation(async () => {
        const entry = await storage.get<StoredSecret>(recordKey(workspaceId, key));
        return entry?.encryptedValue ?? null;
      });
    },
    set(workspaceId, key, encryptedValue) {
      return operation(async () => {
        const name = recordKey(workspaceId, key);
        const existing = await storage.get<StoredSecret>(name);
        const now = new Date().toISOString();
        await storage.put(name, {
          key,
          encryptedValue,
          createdAt: existing?.createdAt ?? now,
          updatedAt: now,
          lastUsedAt: existing?.lastUsedAt ?? null,
          expiresAt: existing?.expiresAt ?? null,
        } satisfies StoredSecret);
      });
    },
    delete(workspaceId, key) {
      return operation(async () => { await storage.delete(recordKey(workspaceId, key)); });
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
