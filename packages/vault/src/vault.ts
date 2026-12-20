import { SpanStatusCode, trace, type Span } from "@opentelemetry/api";

import { VaultError, VaultKeyError } from "./errors.js";
import {
  CIPHERTEXT_VERSION,
  decrypt,
  deriveWorkspaceKey,
  encryptForWrite,
  type VaultWriteMode,
  keyFingerprint,
  parseCiphertext,
  parseMasterKey,
  secretAssociatedData,
} from "./encryption.js";

export interface VaultEntry {
  id: string;
  workspaceId: string;
  key: string;
  encryptedValue: string;
  createdAt: string;
  updatedAt: string;
}

/**
 * What a store knows about a secret without revealing it.
 *
 * A settings screen can show that a credential is configured and when it last
 * changed without ever reading the value back.
 */
export interface SecretMetadata {
  key: string;
  keyRef: string;
  createdAt: string;
  updatedAt: string;
  lastUsedAt: string | null;
  expiresAt: string | null;
}

/**
 * Persistence for ciphertext. Implementations store the encrypted value
 * exactly as given and never see a plaintext secret.
 */
export interface VaultStore {
  get(workspaceId: string, key: string): Promise<string | null>;
  set(workspaceId: string, key: string, value: string): Promise<void>;
  /** Conditional insert for reader-first mode. Never replace a concurrent v3 write. */
  insertIfAbsent?(workspaceId: string, key: string, value: string): Promise<boolean>;
  delete(workspaceId: string, key: string): Promise<void>;
  listMetadata(
    workspaceId: string,
    options?: { prefix?: string },
  ): Promise<SecretMetadata[]>;
  /**
   * Atomically replace `expected` with `value`. Returns true only when the
   * stored ciphertext still equalled `expected`. Rotation uses this so a
   * concurrent credential update cannot be overwritten by an older plaintext.
   */
  compareAndSet?(
    workspaceId: string,
    key: string,
    expected: string,
    value: string,
  ): Promise<boolean>;
}

/**
 * Plaintext read access to workspace secrets.
 *
 * The method name differs from `VaultStore.get` so a ciphertext-level store
 * cannot be passed where decrypted secrets are expected.
 */
export interface SecretReader {
  getSecret(workspaceId: string, key: string): Promise<string | null>;
}

/**
 * Plaintext write access to workspace secrets.
 *
 * The method names deliberately differ from `VaultStore` so a ciphertext-level
 * store cannot be passed where decrypted secrets are expected.
 */
export interface SecretWriter {
  setSecret(workspaceId: string, key: string, value: string): Promise<void>;
  deleteSecret(workspaceId: string, key: string): Promise<void>;
  listSecrets(workspaceId: string): Promise<string[]>;
}

/** Plaintext read access to secret metadata, without revealing secret values. */
export interface SecretLister {
  listSecretMetadata(workspaceId: string): Promise<SecretMetadata[]>;
}

export type SecretStore = SecretReader & SecretWriter;

/**
 * A set of master keys, one of which is active.
 *
 * New secrets are encrypted with the active key. Secrets written under any
 * other key in the keyring stay readable, which is what makes a master key
 * rotation possible without downtime. The ids are labels for humans: a secret
 * names the key material that wrote it, not the label it had at the time.
 */
export interface VaultKeyring {
  /** Id of the key new secrets are encrypted with. */
  activeKeyId: string;
  /** Master keys by id. Each value is 64 hex characters (32 bytes). */
  keys: Record<string, string>;
}

const DEFAULT_KEY_ID = "default";

interface VaultKeyIndex {
  /** Fingerprint by the id the operator gave the key. */
  byId: Map<string, string>;
  /** Master key material by fingerprint. */
  byRef: Map<string, string>;
}

function normalizeKeyring(masterKey: string | VaultKeyring): VaultKeyring {
  const candidate: Partial<VaultKeyring> =
    typeof masterKey === "string"
      ? { activeKeyId: DEFAULT_KEY_ID, keys: { [DEFAULT_KEY_ID]: masterKey } }
      : { activeKeyId: masterKey?.activeKeyId, keys: masterKey?.keys };

  if (!candidate.activeKeyId) {
    throw new VaultKeyError("Vault keyring needs an activeKeyId.");
  }
  if (!candidate.keys || typeof candidate.keys !== "object") {
    throw new VaultKeyError("Vault keyring needs a keys map of master keys.");
  }
  const keys = candidate.keys;
  for (const [id, hex] of Object.entries(keys)) {
    try {
      parseMasterKey(hex);
    } catch (error) {
      throw new VaultKeyError(
        `Master key "${id}" is invalid: ${(error as Error).message}`,
      );
    }
  }
  if (!keys[candidate.activeKeyId]) {
    throw new VaultKeyError(
      `Vault keyring has no master key for the active key id "${candidate.activeKeyId}".`,
    );
  }
  return { activeKeyId: candidate.activeKeyId, keys: { ...keys } };
}

/**
 * Per-workspace encrypted credential storage.
 *
 * Each workspace's secrets are encrypted with a key derived from the master
 * key and the workspace id, so one workspace's secrets cannot be read with
 * another workspace's key, and changing the master key invalidates every
 * secret written under the old one.
 */
export class Vault implements SecretStore, SecretLister {
  private readonly keyring: VaultKeyring;
  private index: VaultKeyIndex | null = null;

  constructor(
    private readonly store: VaultStore,
    masterKey: string | VaultKeyring,
    private readonly writeMode: VaultWriteMode = "v3",
  ) {
    if (writeMode !== "v3" && writeMode !== "reader-first") throw new TypeError("Invalid Vault write mode");
    if (writeMode === "reader-first" && (!store.insertIfAbsent || !store.compareAndSet)) {
      throw new VaultError("Reader-first mode requires atomic conditional writes.", "VAULT_CONFLICT");
    }
    this.keyring = normalizeKeyring(masterKey);
  }

  /** Id of the master key new secrets are encrypted with. */
  get activeKeyId(): string {
    return this.keyring.activeKeyId;
  }

  async getSecret(workspaceId: string, key: string): Promise<string | null> {
    const stored = await this.store.get(workspaceId, key);
    if (!stored) return null;
    const { keyRef } = parseCiphertext(stored);
    return decrypt(
      stored,
      await this.workspaceKey(workspaceId, keyRef),
      secretAssociatedData(workspaceId, key),
    );
  }

  async setSecret(workspaceId: string, key: string, value: string): Promise<void> {
    const activeKeyId = this.keyring.activeKeyId;
    const activeRef = await this.refFor(activeKeyId);
    const previous = this.writeMode === "reader-first" ? await this.store.get(workspaceId, key) : null;
    const encrypted = await encryptForWrite(
      value,
      await this.workspaceKey(workspaceId, activeRef),
      activeRef,
      { mode: this.writeMode, previous },
      secretAssociatedData(workspaceId, key),
    );
    if (this.writeMode === "v3") return this.store.set(workspaceId, key, encrypted);
    const written = previous === null
      ? await this.store.insertIfAbsent?.(workspaceId, key, encrypted)
      : await this.store.compareAndSet?.(workspaceId, key, previous, encrypted);
    if (!written) throw new VaultError("Reader-first write requires an unchanged row and conditional storage.", "VAULT_CONFLICT");
  }

  async deleteSecret(workspaceId: string, key: string): Promise<void> {
    await this.store.delete(workspaceId, key);
  }

  async listSecrets(workspaceId: string): Promise<string[]> {
    const metadata = await this.store.listMetadata(workspaceId);
    return metadata.map(entry => entry.key);
  }

  /** Describes the secrets a workspace holds, without revealing any of them. */
  async listSecretMetadata(workspaceId: string): Promise<SecretMetadata[]> {
    return this.store.listMetadata(workspaceId);
  }

  /**
   * Re-encrypts one secret under the active master key.
   *
   * Returns false when the secret is missing or already current under the
   * active key. Outside reader-first mode, v2 upgrades to bound v3 even
   * when they already name the active key. When the store supports
   * compare-and-set, a concurrent write wins and rotation retries against the
   * new value instead of overwriting it.
   */
  async reencryptSecret(workspaceId: string, key: string): Promise<boolean> {
    const activeRef = await this.refFor(this.keyring.activeKeyId);
    const MAX_ATTEMPTS = 8;
    for (let attempt = 0; attempt < MAX_ATTEMPTS; attempt++) {
      const stored = await this.store.get(workspaceId, key);
      if (!stored) return false;
      const { keyRef, version } = parseCiphertext(stored);
      if (keyRef === activeRef && (this.writeMode === "reader-first" || version === CIPHERTEXT_VERSION)) return false;
      const plaintext = await decrypt(
        stored,
        await this.workspaceKey(workspaceId, keyRef),
        secretAssociatedData(workspaceId, key),
      );
      const next = await encryptForWrite(
        plaintext,
        await this.workspaceKey(workspaceId, activeRef),
        activeRef,
        { mode: this.writeMode, previous: stored },
        secretAssociatedData(workspaceId, key),
      );
      if (!this.store.compareAndSet) {
        if (this.writeMode === "reader-first") throw new VaultError("Conditional storage required.", "VAULT_CONFLICT");
        await this.store.set(workspaceId, key, next);
        return true;
      }
      if (await this.store.compareAndSet(workspaceId, key, stored, next)) return true;
    }
    throw new VaultError(
      `Secret "${key}" kept changing while it was being re-encrypted. Retry the rotation.`,
      "VAULT_CONFLICT",
    );
  }

  /** Re-encrypts every secret held for a workspace. Returns how many changed. */
  async reencryptWorkspace(workspaceId: string): Promise<number> {
    const keys = await this.listSecrets(workspaceId);
    let migrated = 0;
    for (const key of keys) {
      if (await this.reencryptSecret(workspaceId, key)) migrated++;
    }
    return migrated;
  }

  private async workspaceKey(workspaceId: string, keyRef: string): Promise<CryptoKey> {
    const hex = (await this.keyIndex()).byRef.get(keyRef);
    if (!hex) {
      throw new VaultKeyError(
        `Secret was encrypted with master key ${keyRef}, which is not in the keyring. Add that master key to read it.`,
      );
    }
    return deriveWorkspaceKey(hex, workspaceId);
  }

  /** The reference a secret written with the given key id carries. */
  private async refFor(keyId: string): Promise<string> {
    const ref = (await this.keyIndex()).byId.get(keyId);
    if (!ref) {
      throw new VaultKeyError(
        `Vault keyring has no master key for "${keyId}".`,
      );
    }
    return ref;
  }

  /**
   * The keyring's keys, indexed both by the id the operator gave them and by
   * the reference a secret carries. Built once, on first use.
   */
  private async keyIndex(): Promise<VaultKeyIndex> {
    if (!this.index) {
      const byId = new Map<string, string>();
      const byRef = new Map<string, string>();
      for (const [id, hex] of Object.entries(this.keyring.keys)) {
        const ref = await keyFingerprint(hex);
        byId.set(id, ref);
        byRef.set(ref, hex);
      }
      this.index = { byId, byRef };
    }
    return this.index;
  }
}

export function createInMemoryVaultStore(): VaultStore {
  const store = new Map<
    string,
    Map<
      string,
      {
        value: string;
        createdAt: string;
        updatedAt: string;
        lastUsedAt: string | null;
        expiresAt: string | null;
      }
    >
  >();
  function operation<T>(execute: () => Promise<T>): Promise<T> {
    let work: Promise<T> | undefined;
    const run = async (span?: Span): Promise<T> => {
      try {
        const value = await execute();
        try {
          span?.setStatus({ code: SpanStatusCode.OK });
        } catch {
          /* telemetry is best effort */
        }
        return value;
      } catch (error) {
        try {
          span?.setStatus({ code: SpanStatusCode.ERROR });
        } catch {
          /* preserve the store error */
        }
        throw error;
      } finally {
        try {
          span?.end();
        } catch {
          /* telemetry cannot change the outcome */
        }
      }
    };

    try {
      const pending = trace
        .getTracer("@chester-hill-solutions/vault")
        .startActiveSpan(
          "vault.memory_store",
          span => (work ??= Promise.resolve().then(() => run(span))),
        );
      if (pending !== work) void Promise.resolve(pending).catch(() => {});
    } catch {
      /* preserve store access when tracing is unavailable */
    }

    return (work ??= Promise.resolve().then(() => run()));
  }

  function put(workspaceId: string, key: string, value: string) {
    if (!store.has(workspaceId)) store.set(workspaceId, new Map());
    const secrets = store.get(workspaceId)!;
    const existing = secrets.get(key);
    const now = new Date().toISOString();
    secrets.set(key, {
      value,
      createdAt: existing?.createdAt ?? now,
      updatedAt: now,
      lastUsedAt: existing?.lastUsedAt ?? null,
      expiresAt: existing?.expiresAt ?? null,
    });
  }

  return {
    get(workspaceId, key) {
      return operation(async () => store.get(workspaceId)?.get(key)?.value ?? null);
    },
    set(workspaceId, key, value) {
      return operation(async () => put(workspaceId, key, value));
    },
    insertIfAbsent(workspaceId, key, value) {
      return operation(async () => {
        if (store.get(workspaceId)?.has(key)) return false;
        put(workspaceId, key, value);
        return true;
      });
    },
    delete(workspaceId, key) {
      return operation(async () => {
        store.get(workspaceId)?.delete(key);
      });
    },
    compareAndSet(workspaceId, key, expected, next) {
      return operation(async () => {
        const secrets = store.get(workspaceId);
        const existing = secrets?.get(key);
        if (!secrets || !existing || existing.value !== expected) return false;
        secrets.set(key, {
          ...existing,
          value: next,
          updatedAt: new Date().toISOString(),
        });
        return true;
      });
    },
    listMetadata(workspaceId, options) {
      return operation(async () =>
        Array.from(store.get(workspaceId)?.entries() ?? [])
          .filter(([key]) => options?.prefix === undefined || key.startsWith(options.prefix))
          .map(([key, entry]) => ({
            key,
            keyRef: parseCiphertext(entry.value).keyRef,
            createdAt: entry.createdAt,
            updatedAt: entry.updatedAt,
            lastUsedAt: entry.lastUsedAt,
            expiresAt: entry.expiresAt,
          })),
      );
    },
  };
}
