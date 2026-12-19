import type { PgDatabase } from "drizzle-orm/pg-core";
import type {
  VaultStore,
  VaultEntry,
  SecretStore,
  SecretReader,
  SecretWriter,
  SecretLister,
  SecretMetadata,
  VaultKeyring,
} from "./vault.js";
import { Vault, createInMemoryVaultStore } from "./vault.js";
import { createVault, type ScopedVault, type VaultSecretMetadata } from "./create-vault.js";
import { createPostgresVaultStore } from "./postgres-store.js";
import { createD1VaultStore, type D1DatabaseLike } from "./d1-store.js";
import { keyFingerprint } from "./encryption.js";
import {
  createKeyValueVaultStore,
  type VaultKeyValueStorage,
  createCredentialOperation,
  type CredentialOperationGrant,
  type CredentialOperationRequest,
  type CredentialOperationResult,
} from "./core.js";

declare const _db: PgDatabase<any>;

declare const store: VaultStore;
const _get: Promise<string | null> = store.get("ws", "key");
const _set: Promise<void> = store.set("ws", "key", "val");
const _del: Promise<void> = store.delete("ws", "key");
const _list: Promise<SecretMetadata[]> = store.listMetadata("ws");
const _filteredList: Promise<SecretMetadata[]> = store.listMetadata("ws", { prefix: "provider:" });
declare const metadata: SecretMetadata;
const _metadataKeyRef: string = metadata.keyRef;
const _lastUsedAt: string | null = metadata.lastUsedAt;
const _expiresAt: string | null = metadata.expiresAt;
void _get;
void _set;
void _del;
void _list;
void _filteredList;
void _metadataKeyRef;
void _lastUsedAt;
void _expiresAt;
const _vaultMetadata: VaultSecretMetadata = metadata;
void _vaultMetadata;

declare const vault: Vault;
const _vGet: Promise<string | null> = vault.getSecret("ws", "k");
const _vSet: Promise<void> = vault.setSecret("ws", "k", "v");
const _vDel: Promise<void> = vault.deleteSecret("ws", "k");
const _vList: Promise<string[]> = vault.listSecrets("ws");
const _vMetadata: Promise<import("./vault.js").SecretMetadata[]> = vault.listSecretMetadata("ws");
const _vReencrypt: Promise<boolean> = vault.reencryptSecret("ws", "k");
const _vReencryptAll: Promise<number> = vault.reencryptWorkspace("ws");
const _vKeyId: string = vault.activeKeyId;
void _vGet;
void _vSet;
void _vDel;
void _vList;
void _vMetadata;
void _vReencrypt;
void _vReencryptAll;
void _vKeyId;

// A Vault satisfies the plaintext-facing interface.
const _secretStore: SecretStore = vault;
void _secretStore;

declare const scopedVault: ScopedVault;
const _scopedRead: Promise<string | null> = scopedVault.getSecret("key");
const _scopedHas: Promise<boolean> = scopedVault.has("key");
const _scopedRequiredRead: Promise<string> =
  scopedVault.getSecretOrThrow("key");
const _scopedWrite: Promise<void> = scopedVault.setSecret("key", "value");
const _scopedDelete: Promise<void> = scopedVault.deleteSecret("key");
const _scopedList: Promise<string[]> = scopedVault.listSecrets({ prefix: "key" });
const _scopedMetadata = scopedVault.listSecretMetadata();
const _scopedRotate: Promise<boolean> = scopedVault.rotate("key");
void _scopedRead;
void _scopedHas;
void _scopedRequiredRead;
void _scopedWrite;
void _scopedDelete;
void _scopedList;
void _scopedMetadata;
void _scopedRotate;

// Scoped access closes over the workspace rather than accepting it per call.
// @ts-expect-error Scoped reads accept only the key.
scopedVault.getSecret("ws", "key");
// @ts-expect-error Scoped existence checks accept only the key.
scopedVault.has("ws", "key");
// @ts-expect-error Scoped required reads accept only the key.
scopedVault.getSecretOrThrow("ws", "key");
// @ts-expect-error Scoped writes accept only key and value.
scopedVault.setSecret("ws", "key", "value");
// @ts-expect-error Scoped deletes accept only the key.
scopedVault.deleteSecret("ws", "key");
// @ts-expect-error Scoped listing accepts only its optional filter.
scopedVault.listSecrets("ws");
// @ts-expect-error Scoped metadata listing accepts only its optional filter.
scopedVault.listSecretMetadata("ws");
// @ts-expect-error Scoped rotation accepts only the key.
scopedVault.rotate("ws", "key");
// @ts-expect-error Workspace identity is not exposed by a scoped vault.
scopedVault.workspaceId;

declare const factoryVault: ReturnType<typeof createVault>;
const _scopedFromFactory: ScopedVault = factoryVault.scope({
  workspaceId: "ws",
  grants: [{ prefix: "provider", actions: ["read"] }],
});
void _scopedFromFactory;

declare const settingsAccess: SecretWriter & SecretLister;
const _settingsList: Promise<string[]> = settingsAccess.listSecrets("ws");
const _settingsMetadata: Promise<import("./vault.js").SecretMetadata[]> =
  settingsAccess.listSecretMetadata("ws");
// @ts-expect-error Settings access must not expose plaintext reads.
settingsAccess.getSecret("ws", "key");
void _settingsList;
void _settingsMetadata;

// @ts-expect-error Ciphertext storage is not plaintext read access.
const _vaultStoreIsNotReader: SecretReader = store;

// The Vault accepts either a single master key or a keyring.
const _fromKey: Vault = new Vault(createInMemoryVaultStore(), "a".repeat(64));
const _fromKeyring: Vault = new Vault(createInMemoryVaultStore(), {
  activeKeyId: "k1",
  keys: { k1: "a".repeat(64), k2: "b".repeat(64) },
});
void _fromKey;
void _fromKeyring;

declare const keyring: VaultKeyring;
const _active: string = keyring.activeKeyId;
const _keys: Record<string, string> = keyring.keys;
void _active;
void _keys;

declare const entry: VaultEntry;
const _entryId: string = entry.id;
const _entryKey: string = entry.key;
const _entryEncrypted: string = entry.encryptedValue;
void _entryId;
void _entryKey;
void _entryEncrypted;

const _pgStore: VaultStore = createPostgresVaultStore(_db);
void _pgStore;

declare const d1: D1DatabaseLike;
const _d1Store: VaultStore = createD1VaultStore(d1);
void _d1Store;

const _fingerprint: Promise<string> = keyFingerprint("a".repeat(64));
void _fingerprint;

declare const storage: VaultKeyValueStorage;
const _keyValueStore: VaultStore = createKeyValueVaultStore(storage);
const _keyValueVault: SecretStore = new Vault(_keyValueStore, "a".repeat(64));
void _keyValueVault;

declare const _grant: CredentialOperationGrant;
declare const _request: CredentialOperationRequest;
const _inspect = createCredentialOperation({
  vault,
  grant: _grant,
  authorize: (current) => current.revision === _grant.revision,
  audit: (event) => {
    // @ts-expect-error No credential reference or secret in the operation receipt.
    void event.credentialRef;
  },
  execute: async (_value) => ({ accessible: true }),
});
const _inspection: Promise<CredentialOperationResult<{ accessible: boolean }>> = _inspect(_request);
// @ts-expect-error Callers cannot provide an alternate operation.
_inspect(_request, (value: string) => value);
// @ts-expect-error A key name alone cannot authorize a use.
_inspect({ credentialRef: "provider:key" });
void _inspection;
