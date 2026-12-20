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
import {
  CIPHERTEXT_VERSION,
  decrypt,
  encrypt,
  keyFingerprint,
  secretAssociatedData,
  type ParsedCiphertext,
} from "./encryption.js";
import {
  createSecretConcealer,
  type SecretConcealer,
  type SecretConcealerOptions,
} from "./redact.js";
import {
  createKeyValueVaultStore,
  type VaultKeyValueStorage,
  createCredentialOperation,
  createCredentialOperation as createOperationFromRoot,
  type CredentialOperationAdmission,
  type CredentialOperationAdmissionDecision,
  type CredentialOperationClassification,
  type CredentialOperationGrant,
  type CredentialOperationRequest,
  type CredentialOperationResult,
  type CredentialOperationOutcome,
} from "./core.js";
import {
  PILOT_LEASE_TTL_MS,
  PILOT_MAX_USES,
  PILOT_PENDING_TTL_MS,
  DELEGATION_DEDUPE_WINDOW_MS,
  DELEGATION_RETENTION_MS,
  createDelegationRequest,
  approveDelegation,
  denyDelegation,
  cancelDelegation,
  expireDelegationRequest,
  effectiveRequestState,
  effectiveLeaseState,
  releaseDelegationLease,
  admitDelegationLease,
  finishDelegationAttempt,
  checkDelegationCurrent,
  sameDelegationBinding,
  type DelegationAttempt,
  type DelegationAttemptState,
  type DelegationBinding,
  type DelegationCurrent,
  type DelegationIdentity,
  type DelegationLease,
  type DelegationLeaseState,
  type DelegationRefusal,
  type DelegationRequest,
  type DelegationRequestState,
  type DelegationResult,
} from "./delegation.js";
import {
  createKeyValueDelegationStore,
  type DelegationCurrentReader,
  type DelegationKeyValueStorage,
  type DelegationKeyValueStoreOptions,
} from "./delegation-key-value-store.js";
import {
  createDelegationLedger,
  createMemoryDelegationStore,
  type AdmitDelegationInput,
  type AdmissionOutcome,
  type DecideDelegationInput,
  type DelegationCurrentCheck,
  type DelegationLedger,
  type DelegationSnapshot,
  type DelegationStatus,
  type DelegationStorePort,
  type DelegationStoreTransaction,
  type DelegationStoreView,
  type FinishDelegationInput,
  type IssueDelegationInput,
  type MemoryDelegationStore,
} from "./delegation-store.js";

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

// Delegated admission hook types are backward compatible with legacy calls.
const _outcome: CredentialOperationOutcome = "uncertain";
const _classification: CredentialOperationClassification = { outcome: "refused", reason: "insufficient_scope" };
const _admission: CredentialOperationAdmission<{ accessible: boolean }> = {
  admit: async (): Promise<CredentialOperationAdmissionDecision<{ accessible: boolean }>> => undefined,
  complete: async (_outcome, _grant, _reason) => undefined,
};
const _delegated = createOperationFromRoot<{ accessible: boolean }>({
  vault,
  grant: _grant,
  authorize: () => true,
  audit: () => undefined,
  execute: async () => ({ accessible: true }),
  classify: (value) => value.accessible ? { outcome: "succeeded" } : _classification,
  admission: _admission,
});
void _outcome;
void _delegated;

// Bound ciphertext helpers accept optional associated data and typed versions.
declare const cryptoKey: CryptoKey;
const _bound: Promise<string> = encrypt("plain", cryptoKey, "k1", secretAssociatedData("ws", "k1"));
const _decrypted: Promise<string> = decrypt("v3:k1:AAAA", cryptoKey, secretAssociatedData("ws", "k1"));
const _version: string = CIPHERTEXT_VERSION;
declare const parsed: ParsedCiphertext;
const _parsedVersion: string = parsed.version;
void _bound;
void _decrypted;
void _version;
void _parsedVersion;

// Compare-and-set is an optional store capability.
type CompareAndSet = NonNullable<VaultStore["compareAndSet"]>;
declare const compareAndSet: CompareAndSet;
const _cas: Promise<boolean> = compareAndSet("ws", "k", "old", "new");
void _cas;
declare const kvStorage: VaultKeyValueStorage;
const _kvTransaction = kvStorage.transaction;
if (_kvTransaction) {
  const _txn: Promise<boolean> = _kvTransaction(async (txn) => {
    const _value: string | null = (await txn.get<{ encryptedValue: string }>("k"))?.encryptedValue ?? null;
    return _value === null ? false : _value.length > 0;
  });
  void _txn;
}

// Streamed secret concealer contract.
const _concealerOptions: SecretConcealerOptions = {
  secrets: ["short"],
  replacement: "[redacted]",
  encoded: true,
  minLength: 3,
  patterns: false,
};
const _concealer: SecretConcealer = createSecretConcealer(_concealerOptions);
const _redacted: string = _concealer.redact("text");
const _pushed: string = _concealer.push("te");
const _flushed: string = _concealer.flush();
void _redacted;
void _pushed;
void _flushed;

// Delegation state machine, ledger and fixture types.
const _constants: number[] = [
  PILOT_PENDING_TTL_MS,
  PILOT_LEASE_TTL_MS,
  PILOT_MAX_USES,
  DELEGATION_RETENTION_MS,
  DELEGATION_DEDUPE_WINDOW_MS,
];
void _constants;
declare const delegationBinding: DelegationBinding;
declare const delegationIdentity: DelegationIdentity;
declare const delegationCurrent: DelegationCurrent;
const _delegationRequest: DelegationRequest = createDelegationRequest({
  id: "req-1",
  binding: delegationBinding,
  now: 1,
});
const _approval: DelegationResult<{ request: DelegationRequest; lease: DelegationLease }> =
  approveDelegation({ request: _delegationRequest, approverId: "owner", leaseId: "lease", now: 1, current: delegationCurrent });
const _denial: DelegationResult<{ request: DelegationRequest }> =
  denyDelegation({ request: _delegationRequest, approverId: "owner", now: 1 });
const _cancel: DelegationResult<{ request: DelegationRequest }> =
  cancelDelegation({ request: _delegationRequest, now: 1 });
const _expired: DelegationRequest = expireDelegationRequest(_delegationRequest, 2);
const _requestState: DelegationRequestState = effectiveRequestState(_delegationRequest, 2);
declare const delegationLease: DelegationLease;
const _leaseState: DelegationLeaseState = effectiveLeaseState(delegationLease, 2);
const _released: DelegationResult<{ lease: DelegationLease }> =
  releaseDelegationLease({ lease: delegationLease, now: 1 });
const _admitted: DelegationResult<{ lease: DelegationLease; attempt: DelegationAttempt }> =
  admitDelegationLease({
    request: _delegationRequest,
    lease: delegationLease,
    attemptId: "att-1",
    operationId: "op-1",
    now: 1,
    current: delegationCurrent,
  });
declare const delegationAttempt: DelegationAttempt;
const _finished: DelegationResult<{ attempt: DelegationAttempt }> =
  finishDelegationAttempt({ attempt: delegationAttempt, state: "succeeded", at: 2 });
const _refusal: DelegationRefusal | null = checkDelegationCurrent(delegationBinding, delegationCurrent, 1);
const _same: boolean = sameDelegationBinding(delegationBinding, delegationBinding);
const _attemptState: DelegationAttemptState = "admitted";
void _approval; void _denial; void _cancel; void _expired; void _requestState;
void _leaseState; void _released; void _admitted; void _finished; void _refusal;
void _same; void _attemptState; void delegationIdentity;

declare const delegationPort: DelegationStorePort;
const _ledger: DelegationLedger = createDelegationLedger(delegationPort);
const _fixture: MemoryDelegationStore = createMemoryDelegationStore();
const _snapshot: DelegationSnapshot = _fixture.snapshot();
const _reopened: MemoryDelegationStore = _fixture.reopen();
const _issueInput: IssueDelegationInput = { id: "req-1", binding: delegationBinding, now: 1 };
const _decideInput: DecideDelegationInput = {
  requestId: "req-1", approverId: "owner", decision: "approve",
  leaseId: "lease-1", now: 1, current: delegationCurrent,
};
const _admitInput: AdmitDelegationInput = {
  requestId: "req-1", operationId: "op-1", attemptId: "att-1",
  now: 1, current: delegationCurrent,
};
const _finishInput: FinishDelegationInput = {
  requestId: "req-1", attemptId: "att-1", state: "uncertain", now: 2, reason: "timeout",
};
const _issued: Promise<DelegationResult<DelegationRequest>> = _ledger.issue(_issueInput);
const _decided: Promise<DelegationResult<{ request: DelegationRequest; lease?: DelegationLease }>> =
  _ledger.decide(_decideInput);
const _admissionOutcome: Promise<AdmissionOutcome> = _ledger.admit(_admitInput);
const _finishedLedger: Promise<DelegationResult<DelegationAttempt>> = _ledger.finish(_finishInput);
const _status: Promise<DelegationStatus | undefined> = _ledger.status("req-1", 1);
const _history: Promise<DelegationStatus[]> = _ledger.history(1);
declare const view: DelegationStoreView;
declare const txn: DelegationStoreTransaction;
void _ledger; void _snapshot; void _reopened; void _issued; void _decided;
void _admissionOutcome; void _finishedLedger; void _status; void _history; void view; void txn;

declare const _fixtureForTransaction: MemoryDelegationStore;
void _fixtureForTransaction;
// @ts-expect-error Admission inputs require a Decision current identity.
const _badAdmit: AdmitDelegationInput = { requestId: "r", operationId: "o", attemptId: "a", now: 1 };
void _badAdmit;

// Transactional key/value delegation adapter requires a transaction() unit.
declare const txnStorage: DelegationKeyValueStorage;
const _currentReader: DelegationCurrentReader = async (bound, txn) => {
  const _stored = await txn.get<{ revision: string }>("connection");
  void _stored;
  return bound.credentialRevision.length > 0 && delegationCurrent ? delegationCurrent : null;
};
const _currentCheck: DelegationCurrentCheck = (bound) =>
  bound.credentialRevision.length > 0 ? Promise.resolve(delegationCurrent) : null;
const _kvOptions: DelegationKeyValueStoreOptions = {
  scope: "tenant:agent",
  prefix: "delegation:",
  recheckCurrent: _currentReader,
};
const _kvPort: DelegationStorePort = createKeyValueDelegationStore(txnStorage, _kvOptions);
// @ts-expect-error A storage without transaction() is not a durable delegation backend.
createKeyValueDelegationStore(kvStorage, { scope: "tenant:agent" });
void _currentCheck;
void _kvPort;
