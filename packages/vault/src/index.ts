export { Vault, createInMemoryVaultStore } from "./vault.js";
export type { VaultStore, VaultEntry, SecretStore, SecretReader, SecretWriter, SecretLister, SecretMetadata, VaultKeyring } from "./vault.js";
export { createVault } from "./create-vault.js";
export type {
  CreateVaultOptions,
  ScopedVault,
  VaultSecretMetadata,
  VaultSecrets,
} from "./create-vault.js";
export { createSecretPolicy } from "./policy.js";
export type { SecretAction, SecretGrant, SecretPolicy } from "./policy.js";
export { createMemoryAuditSink, createNoopAuditSink } from "./audit.js";
export type {
  VaultAuditAction,
  VaultAuditEvent,
  VaultAuditOutcome,
  VaultAuditSink,
} from "./audit.js";
export {
  VaultError,
  VaultKeyError,
  VaultFormatError,
  VaultAccessError,
  VaultNotFoundError,
} from "./errors.js";
export {
  encrypt,
  encryptForWrite,
  decrypt,
  deriveWorkspaceKey,
  keyFingerprint,
  parseCiphertext,
  parseMasterKey,
  secretAssociatedData,
  CIPHERTEXT_VERSION,
} from "./encryption.js";
export type { ParsedCiphertext, VaultWriteMode } from "./encryption.js";
export { createPostgresVaultStore, vaultSecrets } from "./postgres-store.js";
export { createD1VaultStore, VAULT_D1_DDL } from "./d1-store.js";
export type { D1DatabaseLike, D1StatementLike, D1ResultLike } from "./d1-store.js";
export { VAULT_DDL } from "./ddl.js";
export { createKeyValueVaultStore } from "./key-value-store.js";
export type { VaultKeyValueStorage } from "./key-value-store.js";
export { createSecretIntake } from "./request.js";
export type {
  SecretIntake,
  SecretIntakeOptions,
  SecretIntakeReceipt,
  SecretIntakeRequest,
  SecretIntakeResult,
  SecretIntakeStage,
  SecretIntakeTicket,
  SecretRequestAudit,
  SecretRequestAuditAction,
  SecretRequestAuditEvent,
} from "./request.js";
export { createCredentialRedactor, createRedactor, createSecretConcealer } from "./redact.js";
export type {
  CredentialFieldDescriptor,
  CredentialRedactOptions,
  RedactOptions,
  Redactor,
  SecretConcealer,
  SecretConcealerOptions,
} from "./redact.js";
export { createCredentialOperation } from "./credential-operation.js";
export type {
  CredentialOperationAdmission,
  CredentialOperationAdmissionDecision,
  CredentialOperationAudit,
  CredentialOperationClassification,
  CredentialOperationGrant,
  CredentialOperationOptions,
  CredentialOperationOutcome,
  CredentialOperationRequest,
  CredentialOperationResult,
} from "./credential-operation.js";
export {
  DELEGATION_DEDUPE_WINDOW_MS,
  DELEGATION_RETENTION_MS,
  PILOT_LEASE_TTL_MS,
  PILOT_MAX_USES,
  PILOT_PENDING_TTL_MS,
  admitDelegationLease,
  approveDelegation,
  cancelDelegation,
  checkDelegationCurrent,
  createDelegationRequest,
  denyDelegation,
  effectiveLeaseState,
  effectiveRequestState,
  expireDelegationRequest,
  finishDelegationAttempt,
  releaseDelegationLease,
  sameDelegationBinding,
  snapshotDelegationBinding,
} from "./delegation.js";
export type {
  DelegationAttempt,
  DelegationAttemptState,
  DelegationBinding,
  DelegationCurrent,
  DelegationIdentity,
  DelegationLease,
  DelegationLeaseState,
  DelegationRefusal,
  DelegationRequest,
  DelegationRequestState,
  DelegationResult,
} from "./delegation.js";
export { createDelegationLedger, createMemoryDelegationStore } from "./delegation-store.js";
export type {
  AdmitDelegationInput,
  AdmissionOutcome,
  DecideDelegationInput,
  DelegationCurrentCheck,
  DelegationLedger,
  DelegationSnapshot,
  DelegationStatus,
  DelegationStorePort,
  DelegationStoreTransaction,
  DelegationStoreView,
  FinishDelegationInput,
  IssueDelegationInput,
  MemoryDelegationStore,
} from "./delegation-store.js";
export { createKeyValueDelegationStore } from "./delegation-key-value-store.js";
export type {
  DelegationCurrentReader,
  DelegationKeyValueStorage,
  DelegationKeyValueStoreOptions,
} from "./delegation-key-value-store.js";
