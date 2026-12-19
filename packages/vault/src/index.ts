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
  decrypt,
  deriveWorkspaceKey,
  keyFingerprint,
  parseCiphertext,
  parseMasterKey,
  CIPHERTEXT_VERSION,
} from "./encryption.js";
export type { ParsedCiphertext } from "./encryption.js";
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
export { createCredentialRedactor, createRedactor } from "./redact.js";
export type {
  CredentialFieldDescriptor,
  CredentialRedactOptions,
  RedactOptions,
  Redactor,
} from "./redact.js";
export { createCredentialOperation } from "./credential-operation.js";
export type {
  CredentialOperationAudit,
  CredentialOperationGrant,
  CredentialOperationOptions,
  CredentialOperationRequest,
  CredentialOperationResult,
} from "./credential-operation.js";
