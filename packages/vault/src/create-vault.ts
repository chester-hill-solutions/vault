import { SpanStatusCode, trace, type Span } from "@opentelemetry/api";

import {
  createNoopAuditSink,
  type VaultAuditAction,
  type VaultAuditOutcome,
  type VaultAuditSink,
} from "./audit.js";
import { VaultAccessError, VaultNotFoundError } from "./errors.js";
import {
  createSecretPolicy,
  type SecretAction,
  type SecretGrant,
} from "./policy.js";
import { Vault } from "./vault.js";
import type {
  SecretLister,
  SecretMetadata,
  SecretStore,
  VaultKeyring,
  VaultStore,
} from "./vault.js";

export type VaultSecretMetadata = SecretMetadata;

export interface VaultSecrets extends SecretStore, SecretLister {
  readonly activeKeyId: string;
  scope(options: { workspaceId: string; grants: readonly SecretGrant[] }): ScopedVault;
  has(workspaceId: string, key: string): Promise<boolean>;
  getSecretOrThrow(workspaceId: string, key: string): Promise<string>;
  listSecrets(
    workspaceId: string,
    options?: { prefix?: string },
  ): Promise<string[]>;
  listSecretMetadata(
    workspaceId: string,
    options?: { prefix?: string },
  ): Promise<VaultSecretMetadata[]>;
  reencryptSecret(workspaceId: string, key: string): Promise<boolean>;
  reencryptWorkspace(workspaceId: string): Promise<number>;
}

export interface ScopedVault {
  getSecret(key: string): Promise<string | null>;
  has(key: string): Promise<boolean>;
  getSecretOrThrow(key: string): Promise<string>;
  setSecret(key: string, value: string): Promise<void>;
  deleteSecret(key: string): Promise<void>;
  listSecrets(options?: { prefix?: string }): Promise<string[]>;
  listSecretMetadata(
    options?: { prefix?: string },
  ): Promise<VaultSecretMetadata[]>;
  rotate(key: string): Promise<boolean>;
}

export interface CreateVaultOptions {
  audit?: VaultAuditSink;
  subject?: string;
  requestId?: string;
}

export function createVault(
  store: VaultStore,
  masterKey: string | VaultKeyring,
  options: CreateVaultOptions = {},
): VaultSecrets {
  const vault = new Vault(store, masterKey);
  const audit = options.audit ?? createNoopAuditSink();
  const matchesPrefix = (key: string, prefix?: string) =>
    prefix === undefined || key.startsWith(prefix);

  function recordAudit(
    action: VaultAuditAction,
    outcome: VaultAuditOutcome,
    workspaceId: string,
    key: string,
  ) {
    const event = {
      action,
      outcome,
      workspaceId,
      key,
      at: new Date().toISOString(),
      ...(options.subject === undefined ? {} : { subject: options.subject }),
      ...(options.requestId === undefined ? {} : { requestId: options.requestId }),
    };
    try {
      void Promise.resolve(audit.record(event)).catch(() => {});
    } catch {
      /* audit is best effort and cannot change the vault outcome */
    }
  }

  function operation<T>(execute: () => Promise<T>) {
    let work: Promise<T> | undefined;
    const run = (span?: Span) => {
      const pending = Promise.resolve()
        .then(execute)
        .then(
          value => {
            try {
              span?.setStatus({ code: SpanStatusCode.OK });
            } catch {
              /* telemetry is best effort */
            }
            return value;
          },
          error => {
            try {
              span?.setStatus({ code: SpanStatusCode.ERROR });
            } catch {
              /* preserve the operation error */
            }
            return Promise.reject(error);
          },
        )
        .finally(() => {
          try {
            span?.end();
          } catch {
            /* telemetry cannot change the outcome */
          }
        });
      return pending;
    };

    try {
      const pending = trace
        .getTracer("@chester-hill-solutions/vault")
        .startActiveSpan("vault.read", span => (work ??= run(span)));
      if (pending !== work) void Promise.resolve(pending).catch(() => {});
    } catch {
      /* preserve the operation when tracing is unavailable */
    }

    return (work ??= run());
  }

  const getSecret = async (workspaceId: string, key: string) => {
    try {
      const value = await operation(() => vault.getSecret(workspaceId, key));
      recordAudit("secret.read", value === null ? "error" : "ok", workspaceId, key);
      return value;
    } catch (error) {
      recordAudit("secret.read", "error", workspaceId, key);
      throw error;
    }
  };

  const reencryptSecret = async (workspaceId: string, key: string) => {
    try {
      const reencrypted = await vault.reencryptSecret(workspaceId, key);
      if (reencrypted) recordAudit("secret.rotate", "ok", workspaceId, key);
      return reencrypted;
    } catch (error) {
      recordAudit("secret.rotate", "error", workspaceId, key);
      throw error;
    }
  };

  function scope({
    workspaceId,
    grants,
  }: {
    workspaceId: string;
    grants: readonly SecretGrant[];
  }): ScopedVault {
    const policy = createSecretPolicy(grants);
    const policyGrants = policy.describe();
    const hasReadGrant = policyGrants.some(({ actions }) =>
      actions.includes("read"),
    );

    function matchingPrefix(key: string): string {
      let winner: string | undefined;
      for (const { prefix } of policyGrants) {
        if (
          (key === prefix || key.startsWith(`${prefix}:`)) &&
          (winner === undefined || prefix.length > winner.length)
        ) {
          winner = prefix;
        }
      }
      return winner ?? "";
    }

    function requireAllowed(key: string, action: SecretAction): void {
      if (policy.allows(key, action)) return;

      const prefix = matchingPrefix(key);
      recordAudit("secret.denied", "denied", workspaceId, key);
      throw Object.assign(
        new VaultAccessError(
          `Access denied for prefix "${prefix}" and action "${action}".`,
        ),
        { prefix, action },
      );
    }

    return {
      async getSecret(key) {
        requireAllowed(key, "read");
        return getSecret(workspaceId, key);
      },
      async has(key) {
        requireAllowed(key, "read");
        return (await getSecret(workspaceId, key)) !== null;
      },
      async getSecretOrThrow(key) {
        requireAllowed(key, "read");
        const value = await getSecret(workspaceId, key);
        if (value === null) {
          throw new VaultNotFoundError(`Secret "${key}" was not found.`);
        }
        return value;
      },
      async setSecret(key, value) {
        requireAllowed(key, "write");
        await vaultSecrets.setSecret(workspaceId, key, value);
      },
      async deleteSecret(key) {
        requireAllowed(key, "delete");
        await vaultSecrets.deleteSecret(workspaceId, key);
      },
      async listSecrets(options) {
        if (!hasReadGrant) return [];
        const keys = await vaultSecrets.listSecrets(workspaceId, options);
        return keys.filter(key => policy.allows(key, "read"));
      },
      async listSecretMetadata(options) {
        if (!hasReadGrant) return [];
        const metadata = await vaultSecrets.listSecretMetadata(
          workspaceId,
          options,
        );
        return metadata.filter(entry => policy.allows(entry.key, "read"));
      },
      async rotate(key) {
        requireAllowed(key, "rotate");
        return reencryptSecret(workspaceId, key);
      },
    };
  }

  const vaultSecrets: VaultSecrets = {
    get activeKeyId() {
      return vault.activeKeyId;
    },
    scope,
    getSecret,
    async setSecret(workspaceId, key, value) {
      try {
        await vault.setSecret(workspaceId, key, value);
        recordAudit("secret.write", "ok", workspaceId, key);
      } catch (error) {
        recordAudit("secret.write", "error", workspaceId, key);
        throw error;
      }
    },
    async deleteSecret(workspaceId, key) {
      try {
        await vault.deleteSecret(workspaceId, key);
        recordAudit("secret.delete", "ok", workspaceId, key);
      } catch (error) {
        recordAudit("secret.delete", "error", workspaceId, key);
        throw error;
      }
    },
    listSecrets(workspaceId, options) {
      return operation(async () => {
        const metadata = await store.listMetadata(workspaceId, options);
        // The store filters to avoid a full query; retain a guard for custom stores.
        return metadata
          .filter(entry => matchesPrefix(entry.key, options?.prefix))
          .map(entry => entry.key);
      });
    },
    listSecretMetadata(workspaceId, options) {
      return operation(async () => {
        const metadata = await store.listMetadata(workspaceId, options);
        return metadata.filter(entry => matchesPrefix(entry.key, options?.prefix));
      });
    },
    async has(workspaceId, key) {
      return (await getSecret(workspaceId, key)) !== null;
    },
    async getSecretOrThrow(workspaceId, key) {
      const value = await getSecret(workspaceId, key);
      if (value === null) {
        throw new VaultNotFoundError(`Secret "${key}" was not found.`);
      }
      return value;
    },
    reencryptSecret,
    async reencryptWorkspace(workspaceId) {
      const metadata = await store.listMetadata(workspaceId);
      let reencrypted = 0;
      for (const { key } of metadata) {
        if (await reencryptSecret(workspaceId, key)) reencrypted++;
      }
      return reencrypted;
    },
  };

  return vaultSecrets;
}
