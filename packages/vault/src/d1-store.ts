import { parseCiphertext } from "./encryption.js";
import { vaultStoreOperation } from "./store-span.js";
import type { SecretMetadata, VaultStore } from "./vault.js";

/**
 * The slice of the Cloudflare D1 binding this adapter uses.
 *
 * Declared rather than imported from `@cloudflare/workers-types`, so the
 * package stays runtime-neutral and a real `D1Database` satisfies it
 * structurally. `cms-store-d1` documents the same reasoning: a cast from a test
 * double to a production type is how a green suite stops meaning anything.
 */
export interface D1ResultLike<T = Record<string, unknown>> {
  success: true;
  meta: { changes: number };
  results: T[];
}

export interface D1StatementLike {
  bind(...values: unknown[]): D1StatementLike;
  first<T = Record<string, unknown>>(colName?: string): Promise<T | null>;
  run<T = Record<string, unknown>>(): Promise<D1ResultLike<T>>;
  all<T = Record<string, unknown>>(): Promise<D1ResultLike<T>>;
}

export interface D1DatabaseLike {
  prepare(query: string): D1StatementLike;
}

/**
 * D1/SQLite schema for the vault.
 *
 * Timestamps are ISO text written by the adapter. The defaults exist so a row
 * inserted by a migration or an operator is still readable; the unique
 * constraint is what the upsert targets.
 */
export const VAULT_D1_DDL = `
CREATE TABLE IF NOT EXISTS "vault_secret" (
  "id" text PRIMARY KEY NOT NULL,
  "workspace_id" text NOT NULL,
  "key" text NOT NULL,
  "encrypted_value" text NOT NULL,
  "created_at" text NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
  "updated_at" text NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
  "last_used_at" text,
  "expires_at" text,
  CONSTRAINT "vault_secret_workspace_key_unique" UNIQUE("workspace_id", "key")
);
`;

const SELECT_METADATA =
  'SELECT "key", "encrypted_value", "created_at", "updated_at", "last_used_at", "expires_at" FROM "vault_secret"';

interface VaultRow {
  key: string;
  encrypted_value: string;
  created_at: string;
  updated_at: string;
  last_used_at: string | null;
  expires_at: string | null;
}

function escapeLikePrefix(prefix: string): string {
  return `${prefix.replace(/[\\%_]/g, "\\$&")}%`;
}

/** Accept both the DDL's ISO text and SQLite's `YYYY-MM-DD HH:MM:SS` text. */
function toIso(value: string): string {
  const normalized = /^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}(?:\.\d+)?$/.test(value)
    ? `${value.replace(" ", "T")}Z`
    : value;
  return new Date(normalized).toISOString();
}

/**
 * Ciphertext storage for Cloudflare D1.
 *
 * Implements the same `VaultStore` contract as the Postgres and key-value
 * adapters: it stores and returns ciphertext exactly as given and never sees a
 * plaintext secret. The `vault.d1_store` span carries no attributes.
 */
export function createD1VaultStore(db: D1DatabaseLike): VaultStore {
  function operation<T>(execute: () => Promise<T>): Promise<T> {
    return vaultStoreOperation("vault.d1_store", execute);
  }

  return {
    get(workspaceId, key) {
      return operation(async () => {
        const row = await db
          .prepare(
            'SELECT "encrypted_value" FROM "vault_secret" WHERE "workspace_id" = ? AND "key" = ? LIMIT 1',
          )
          .bind(workspaceId, key)
          .first<{ encrypted_value: string }>();
        return row?.encrypted_value ?? null;
      });
    },

    set(workspaceId, key, encryptedValue) {
      return operation(async () => {
        const now = new Date().toISOString();
        await db
          .prepare(
            `INSERT INTO "vault_secret"
               ("id", "workspace_id", "key", "encrypted_value", "created_at", "updated_at")
             VALUES (?, ?, ?, ?, ?, ?)
             ON CONFLICT ("workspace_id", "key") DO UPDATE SET
               "encrypted_value" = excluded."encrypted_value",
               "updated_at" = excluded."updated_at"`,
          )
          .bind(crypto.randomUUID(), workspaceId, key, encryptedValue, now, now)
          .run();
      });
    },

    delete(workspaceId, key) {
      return operation(async () => {
        await db
          .prepare(
            'DELETE FROM "vault_secret" WHERE "workspace_id" = ? AND "key" = ?',
          )
          .bind(workspaceId, key)
          .run();
      });
    },

    compareAndSet(workspaceId, key, expected, value) {
      return operation(async () => {
        const now = new Date().toISOString();
        const result = await db
          .prepare(
            `UPDATE "vault_secret"
               SET "encrypted_value" = ?, "updated_at" = ?
             WHERE "workspace_id" = ? AND "key" = ? AND "encrypted_value" = ?`,
          )
          .bind(value, now, workspaceId, key, expected)
          .run();
        return result.meta.changes > 0;
      });
    },

    listMetadata(workspaceId, options) {
      return operation(async () => {
        const statement =
          options?.prefix === undefined
            ? db
                .prepare(
                  `${SELECT_METADATA} WHERE "workspace_id" = ? ORDER BY "key"`,
                )
                .bind(workspaceId)
            : db
                .prepare(
                  `${SELECT_METADATA} WHERE "workspace_id" = ? AND "key" LIKE ? ESCAPE '\\' ORDER BY "key"`,
                )
                .bind(workspaceId, escapeLikePrefix(options.prefix));

        const rows = await statement.all<VaultRow>();
        return rows.results.map(
          (row): SecretMetadata => ({
            key: row.key,
            keyRef: parseCiphertext(row.encrypted_value).keyRef,
            createdAt: toIso(row.created_at),
            updatedAt: toIso(row.updated_at),
            lastUsedAt: row.last_used_at ? toIso(row.last_used_at) : null,
            expiresAt: row.expires_at ? toIso(row.expires_at) : null,
          }),
        );
      });
    },
  };
}
