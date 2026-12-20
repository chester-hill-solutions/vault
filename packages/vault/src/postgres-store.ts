import { and, eq, sql } from "drizzle-orm";
import type { PgDatabase } from "drizzle-orm/pg-core";
import { pgTable, text, timestamp, uniqueIndex } from "drizzle-orm/pg-core";

import { parseCiphertext } from "./encryption.js";
import { vaultStoreOperation } from "./store-span.js";
import type { VaultStore } from "./vault.js";

export const vaultSecrets = pgTable(
  "vault_secret",
  {
    id: text("id").primaryKey(),
    workspaceId: text("workspace_id").notNull(),
    key: text("key").notNull(),
    encryptedValue: text("encrypted_value").notNull(),
    createdAt: timestamp("created_at", { withTimezone: true }).defaultNow().notNull(),
    updatedAt: timestamp("updated_at", { withTimezone: true }).defaultNow().notNull(),
    lastUsedAt: timestamp("last_used_at", { withTimezone: true }),
    expiresAt: timestamp("expires_at", { withTimezone: true }),
  },
  // The upsert below targets (workspace_id, key). Without this constraint Postgres
  // rejects the write with "ON CONFLICT DO UPDATE requires a unique index".
  (table) => [uniqueIndex("vault_secret_workspace_key_unique").on(table.workspaceId, table.key)],
);

type DB = PgDatabase<any>;

function escapeLikePrefix(prefix: string): string {
  return `${prefix.replace(/[\\%_]/g, "\\$&")}%`;
}

export function createPostgresVaultStore(db: DB): VaultStore {
  function operation<T>(execute: () => Promise<T>): Promise<T> {
    return vaultStoreOperation("vault.postgres_store", execute);
  }

  return {
    get(workspaceId, key) {
      return operation(async () => {
        const [row] = await db
          .select({ encryptedValue: vaultSecrets.encryptedValue })
          .from(vaultSecrets)
          .where(and(eq(vaultSecrets.workspaceId, workspaceId), eq(vaultSecrets.key, key)))
          .limit(1);
        return row?.encryptedValue ?? null;
      });
    },

    set(workspaceId, key, value) {
      return operation(async () => {
        const id = crypto.randomUUID();
        await db
          .insert(vaultSecrets)
          .values({
            id,
            workspaceId,
            key,
            encryptedValue: value,
          })
          .onConflictDoUpdate({
            target: [vaultSecrets.workspaceId, vaultSecrets.key],
            set: {
              encryptedValue: value,
              updatedAt: new Date(),
            },
          });
      });
    },

    delete(workspaceId, key) {
      return operation(async () => {
        await db
          .delete(vaultSecrets)
          .where(and(eq(vaultSecrets.workspaceId, workspaceId), eq(vaultSecrets.key, key)));
      });
    },

    compareAndSet(workspaceId, key, expected, value) {
      return operation(async () => {
        const changed = await db
          .update(vaultSecrets)
          .set({ encryptedValue: value, updatedAt: new Date() })
          .where(
            and(
              eq(vaultSecrets.workspaceId, workspaceId),
              eq(vaultSecrets.key, key),
              eq(vaultSecrets.encryptedValue, expected),
            ),
          )
          .returning({ id: vaultSecrets.id });
        return changed.length > 0;
      });
    },

    listMetadata(workspaceId, options) {
      return operation(async () => {
        const rows = await db
          .select({
            key: vaultSecrets.key,
            encryptedValue: vaultSecrets.encryptedValue,
            createdAt: vaultSecrets.createdAt,
            updatedAt: vaultSecrets.updatedAt,
            lastUsedAt: vaultSecrets.lastUsedAt,
            expiresAt: vaultSecrets.expiresAt,
          })
          .from(vaultSecrets)
          .where(
            options?.prefix === undefined
              ? eq(vaultSecrets.workspaceId, workspaceId)
              : and(
                  eq(vaultSecrets.workspaceId, workspaceId),
                  sql`${vaultSecrets.key} LIKE ${escapeLikePrefix(options.prefix)} ESCAPE '\\'`,
                ),
          );
        return rows.map((row) => ({
          key: row.key,
          keyRef: parseCiphertext(row.encryptedValue).keyRef,
          createdAt: new Date(row.createdAt).toISOString(),
          updatedAt: new Date(row.updatedAt).toISOString(),
          lastUsedAt: row.lastUsedAt?.toISOString() ?? null,
          expiresAt: row.expiresAt?.toISOString() ?? null,
        }));
      });
    },
  };
}
