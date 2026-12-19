/**
 * The vault secret table's DDL.
 *
 * Published rather than kept in a test helper, because every consumer otherwise has
 * to copy it by hand - and a hand-copied schema drifts from the drizzle definition
 * in `postgres-store.ts`, which fails at the first write rather than at install.
 * The unique constraint on (workspace_id, key) is what the upsert depends on.
 */
export const VAULT_DDL = `
CREATE TABLE IF NOT EXISTS "vault_secret" (
  "id" text PRIMARY KEY NOT NULL,
  "workspace_id" text NOT NULL,
  "key" text NOT NULL,
  "encrypted_value" text NOT NULL,
  "created_at" timestamp with time zone DEFAULT now() NOT NULL,
  "updated_at" timestamp with time zone DEFAULT now() NOT NULL,
  "last_used_at" timestamp with time zone,
  "expires_at" timestamp with time zone,
  CONSTRAINT "vault_secret_workspace_key_unique" UNIQUE("workspace_id", "key")
);
`;
