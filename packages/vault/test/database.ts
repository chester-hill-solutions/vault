import { PGlite } from "@electric-sql/pglite";
import { drizzle } from "drizzle-orm/pglite";

export type { PGlite };

// Only the PostgreSQL test uses this monorepo fixture. Run its original DDL in memory.
export async function createTestDb({ ddl, schema }: { ddl: string; schema: Record<string, unknown> }) {
  const pglite = new PGlite();
  await pglite.exec(ddl);
  return { pglite, db: drizzle(pglite, { schema }) };
}
