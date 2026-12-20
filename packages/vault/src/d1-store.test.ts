import { afterEach, describe, expect, it, setSystemTime, spyOn } from "bun:test";
import { Database } from "bun:sqlite";
import { trace } from "@opentelemetry/api";

import {
  createD1VaultStore,
  VAULT_D1_DDL,
  type D1DatabaseLike,
  type D1ResultLike,
  type D1StatementLike,
} from "./d1-store.js";
import { VAULT_DDL } from "./ddl.js";
import { Vault } from "./vault.js";

const TEST_MASTER_KEY =
  "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

type BindValue = string | number | bigint | boolean | null | Uint8Array;

/**
 * A real SQLite engine behind the four D1 methods the adapter calls.
 *
 * Same shape as `cms-store-d1/src/testing/local-d1.ts`: the SQL under test is
 * executed, binds are checked by the engine, and constraints actually fire.
 * It does not prove anything about Cloudflare's distributed layer; that is
 * untested rather than fine.
 */
class Statement implements D1StatementLike {
  readonly #sqlite: Database;
  readonly #sql: string;
  #binds: unknown[] = [];

  constructor(sqlite: Database, sql: string) {
    this.#sqlite = sqlite;
    this.#sql = sql;
  }

  bind(...values: unknown[]): D1StatementLike {
    const next = new Statement(this.#sqlite, this.#sql);
    next.#binds = values;
    return next;
  }

  #bound(): BindValue[] {
    return this.#binds.map((value) => {
      if (typeof value === "boolean") return value ? 1 : 0;
      if (value === undefined) return null;
      return value as BindValue;
    });
  }

  #result<T>(): D1ResultLike<T> {
    const prepared = this.#sqlite.prepare(this.#sql);
    if (/^\s*(select|with|pragma)/i.test(this.#sql)) {
      return {
        success: true,
        meta: { changes: 0 },
        results: prepared.all(...this.#bound()) as T[],
      };
    }
    return {
      success: true,
      meta: { changes: prepared.run(...this.#bound()).changes },
      results: [],
    };
  }

  async all<T = Record<string, unknown>>(): Promise<D1ResultLike<T>> {
    return this.#result<T>();
  }

  async run<T = Record<string, unknown>>(): Promise<D1ResultLike<T>> {
    return this.#result<T>();
  }

  async first<T = Record<string, unknown>>(colName?: string): Promise<T | null> {
    const row = this.#sqlite.prepare(this.#sql).get(...this.#bound()) as
      | Record<string, unknown>
      | null;
    if (!row) return null;
    return (colName === undefined ? row : row[colName]) as T;
  }
}

const openDatabases: Array<() => void> = [];

function createTestD1() {
  const sqlite = new Database(":memory:");
  sqlite.exec(VAULT_D1_DDL);
  const db: D1DatabaseLike = {
    prepare: (sql: string) => new Statement(sqlite, sql),
  };
  openDatabases.push(() => sqlite.close());
  return { db, sqlite };
}

afterEach(() => {
  setSystemTime();
  while (openDatabases.length > 0) openDatabases.pop()!();
});

function tableName(ddl: string): string {
  return ddl.match(/CREATE TABLE IF NOT EXISTS "([^"]+)"/)?.[1] ?? "";
}

/** Columns are the two-space-indented quoted names; the constraint is unquoted-led. */
function columns(ddl: string): string[] {
  return [...ddl.matchAll(/^\s{2}"([a-z_]+)"\s/gm)]
    .map((match) => match[1]!)
    .sort();
}

function uniqueConstraint(ddl: string): string {
  return ddl.match(/CONSTRAINT "([^"]+)" UNIQUE/)?.[1] ?? "";
}

describe("VAULT_D1_DDL", () => {
  it("declares the same table, columns and unique constraint as the Postgres DDL", () => {
    expect(tableName(VAULT_D1_DDL)).toBe(tableName(VAULT_DDL));
    expect(columns(VAULT_D1_DDL)).toEqual(columns(VAULT_DDL));
    expect(uniqueConstraint(VAULT_D1_DDL)).toBe(uniqueConstraint(VAULT_DDL));
  });
});

describe("createD1VaultStore", () => {
  it("stores and retrieves secrets through Vault", async () => {
    const { db } = createTestD1();
    const vault = new Vault(createD1VaultStore(db), TEST_MASTER_KEY);

    await vault.setSecret("ws-store", "provider:resend:api_key", "re_abc123");

    expect(await vault.getSecret("ws-store", "provider:resend:api_key")).toBe(
      "re_abc123",
    );
    expect(await vault.getSecret("ws-store", "missing")).toBeNull();
  });

  it("upserts on duplicate workspace + key without resetting created_at", async () => {
    const { db } = createTestD1();
    const store = createD1VaultStore(db);

    setSystemTime(new Date("2026-11-26T10:00:00Z"));
    await store.set("ws-upsert", "api-key", "v2:abcd1234:AAAA");
    setSystemTime(new Date("2026-11-26T11:00:00Z"));
    await store.set("ws-upsert", "api-key", "v2:abcd5678:BBBB");

    expect(await store.get("ws-upsert", "api-key")).toBe("v2:abcd5678:BBBB");
    expect(await store.listMetadata("ws-upsert")).toEqual([
      {
        key: "api-key",
        keyRef: "abcd5678",
        createdAt: "2026-11-26T10:00:00.000Z",
        updatedAt: "2026-11-26T11:00:00.000Z",
        lastUsedAt: null,
        expiresAt: null,
      },
    ]);
  });

  it("isolates workspaces and deletes idempotently", async () => {
    const { db } = createTestD1();
    const store = createD1VaultStore(db);

    await store.set("ws-1", "secret", "v2:abcd1234:AAAA");
    await store.set("ws-2", "secret", "v2:abcd1234:BBBB");

    expect(await store.get("ws-1", "secret")).toBe("v2:abcd1234:AAAA");
    expect(await store.get("ws-2", "secret")).toBe("v2:abcd1234:BBBB");

    await store.delete("ws-1", "secret");
    await store.delete("ws-1", "secret");

    expect(await store.get("ws-1", "secret")).toBeNull();
    expect(await store.get("ws-2", "secret")).toBe("v2:abcd1234:BBBB");
  });

  it("compare-and-set replaces only the matching ciphertext", async () => {
    const { db } = createTestD1();
    const store = createD1VaultStore(db);
    expect(await store.compareAndSet!("ws-cas", "api", "v3:a:old", "v3:a:new")).toBe(false);
    await store.set("ws-cas", "api", "v3:a:old");
    expect(await store.compareAndSet!("ws-cas", "api", "v3:a:stale", "v3:a:new")).toBe(false);
    expect(await store.get("ws-cas", "api")).toBe("v3:a:old");
    expect(await store.compareAndSet!("ws-cas", "api", "v3:a:old", "v3:a:new")).toBe(true);
    expect(await store.get("ws-cas", "api")).toBe("v3:a:new");
  });

  it("stores ciphertext rather than plaintext", async () => {
    const { db, sqlite } = createTestD1();
    const vault = new Vault(createD1VaultStore(db), TEST_MASTER_KEY);

    await vault.setSecret("ws-raw", "api-key", "super-secret-value");

    const row = sqlite
      .prepare("SELECT encrypted_value FROM vault_secret WHERE workspace_id = ?")
      .get("ws-raw") as { encrypted_value: string };
    expect(row.encrypted_value).toContain("v3:");
    expect(row.encrypted_value).not.toContain("super-secret-value");
  });

  it("filters metadata by a literal prefix, escaping LIKE wildcards", async () => {
    const { db } = createTestD1();
    const store = createD1VaultStore(db);

    await store.set("ws-prefix", "provider:resend:api_key", "v2:abcd1234:AAAA");
    await store.set("ws-prefix", "provider:resendx:api_key", "v2:abcd1234:BBBB");
    await store.set("ws-prefix", "a%b", "v2:abcd1234:CCCC");
    await store.set("ws-prefix", "axb", "v2:abcd1234:DDDD");

    expect(
      (await store.listMetadata("ws-prefix", { prefix: "provider:resend:" })).map(
        (entry) => entry.key,
      ),
    ).toEqual(["provider:resend:api_key"]);
    expect(
      (await store.listMetadata("ws-prefix", { prefix: "a%" })).map(
        (entry) => entry.key,
      ),
    ).toEqual(["a%b"]);
  });

  it("performs storage work once when a tracing provider fails", async () => {
    const { db } = createTestD1();
    const store = createD1VaultStore(db);
    const tracer = spyOn(trace, "getTracer").mockImplementation(() => {
      throw new Error("provider unavailable");
    });

    try {
      await store.set("ws-tracing", "api", "v2:abcd1234:AAAA");
      expect(await store.get("ws-tracing", "api")).toBe("v2:abcd1234:AAAA");
    } finally {
      tracer.mockRestore();
    }
  });
});
