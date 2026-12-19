import { describe, expect, it } from "bun:test";

import { createMemoryAuditSink } from "./audit.js";
import { createVault } from "./create-vault.js";
import { keyFingerprint } from "./encryption.js";
import { VaultAccessError } from "./errors.js";
import { createInMemoryVaultStore } from "./vault.js";

const MASTER_KEY_A = "a".repeat(64);
const MASTER_KEY_B = "b".repeat(64);

describe("createVault", () => {
  it("reads present secrets and returns null for absent ones", async () => {
    const vault = createVault(createInMemoryVaultStore(), MASTER_KEY_A);

    await vault.setSecret("ws", "present", "secret-value");

    expect(vault.activeKeyId).toBe("default");
    expect(await vault.getSecret("ws", "present")).toBe("secret-value");
    expect(await vault.getSecret("ws", "absent")).toBeNull();
  });

  it("reports presence only after successfully decrypting a value", async () => {
    const store = createInMemoryVaultStore();
    const vault = createVault(store, MASTER_KEY_A);

    expect(await vault.has("ws", "present")).toBe(false);
    await vault.setSecret("ws", "present", "secret-value");
    expect(await vault.has("ws", "present")).toBe(true);

    await vault.deleteSecret("ws", "present");
    expect(await vault.has("ws", "present")).toBe(false);

    await store.set("ws", "malformed", "v2:default");
    await expect(vault.has("ws", "malformed")).rejects.toThrow(/malformed/i);
  });

  it("returns key names and metadata without plaintext, using literal prefixes", async () => {
    const vault = createVault(createInMemoryVaultStore(), MASTER_KEY_A);
    await vault.setSecret("ws", "present", "secret-value");
    await vault.setSecret("ws", "api%key", "percent-value");
    await vault.setSecret("ws", "api_key", "underscore-value");
    await vault.setSecret("ws", "other", "other-value");

    expect((await vault.listSecrets("ws")).sort()).toEqual([
      "api%key",
      "api_key",
      "other",
      "present",
    ]);
    expect(await vault.listSecrets("ws", { prefix: "api%" })).toEqual(["api%key"]);
    expect(await vault.listSecrets("ws", { prefix: "api_" })).toEqual(["api_key"]);
    expect(await vault.listSecrets("ws", { prefix: "missing" })).toEqual([]);

    const metadata = await vault.listSecretMetadata("ws", { prefix: "present" });
    expect(metadata).toHaveLength(1);
    expect(metadata[0]).toMatchObject({
      key: "present",
      keyRef: await keyFingerprint(MASTER_KEY_A),
      lastUsedAt: null,
      expiresAt: null,
    });
    expect(metadata[0].createdAt).toBeTruthy();
    expect(metadata[0].updatedAt).toBeTruthy();
    expect(JSON.stringify(metadata)).not.toContain("secret-value");

    expect(await vault.listSecretMetadata("ws", { prefix: "api%" })).toHaveLength(1);
    expect(await vault.listSecretMetadata("ws", { prefix: "api_" })).toHaveLength(1);
  });

  it("throws a key-naming error when a required secret is absent", async () => {
    const vault = createVault(createInMemoryVaultStore(), MASTER_KEY_A);
    await vault.setSecret("ws", "present", "private-value");

    expect(await vault.getSecretOrThrow("ws", "present")).toBe("private-value");
    await expect(vault.getSecretOrThrow("ws", "missing-key")).rejects.toThrow(
      /^(?!.*private-value).*missing-key.*$/,
    );
  });

  it("delegates re-encryption and deletion to the underlying Vault", async () => {
    const store = createInMemoryVaultStore();
    const keyring = { activeKeyId: "old", keys: { old: MASTER_KEY_A, next: MASTER_KEY_B } };
    const original = createVault(store, keyring);
    await original.setSecret("ws", "first", "first-value");
    await original.setSecret("ws", "second", "second-value");

    const rotated = createVault(store, { ...keyring, activeKeyId: "next" });
    expect(await rotated.reencryptSecret("ws", "first")).toBe(true);
    expect(await rotated.reencryptWorkspace("ws")).toBe(1);
    expect(await rotated.getSecret("ws", "first")).toBe("first-value");
    expect(await rotated.getSecret("ws", "second")).toBe("second-value");

    await rotated.deleteSecret("ws", "first");
    expect(await rotated.getSecret("ws", "first")).toBeNull();
  });

  it("audits reads, writes, deletes, and each secret re-encrypted without values", async () => {
    const store = createInMemoryVaultStore();
    const audit = createMemoryAuditSink();
    const original = createVault(store, MASTER_KEY_A, {
      audit,
      subject: "user:123",
      requestId: "request-456",
    });
    await original.setSecret("ws", "first", "first-private-value");
    await original.setSecret("ws", "second", "second-private-value");

    const rotated = createVault(
      store,
      { activeKeyId: "next", keys: { old: MASTER_KEY_A, next: MASTER_KEY_B } },
      { audit },
    );
    expect(await rotated.getSecret("ws", "first")).toBe("first-private-value");
    expect(await rotated.getSecretOrThrow("ws", "first")).toBe("first-private-value");
    expect(await rotated.has("ws", "first")).toBe(true);
    expect(await rotated.reencryptSecret("ws", "first")).toBe(true);
    expect(await rotated.reencryptWorkspace("ws")).toBe(1);
    await rotated.deleteSecret("ws", "first");

    expect(audit.events.map(({ action, outcome, key }) => [action, outcome, key])).toEqual([
      ["secret.write", "ok", "first"],
      ["secret.write", "ok", "second"],
      ["secret.read", "ok", "first"],
      ["secret.read", "ok", "first"],
      ["secret.read", "ok", "first"],
      ["secret.rotate", "ok", "first"],
      ["secret.rotate", "ok", "second"],
      ["secret.delete", "ok", "first"],
    ]);
    expect(audit.events[0]).toMatchObject({
      workspaceId: "ws",
      subject: "user:123",
      requestId: "request-456",
    });
    expect(audit.events.every(event => Number.isFinite(Date.parse(event.at)))).toBe(true);
    const serialized = JSON.stringify(audit.events);
    expect(serialized).not.toContain("first-private-value");
    expect(serialized).not.toContain("second-private-value");
  });

  it("records absent reads as errors, including getSecretOrThrow", async () => {
    const audit = createMemoryAuditSink();
    const vault = createVault(createInMemoryVaultStore(), MASTER_KEY_A, { audit });

    expect(await vault.getSecret("ws", "missing")).toBeNull();
    await expect(vault.getSecretOrThrow("ws", "also-missing")).rejects.toThrow(
      /also-missing/,
    );
    expect(await vault.has("ws", "still-missing")).toBe(false);

    expect(audit.events.map(({ action, outcome, key }) => [action, outcome, key])).toEqual([
      ["secret.read", "error", "missing"],
      ["secret.read", "error", "also-missing"],
      ["secret.read", "error", "still-missing"],
    ]);
    expect(audit.events.some(event => event.action === "secret.denied")).toBe(false);
  });

  it("contains synchronous and asynchronous audit sink failures", async () => {
    let syncAttempts = 0;
    const syncThrowingVault = createVault(createInMemoryVaultStore(), MASTER_KEY_A, {
      audit: {
        record() {
          syncAttempts++;
          throw new Error("audit unavailable");
        },
      },
    });
    await syncThrowingVault.setSecret("ws", "key", "private-value");
    expect(await syncThrowingVault.getSecret("ws", "key")).toBe("private-value");
    expect(syncAttempts).toBe(2);

    let unhandled: unknown;
    const onUnhandledRejection = (reason: unknown) => {
      unhandled = reason;
    };
    process.on("unhandledRejection", onUnhandledRejection);
    try {
      const rejectedSinkVault = createVault(createInMemoryVaultStore(), MASTER_KEY_A, {
        audit: { record: () => Promise.reject(new Error("audit rejected")) },
      });
      await rejectedSinkVault.setSecret("ws", "key", "private-value");
      expect(await rejectedSinkVault.getSecret("ws", "key")).toBe("private-value");
      await new Promise(resolve => setTimeout(resolve, 0));
      expect(unhandled).toBeUndefined();
    } finally {
      process.removeListener("unhandledRejection", onUnhandledRejection);
    }
  });

  it("binds scoped reads to one workspace and reports denied reads without key details", async () => {
    const store = createInMemoryVaultStore();
    const audit = createMemoryAuditSink();
    const vault = createVault(store, MASTER_KEY_A, { audit });
    await vault.setSecret("ws", "provider:resend:apiKey", "workspace-secret");
    await vault.setSecret("other-ws", "provider:resend:apiKey", "other-secret");
    await vault.setSecret("ws", "provider:resendx:apiKey", "sibling-secret");

    const scoped = vault.scope({
      workspaceId: "ws",
      grants: [{ prefix: "provider:resend", actions: ["read"] }],
    });

    expect(await scoped.getSecret("provider:resend:apiKey")).toBe(
      "workspace-secret",
    );
    expect(await scoped.has("provider:resend:apiKey")).toBe(true);
    expect(await scoped.getSecretOrThrow("provider:resend:apiKey")).toBe(
      "workspace-secret",
    );

    await expect(scoped.getSecret("provider:resendx:apiKey")).rejects.toMatchObject({
      name: "VaultAccessError",
      code: "VAULT_ACCESS",
      prefix: "",
      action: "read",
    });
    const denial = audit.events.find(event => event.action === "secret.denied");
    expect(denial).toMatchObject({
      action: "secret.denied",
      outcome: "denied",
      workspaceId: "ws",
      key: "provider:resendx:apiKey",
    });
    expect(denial?.workspaceId).not.toBe("other-ws");
    expect(denial?.key).not.toContain("sibling-secret");
  });

  it("filters scoped key and metadata lists to read grants", async () => {
    const vault = createVault(createInMemoryVaultStore(), MASTER_KEY_A);
    await vault.setSecret("ws", "provider:resend:apiKey", "resend-value");
    await vault.setSecret("ws", "provider:mailgun:apiKey", "mailgun-value");
    await vault.setSecret("ws", "database:primary:password", "database-value");

    const scoped = vault.scope({
      workspaceId: "ws",
      grants: [
        { prefix: "provider:resend", actions: ["read"] },
        { prefix: "database:primary", actions: ["write"] },
      ],
    });

    expect((await scoped.listSecrets()).sort()).toEqual([
      "provider:resend:apiKey",
    ]);
    expect(
      (await scoped.listSecretMetadata()).map(({ key }) => key),
    ).toEqual(["provider:resend:apiKey"]);
    expect(await scoped.listSecrets({ prefix: "database" })).toEqual([]);
  });

  it("checks write, delete, and rotate grants before calling the vault", async () => {
    const store = createInMemoryVaultStore();
    const audit = createMemoryAuditSink();
    const vault = createVault(store, MASTER_KEY_A, { audit });
    await vault.setSecret("ws", "provider:resend:apiKey", "private-value");
    audit.events.length = 0;

    const scoped = vault.scope({
      workspaceId: "ws",
      grants: [{ prefix: "provider:resend", actions: ["read"] }],
    });

    await expect(
      scoped.setSecret("provider:resend:apiKey", "changed"),
    ).rejects.toMatchObject({
      name: "VaultAccessError",
      code: "VAULT_ACCESS",
      prefix: "provider:resend",
      action: "write",
    });
    await expect(
      scoped.deleteSecret("provider:resend:apiKey"),
    ).rejects.toBeInstanceOf(VaultAccessError);
    await expect(scoped.rotate("provider:resend:apiKey")).rejects.toBeInstanceOf(
      VaultAccessError,
    );

    expect(await vault.getSecret("ws", "provider:resend:apiKey")).toBe(
      "private-value",
    );
    expect(
      audit.events.map(({ action, outcome, workspaceId, key }) => [
        action,
        outcome,
        workspaceId,
        key,
      ]),
    ).toEqual([
      ["secret.denied", "denied", "ws", "provider:resend:apiKey"],
      ["secret.denied", "denied", "ws", "provider:resend:apiKey"],
      ["secret.denied", "denied", "ws", "provider:resend:apiKey"],
      ["secret.read", "ok", "ws", "provider:resend:apiKey"],
    ]);
  });
});
