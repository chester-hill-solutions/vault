import { describe, expect, it, spyOn } from "bun:test";
import { trace } from "@opentelemetry/api";

import { VaultKeyError, deriveWorkspaceKey, encrypt, keyFingerprint } from "./encryption.js";
import { Vault, createInMemoryVaultStore } from "./vault.js";

const MASTER_KEY_A = "a".repeat(64);
const MASTER_KEY_B = "b".repeat(64);
const MASTER_KEY_C = "c".repeat(64);

/** Reproduces the pre-v2 ciphertext format: raw base64 of iv || ciphertext || tag. */
async function encryptLegacy(plaintext: string, key: CryptoKey): Promise<string> {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const sealed = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv },
    key,
    new TextEncoder().encode(plaintext),
  );
  const combined = new Uint8Array(iv.length + sealed.byteLength);
  combined.set(iv);
  combined.set(new Uint8Array(sealed), iv.length);
  let binary = "";
  for (const byte of combined) binary += String.fromCharCode(byte);
  return btoa(binary);
}

describe("Vault secret lifecycle", () => {
  it("stores and retrieves a secret", async () => {
    const vault = new Vault(createInMemoryVaultStore(), MASTER_KEY_A);

    await vault.setSecret("ws-1", "resend-api-key", "re_abc123");

    expect(await vault.getSecret("ws-1", "resend-api-key")).toBe("re_abc123");
  });

  it("returns null for a missing key", async () => {
    const vault = new Vault(createInMemoryVaultStore(), MASTER_KEY_A);

    expect(await vault.getSecret("ws-1", "nonexistent")).toBeNull();
  });

  it("deletes a secret", async () => {
    const vault = new Vault(createInMemoryVaultStore(), MASTER_KEY_A);
    await vault.setSecret("ws-1", "key", "value");

    await vault.deleteSecret("ws-1", "key");

    expect(await vault.getSecret("ws-1", "key")).toBeNull();
  });

  it("lists the keys held for a workspace", async () => {
    const vault = new Vault(createInMemoryVaultStore(), MASTER_KEY_A);
    await vault.setSecret("ws-1", "key-a", "val1");
    await vault.setSecret("ws-1", "key-b", "val2");

    expect((await vault.listSecrets("ws-1")).sort()).toEqual(["key-a", "key-b"]);
  });

  it("overwrites a secret stored under the same key", async () => {
    const vault = new Vault(createInMemoryVaultStore(), MASTER_KEY_A);
    await vault.setSecret("ws-1", "key", "first");

    await vault.setSecret("ws-1", "key", "second");

    expect(await vault.getSecret("ws-1", "key")).toBe("second");
  });
});

describe("Vault secret metadata", () => {
  it("describes each secret without its value", async () => {
    const vault = new Vault(createInMemoryVaultStore(), MASTER_KEY_A);
    await vault.setSecret("ws-1", "resend-api-key", "re_abc123");

    const [metadata] = await vault.listSecretMetadata("ws-1");

    expect(metadata).toMatchObject({
      key: "resend-api-key",
      keyRef: await keyFingerprint(MASTER_KEY_A),
      lastUsedAt: null,
      expiresAt: null,
    });
    expect(metadata.createdAt).toBeTruthy();
    expect(metadata.updatedAt).toBeTruthy();
    expect(JSON.stringify(metadata)).not.toContain("re_abc123");
  });

  it("leaves the created time alone when a secret is overwritten", async () => {
    const vault = new Vault(createInMemoryVaultStore(), MASTER_KEY_A);
    await vault.setSecret("ws-1", "key", "first");
    const before = (await vault.listSecretMetadata("ws-1"))[0];

    await new Promise(resolve => setTimeout(resolve, 5));
    await vault.setSecret("ws-1", "key", "second");
    const after = (await vault.listSecretMetadata("ws-1"))[0];

    expect(after.createdAt).toBe(before.createdAt);
    expect(after.updatedAt).not.toBe(before.updatedAt);
  });

  it("describes only the workspace asked for", async () => {
    const vault = new Vault(createInMemoryVaultStore(), MASTER_KEY_A);
    await vault.setSecret("ws-1", "key-a", "val1");
    await vault.setSecret("ws-2", "key-b", "val2");

    const metadata = await vault.listSecretMetadata("ws-1");

    expect(metadata.map(m => m.key)).toEqual(["key-a"]);
  });
});

describe("in-memory store telemetry", () => {
  it("preserves results and store errors when tracing is unavailable", async () => {
    const store = createInMemoryVaultStore();
    const tracer = spyOn(trace, "getTracer").mockImplementation(() => {
      throw new Error("provider unavailable");
    });
    try {
      await store.set("ws-telemetry", "api", "v2:abcd1234:AAAA");
      expect(await store.get("ws-telemetry", "api")).toBe("v2:abcd1234:AAAA");

      await store.set("ws-telemetry", "malformed", "not-v2-ciphertext");
      await expect(store.listMetadata("ws-telemetry")).rejects.toThrow(
        /pre-v2 ciphertext format/,
      );
    } finally {
      tracer.mockRestore();
    }
  });
});

describe("Vault workspace isolation", () => {
  it("keeps one workspace's secret out of another's namespace", async () => {
    const vault = new Vault(createInMemoryVaultStore(), MASTER_KEY_A);
    await vault.setSecret("ws-1", "secret", "value1");
    await vault.setSecret("ws-2", "secret", "value2");

    expect(await vault.getSecret("ws-1", "secret")).toBe("value1");
    expect(await vault.getSecret("ws-2", "secret")).toBe("value2");
  });

  it("stores the same secret under different ciphertexts for different workspaces", async () => {
    const store = createInMemoryVaultStore();
    const vault = new Vault(store, MASTER_KEY_A);

    await vault.setSecret("ws-1", "secret", "same-value");
    await vault.setSecret("ws-2", "secret", "same-value");

    expect(await store.get("ws-1", "secret")).not.toBe(await store.get("ws-2", "secret"));
  });
});

describe("Vault master key enforcement", () => {
  it("refuses to read a secret written under a different master key", async () => {
    const store = createInMemoryVaultStore();
    const writer = new Vault(store, MASTER_KEY_A);
    const reader = new Vault(store, MASTER_KEY_B);
    await writer.setSecret("ws-1", "api-key", "re_abc123");

    await expect(reader.getSecret("ws-1", "api-key")).rejects.toThrow(VaultKeyError);
  });

  it("rejects a malformed master key when the vault is created", () => {
    expect(() => new Vault(createInMemoryVaultStore(), "not-a-master-key")).toThrow(VaultKeyError);
  });

  it("never writes the plaintext into the store", async () => {
    const store = createInMemoryVaultStore();
    const vault = new Vault(store, MASTER_KEY_A);

    await vault.setSecret("ws-1", "api-key", "re_abc123");

    expect(await store.get("ws-1", "api-key")).not.toContain("re_abc123");
  });

  it("refuses a secret written in the pre-v2 format and says to re-enter it", async () => {
    const store = createInMemoryVaultStore();
    const vault = new Vault(store, MASTER_KEY_A);
    const legacyKey = await deriveLegacyKey("ws-1");
    await store.set("ws-1", "old-key", await encryptLegacy("re_abc123", legacyKey));

    await expect(vault.getSecret("ws-1", "old-key")).rejects.toThrow(/re-enter/i);
  });
});

describe("Vault keyring and rotation", () => {
  it("reads a secret written under an older key after the active key rotates", async () => {
    const store = createInMemoryVaultStore();
    const before = new Vault(store, { activeKeyId: "old", keys: { old: MASTER_KEY_A } });
    await before.setSecret("ws-1", "api-key", "re_abc123");

    const after = new Vault(store, { activeKeyId: "new", keys: { new: MASTER_KEY_B, old: MASTER_KEY_A } });

    expect(await after.getSecret("ws-1", "api-key")).toBe("re_abc123");
  });

  it("writes new secrets under the active key", async () => {
    const store = createInMemoryVaultStore();
    const vault = new Vault(store, { activeKeyId: "new", keys: { new: MASTER_KEY_B, old: MASTER_KEY_A } });

    await vault.setSecret("ws-1", "api-key", "re_abc123");

    expect(await store.get("ws-1", "api-key")).toStartWith(`v3:${await keyFingerprint(MASTER_KEY_B)}:`);
  });

  it("reads a secret written under a single master key after the vault switches to a keyring", async () => {
    const store = createInMemoryVaultStore();
    const before = new Vault(store, MASTER_KEY_A);
    await before.setSecret("ws-1", "api-key", "re_abc123");

    const after = new Vault(store, { activeKeyId: "whatever", keys: { whatever: MASTER_KEY_B, older: MASTER_KEY_A } });

    expect(await after.getSecret("ws-1", "api-key")).toBe("re_abc123");
  });

  it("re-encrypts a secret under the active key", async () => {
    const store = createInMemoryVaultStore();
    const before = new Vault(store, { activeKeyId: "old", keys: { old: MASTER_KEY_A } });
    await before.setSecret("ws-1", "api-key", "re_abc123");

    const after = new Vault(store, { activeKeyId: "new", keys: { new: MASTER_KEY_B, old: MASTER_KEY_A } });
    const migrated = await after.reencryptSecret("ws-1", "api-key");

    expect(migrated).toBe(true);
    expect(await store.get("ws-1", "api-key")).toStartWith(`v3:${await keyFingerprint(MASTER_KEY_B)}:`);
    expect(await after.getSecret("ws-1", "api-key")).toBe("re_abc123");
  });

  it("leaves a secret alone when it is already under the active key", async () => {
    const store = createInMemoryVaultStore();
    const vault = new Vault(store, { activeKeyId: "old", keys: { old: MASTER_KEY_A } });
    await vault.setSecret("ws-1", "api-key", "re_abc123");

    expect(await vault.reencryptSecret("ws-1", "api-key")).toBe(false);
  });

  it("re-encrypts every secret in a workspace", async () => {
    const store = createInMemoryVaultStore();
    const before = new Vault(store, { activeKeyId: "old", keys: { old: MASTER_KEY_A } });
    await before.setSecret("ws-1", "key-a", "val1");
    await before.setSecret("ws-1", "key-b", "val2");

    const after = new Vault(store, { activeKeyId: "new", keys: { new: MASTER_KEY_B, old: MASTER_KEY_A } });
    const migrated = await after.reencryptWorkspace("ws-1");

    expect(migrated).toBe(2);
    expect(await store.get("ws-1", "key-a")).toStartWith(`v3:${await keyFingerprint(MASTER_KEY_B)}:`);
    expect(await store.get("ws-1", "key-b")).toStartWith(`v3:${await keyFingerprint(MASTER_KEY_B)}:`);
  });

  it("reports when the active key is missing from the keyring", () => {
    expect(
      () => new Vault(createInMemoryVaultStore(), { activeKeyId: "missing", keys: { old: MASTER_KEY_A } }),
    ).toThrow(VaultKeyError);
  });

  it("reports when a secret's key is missing from the keyring", async () => {
    const store = createInMemoryVaultStore();
    const before = new Vault(store, { activeKeyId: "old", keys: { old: MASTER_KEY_A } });
    await before.setSecret("ws-1", "api-key", "re_abc123");

    const after = new Vault(store, { activeKeyId: "new", keys: { new: MASTER_KEY_B } });

    await expect(after.getSecret("ws-1", "api-key")).rejects.toThrow(/not in the keyring/);
  });
});

/** The pre-v2 derivation, so the hard cut can be exercised against real data. */
async function deriveLegacyKey(workspaceId: string): Promise<CryptoKey> {
  const encoder = new TextEncoder();
  const hkdfKey = await crypto.subtle.importKey(
    "raw",
    encoder.encode(workspaceId),
    { name: "HKDF" },
    false,
    ["deriveBits"],
  );
  const derivedBits = await crypto.subtle.deriveBits(
    {
      name: "HKDF",
      salt: encoder.encode("workspace-vault-key"),
      info: encoder.encode("chester-hill-solutions/vault"),
      hash: "SHA-256",
    },
    hkdfKey,
    256,
  );
  return crypto.subtle.importKey("raw", new Uint8Array(derivedBits), { name: "AES-GCM" }, false, [
    "encrypt",
    "decrypt",
  ]);
}


describe("Vault ciphertext binding and rotation safety", () => {
  it("refuses a ciphertext copied from another key in the same workspace", async () => {
    const store = createInMemoryVaultStore();
    const vault = new Vault(store, "a".repeat(64));
    await vault.setSecret("ws", "alpha", "alpha-secret");
    await vault.setSecret("ws", "beta", "beta-secret");
    const alphaCiphertext = await store.get("ws", "alpha");
    await store.set("ws", "beta", alphaCiphertext!);

    await expect(vault.getSecret("ws", "beta")).rejects.toThrow(/altered|wrong/);
    expect(await vault.getSecret("ws", "alpha")).toBe("alpha-secret");
  });

  it("upgrades a legacy v2 record under the active key to the bound format", async () => {
    const store = createInMemoryVaultStore();
    const masterKey = "a".repeat(64);
    const derived = await deriveWorkspaceKey(masterKey, "ws");
    const ref = await keyFingerprint(masterKey);
    const legacy = (await encrypt("old-secret", derived, ref)).replace(/^v3:/, "v2:");
    await store.set("ws", "legacy", legacy);

    const vault = new Vault(store, masterKey);
    expect(await vault.getSecret("ws", "legacy")).toBe("old-secret");
    expect(await vault.reencryptSecret("ws", "legacy")).toBe(true);
    expect(await store.get("ws", "legacy")).toStartWith(`v3:${ref}:`);
    expect(await vault.getSecret("ws", "legacy")).toBe("old-secret");
    expect(await vault.reencryptSecret("ws", "legacy")).toBe(false);
  });

  it("retries rotation when a concurrent write changes the secret", async () => {
    const base = createInMemoryVaultStore();
    const keys = { old: "a".repeat(64), next: "b".repeat(64) };
    const writer = new Vault(base, { activeKeyId: "old", keys });
    await writer.setSecret("ws", "target", "old-value");

    let paused = false;
    let releaseGet!: () => void;
    const wrapper = {
      ...base,
      async get(workspaceId: string, key: string) {
        const value = await base.get(workspaceId, key);
        if (key === "target" && !paused) {
          paused = true;
          await new Promise<void>((resolve) => { releaseGet = resolve; });
        }
        return value;
      },
      compareAndSet: base.compareAndSet!,
    };
    const rotator = new Vault(wrapper, { activeKeyId: "next", keys });
    const rotation = rotator.reencryptSecret("ws", "target");
    while (!paused) await new Promise((resolve) => setTimeout(resolve, 0));
    await writer.setSecret("ws", "target", "new-value-from-user");
    releaseGet();
    expect(await rotation).toBe(true);

    const reader = new Vault(base, { activeKeyId: "next", keys });
    expect(await reader.getSecret("ws", "target")).toBe("new-value-from-user");
    expect(await base.get("ws", "target")).toStartWith(`v3:${await keyFingerprint(keys.next)}:`);
  });

  it("throws VAULT_CONFLICT when compare-and-set keeps losing the race", async () => {
    const base = createInMemoryVaultStore();
    const keys = { old: "a".repeat(64), next: "b".repeat(64) };
    const writer = new Vault(base, { activeKeyId: "old", keys });
    await writer.setSecret("ws", "target", "still-here");
    const store = { ...base, compareAndSet: async () => false };
    const rotator = new Vault(store, { activeKeyId: "next", keys });

    await expect(rotator.reencryptSecret("ws", "target")).rejects.toMatchObject({
      code: "VAULT_CONFLICT",
    });
    expect(await writer.getSecret("ws", "target")).toBe("still-here");
    expect(await base.get("ws", "target")).toStartWith(`v3:${await keyFingerprint(keys.old)}:`);
  });

  it("falls back to a plain write when a legacy store has no compare-and-set", async () => {
    const base = createInMemoryVaultStore();
    const legacy = {
      get: base.get,
      set: base.set,
      delete: base.delete,
      listMetadata: base.listMetadata,
    };
    const keys = { old: "a".repeat(64), next: "b".repeat(64) };
    const writer = new Vault(legacy, { activeKeyId: "old", keys });
    await writer.setSecret("ws", "target", "legacy-value");
    const rotator = new Vault(legacy, { activeKeyId: "next", keys });

    expect(await rotator.reencryptSecret("ws", "target")).toBe(true);
    expect(await base.get("ws", "target")).toStartWith(`v3:${await keyFingerprint(keys.next)}:`);
    expect(await rotator.getSecret("ws", "target")).toBe("legacy-value");
  });
});

describe("reader-first rollout", () => {
  it("rotates keys without upgrading v2 or downgrading bound rows on rollback", async () => {
    const store = createInMemoryVaultStore();
    const old = new Vault(store, MASTER_KEY_A, "reader-first");
    await old.setSecret("ws", "legacy", "before");
    expect(await old.reencryptSecret("ws", "legacy")).toBe(false);
    await new Vault(store, MASTER_KEY_A).setSecret("ws", "bound", "new");
    const rollback = new Vault(store, {
      activeKeyId: "b", keys: { a: MASTER_KEY_A, b: MASTER_KEY_B },
    }, "reader-first");
    expect(await rollback.reencryptWorkspace("ws")).toBe(2);
    expect(await store.get("ws", "legacy")).toStartWith("v2:");
    expect(await store.get("ws", "bound")).toStartWith("v3:");
    const current = new Vault(store, MASTER_KEY_B);
    expect(await current.getSecret("ws", "legacy")).toBe("before");
    expect(await current.getSecret("ws", "bound")).toBe("new");
    await rollback.setSecret("ws", "bound", "updated");
    await store.set("ws", "copy", (await store.get("ws", "bound"))!);
    await expect(rollback.getSecret("ws", "copy")).rejects.toBeInstanceOf(VaultKeyError);
  });

  it("does not overwrite a concurrent v3 insert or resurrect a deleted credential", async () => {
    const store = createInMemoryVaultStore();
    const writer = new Vault(store, MASTER_KEY_A);
    const stale = new Vault({
      ...store,
      async get(workspace, key) {
        const prior = await store.get(workspace, key);
        if (prior === null) await writer.setSecret(workspace, key, "winner");
        else await writer.deleteSecret(workspace, key);
        return prior;
      },
    }, MASTER_KEY_A, "reader-first");
    await expect(stale.setSecret("ws", "token", "lost")).rejects.toMatchObject({ code: "VAULT_CONFLICT" });
    expect(await writer.getSecret("ws", "token")).toBe("winner");
    await expect(stale.setSecret("ws", "token", "lost")).rejects.toMatchObject({ code: "VAULT_CONFLICT" });
    expect(await writer.getSecret("ws", "token")).toBeNull();
  });
});
