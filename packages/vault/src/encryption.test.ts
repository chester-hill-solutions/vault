import { describe, expect, it } from "bun:test";

import {
  VaultKeyError,
  decrypt,
  deriveWorkspaceKey,
  encrypt,
  keyFingerprint,
  secretAssociatedData,
} from "./encryption.js";

const MASTER_KEY_A = "a".repeat(64);
const MASTER_KEY_B = "b".repeat(64);

describe("workspace key derivation", () => {
  it("derives a different workspace key when the master key changes", async () => {
    const keyA = await deriveWorkspaceKey(MASTER_KEY_A, "ws-1");
    const keyB = await deriveWorkspaceKey(MASTER_KEY_B, "ws-1");

    const cipher = await encrypt("top-secret", keyA);

    await expect(decrypt(cipher, keyB)).rejects.toThrow();
  });

  it("derives a different workspace key for a different workspace", async () => {
    const keyWs1 = await deriveWorkspaceKey(MASTER_KEY_A, "ws-1");
    const keyWs2 = await deriveWorkspaceKey(MASTER_KEY_A, "ws-2");

    const cipher = await encrypt("top-secret", keyWs1);

    await expect(decrypt(cipher, keyWs2)).rejects.toThrow();
  });
});

describe("master key validation", () => {
  it("throws a vault key error when no key is passed, even without the runtime global", async () => {
    // Build the property key without referring to the runtime global identifier.
    const runtimeGlobalName = ["pro", "cess"].join("");
    const runtimeGlobalDescriptor = Object.getOwnPropertyDescriptor(globalThis, runtimeGlobalName);
    expect(Reflect.deleteProperty(globalThis, runtimeGlobalName)).toBe(true);

    try {
      // @ts-expect-error Intentionally test an omitted key at runtime.
      await expect(deriveWorkspaceKey()).rejects.toThrow(VaultKeyError);
      // @ts-expect-error Intentionally test an omitted key at runtime.
      await expect(deriveWorkspaceKey()).rejects.toThrow(
        /64-hex master key must be passed to Vault \/ createVault/,
      );
    } finally {
      if (runtimeGlobalDescriptor) {
        Object.defineProperty(globalThis, runtimeGlobalName, runtimeGlobalDescriptor);
      }
    }
  });

  it("rejects a master key that is not hex", async () => {
    await expect(deriveWorkspaceKey("z".repeat(64), "ws-1")).rejects.toThrow(VaultKeyError);
  });

  it("rejects a master key of the wrong length", async () => {
    await expect(deriveWorkspaceKey("abcd", "ws-1")).rejects.toThrow(VaultKeyError);
  });

  it("explains what a valid master key looks like", async () => {
    await expect(deriveWorkspaceKey("abcd", "ws-1")).rejects.toThrow(/64 hex characters/i);
  });
});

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

describe("ciphertext format", () => {
  it("tags ciphertexts with the format version and the key id", async () => {
    const key = await deriveWorkspaceKey(MASTER_KEY_A, "ws-1");

    const cipher = await encrypt("top-secret", key, "k1");

    expect(cipher.startsWith("v3:k1:")).toBe(true);
  });

  it("round-trips a tagged ciphertext", async () => {
    const key = await deriveWorkspaceKey(MASTER_KEY_A, "ws-1");
    const cipher = await encrypt("top-secret", key, "k1");

    expect(await decrypt(cipher, key)).toBe("top-secret");
  });

  it("stores the payload as standard base64", async () => {
    const key = await deriveWorkspaceKey(MASTER_KEY_A, "ws-1");
    const cipher = await encrypt("top-secret", key, "k1");

    const payload = cipher.slice("v3:k1:".length);
    const binary = atob(payload);

    expect(binary.length).toBeGreaterThan(12);
  });

  it("refuses a legacy ciphertext and tells the operator to re-enter the credential", async () => {
    const key = await deriveWorkspaceKey(MASTER_KEY_A, "ws-1");
    const legacy = await encryptLegacy("top-secret", key);

    await expect(decrypt(legacy, key)).rejects.toThrow(/re-enter/i);
  });

  it("refuses an unknown format version", async () => {
    const key = await deriveWorkspaceKey(MASTER_KEY_A, "ws-1");
    const cipher = await encrypt("top-secret", key, "k1");

    await expect(decrypt(cipher.replace("v3:", "v9:"), key)).rejects.toThrow(/unsupported/i);
  });

  it("reports a wrong master key as a key error", async () => {
    const keyA = await deriveWorkspaceKey(MASTER_KEY_A, "ws-1");
    const keyB = await deriveWorkspaceKey(MASTER_KEY_B, "ws-1");
    const cipher = await encrypt("top-secret", keyA);

    await expect(decrypt(cipher, keyB)).rejects.toThrow(VaultKeyError);
  });

  it("reports a corrupted payload as a key error", async () => {
    const key = await deriveWorkspaceKey(MASTER_KEY_A, "ws-1");

    await expect(decrypt("v3:k1:!!!not-base64!!!", key)).rejects.toThrow(VaultKeyError);
  });

  it("still decrypts a v2 record written without associated data", async () => {
    const key = await deriveWorkspaceKey(MASTER_KEY_A, "ws-1");
    const v3 = await encrypt("top-secret", key, "k1");
    const v2 = v3.replace(/^v3:/, "v2:");

    expect(await decrypt(v2, key)).toBe("top-secret");
    // Callers may pass the binding unconditionally: v2 records never used it.
    expect(await decrypt(v2, key, secretAssociatedData("ws-1", "k1"))).toBe("top-secret");
  });

  it("binds associated data so a ciphertext cannot be moved to another context", async () => {
    const key = await deriveWorkspaceKey(MASTER_KEY_A, "ws-1");
    const cipher = await encrypt("top-secret", key, "k1", secretAssociatedData("ws-1", "alpha"));

    expect(await decrypt(cipher, key, secretAssociatedData("ws-1", "alpha"))).toBe("top-secret");
    await expect(decrypt(cipher, key, secretAssociatedData("ws-1", "beta"))).rejects.toThrow(VaultKeyError);
    await expect(decrypt(cipher, key)).rejects.toThrow(VaultKeyError);
  });
});

describe("key fingerprints", () => {
  it("gives the same fingerprint for the same master key", async () => {
    expect(await keyFingerprint(MASTER_KEY_A)).toBe(await keyFingerprint(MASTER_KEY_A));
  });

  it("gives different fingerprints for different master keys", async () => {
    expect(await keyFingerprint(MASTER_KEY_A)).not.toBe(await keyFingerprint(MASTER_KEY_B));
  });

  it("does not reveal the master key", async () => {
    const fingerprint = await keyFingerprint(MASTER_KEY_A);

    expect(fingerprint).toHaveLength(16);
    expect(fingerprint).not.toContain(MASTER_KEY_A);
  });
});
