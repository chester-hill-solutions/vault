import { describe, expect, it } from "bun:test";

import {
  VaultAccessError,
  VaultError,
  VaultFormatError,
  VaultKeyError,
  VaultNotFoundError,
} from "./errors.js";
import { Vault, createInMemoryVaultStore } from "./vault.js";

const MASTER_KEY = "a".repeat(64);

describe("vault error taxonomy", () => {
  it("assigns stable codes and names throughout the hierarchy", () => {
    const errors = [
      [new VaultKeyError("key"), "VAULT_KEY", "VaultKeyError"],
      [new VaultFormatError("format"), "VAULT_FORMAT", "VaultFormatError"],
      [new VaultAccessError("access"), "VAULT_ACCESS", "VaultAccessError"],
      [new VaultNotFoundError("missing"), "VAULT_NOT_FOUND", "VaultNotFoundError"],
    ] as const;

    for (const [error, code, name] of errors) {
      expect(error).toBeInstanceOf(VaultError);
      expect(error.code).toBe(code);
      expect(error.name).toBe(name);
    }
    expect(new VaultFormatError("format")).toBeInstanceOf(VaultKeyError);
  });
});
