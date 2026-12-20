import { fromBase64 as decodeBase64, toBase64 } from "@chester-hill-solutions/encoding";

import { createTelemetry } from "@chester-hill-solutions/telemetry";
import { VaultFormatError, VaultKeyError } from "./errors.js";

export { VaultKeyError } from "./errors.js";

const telemetry = createTelemetry("@chester-hill-solutions/vault");
const ALGORITHM = "AES-GCM";
const KEY_LENGTH = 256;
const IV_LENGTH = 12;
const HKDF_SALT = "chester-hill-solutions/vault";
const HKDF_INFO_PREFIX = "workspace:";
const MASTER_KEY_HEX_LENGTH = 64;
const MASTER_KEY_PATTERN = /^[0-9a-fA-F]{64}$/;
const KEY_REF_PATTERN = /^[A-Za-z0-9._-]{1,64}$/;

/** Current ciphertext format version. Bump when the derivation or framing changes. */
export const CIPHERTEXT_VERSION = "v3";
/** Versions still readable. v2 records were written before key binding was added. */
const READABLE_VERSIONS = new Set(["v2", CIPHERTEXT_VERSION]);

/**
 * Parses a master key from hex into raw bytes.
 *
 * The master key must be exactly 64 hex characters (32 bytes). Anything else
 * is rejected rather than silently coerced, so a truncated or mistyped key
 * fails at startup instead of producing ciphertext nobody can read.
 */
export function parseMasterKey(masterKeyHex?: string): Uint8Array<ArrayBuffer> {
  if (masterKeyHex === undefined) {
    throw new VaultKeyError(
      "A 64-hex master key must be passed to Vault / createVault, e.g. from the host's secret manager.",
    );
  }
  const hex = typeof masterKeyHex === "string" ? masterKeyHex.trim() : "";
  if (!MASTER_KEY_PATTERN.test(hex)) {
    throw new VaultKeyError(
      `Master key must be ${MASTER_KEY_HEX_LENGTH} hex characters (32 bytes), e.g. the output of \`openssl rand -hex 32\``,
    );
  }
  const bytes = new Uint8Array(MASTER_KEY_HEX_LENGTH / 2);
  for (let i = 0; i < bytes.length; i++) {
    bytes[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return bytes;
}

function masterKeyBytes(masterKeyHex?: string): Uint8Array<ArrayBuffer> {
  return parseMasterKey(masterKeyHex);
}

function fromBase64(value: string): Uint8Array<ArrayBuffer> {
  try {
    return decodeBase64(value);
  } catch {
    throw new VaultKeyError("Stored secret is malformed: the payload is not valid base64.");
  }
}

/**
 * Derives the per-workspace AES-256-GCM key from the master key.
 *
 * The master key is the HKDF input keying material, so the derived key
 * changes whenever the master key changes. The workspace id only separates
 * one workspace's key from another's.
 */
export async function deriveWorkspaceKey(
  masterKeyHex: string,
  workspaceId: string,
): Promise<CryptoKey> {
  const encoder = new TextEncoder();
  const hkdfKey = await crypto.subtle.importKey(
    "raw",
    masterKeyBytes(masterKeyHex),
    { name: "HKDF" },
    false,
    ["deriveBits"],
  );
  const derivedBits = await crypto.subtle.deriveBits(
    {
      name: "HKDF",
      salt: encoder.encode(HKDF_SALT),
      info: encoder.encode(`${HKDF_INFO_PREFIX}${workspaceId}`),
      hash: "SHA-256",
    },
    hkdfKey,
    KEY_LENGTH,
  );
  return crypto.subtle.importKey(
    "raw",
    new Uint8Array(derivedBits),
    { name: ALGORITHM },
    false,
    ["encrypt", "decrypt"],
  );
}

/**
 * A short fingerprint of the master key material.
 *
 * Stored in the ciphertext so a secret names the key that wrote it. Labels in
 * a keyring are for humans and can be renamed freely; the fingerprint cannot
 * drift, so a secret written before a rotation stays readable after it.
 */
export async function keyFingerprint(masterKeyHex: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", parseMasterKey(masterKeyHex));
  return Array.from(new Uint8Array(digest).slice(0, 8))
    .map(byte => byte.toString(16).padStart(2, "0"))
    .join("");
}

export interface ParsedCiphertext {
  version: string;
  keyRef: string;
  payload: string;
}

/**
 * Splits a stored secret into its format version, key reference, and payload.
 *
 * Secrets written before the v2 format carry no version marker and cannot be
 * read back; they are rejected with an actionable message rather than an
 * opaque crypto failure.
 */
export function parseCiphertext(value: string): ParsedCiphertext {
  const match = /^v(\d+):/.exec(value);
  if (!match) {
    throw new VaultFormatError(
      "Stored secret uses the pre-v2 ciphertext format and cannot be decrypted. Re-enter the credential to store it again.",
    );
  }
  const version = `v${match[1]}`;
  if (!READABLE_VERSIONS.has(version)) {
    throw new VaultFormatError(
      `Unsupported secret format ${version}; this vault reads ${[...READABLE_VERSIONS].join(" and ")}.`,
    );
  }
  const rest = value.slice(match[0].length);
  const separator = rest.indexOf(":");
  if (separator === -1) throw new VaultFormatError("Stored secret is malformed.");
  const keyRef = rest.slice(0, separator);
  const payload = rest.slice(separator + 1);
  if (!KEY_REF_PATTERN.test(keyRef)) throw new VaultFormatError("Stored secret is malformed.");
  if (!payload) throw new VaultFormatError("Stored secret is malformed.");
  return { version, keyRef, payload };
}

/**
 * The associated data binding a ciphertext to one workspace and key name.
 *
 * AES-GCM authenticates this value alongside the payload, so copying a
 * ciphertext from one key to another in the same workspace fails decryption
 * instead of silently substituting one credential for another.
 */
export function secretAssociatedData(workspaceId: string, key: string): string {
  return JSON.stringify(["chester-hill-solutions/vault/secret", workspaceId, key]);
}

/**
 * Encrypts a plaintext into a tagged `v3:<keyRef>:<base64>` ciphertext.
 *
 * Pass `associatedData` (see {@link secretAssociatedData}) to bind the
 * ciphertext to its workspace and key name. Callers that omit it keep the
 * legacy unbound behaviour for data outside the per-secret vault layout.
 */
export async function encrypt(
  plaintext: string,
  key: CryptoKey,
  keyRef: string,
  associatedData?: string,
): Promise<string> {
  return encryptForWrite(plaintext, key, keyRef, { mode: "v3", previous: null }, associatedData);
}

export type VaultWriteMode = "v3" | "reader-first";

/** Only a reader-first deployment may create v2 records. Callers must guard
 * the write against replacement of the observed row, including absence. */
export async function encryptForWrite(
  plaintext: string,
  key: CryptoKey,
  keyRef: string,
  { mode, previous }: { mode: VaultWriteMode; previous: string | null },
  associatedData?: string,
): Promise<string> {
  return telemetry.withSpan("vault.encrypt", async () => {
    if (mode !== "v3" && mode !== "reader-first") throw new TypeError("Invalid Vault write mode");
    const legacy = mode === "reader-first" && (previous === null || parseCiphertext(previous).version === "v2");
    if (legacy) associatedData = undefined;
    if (!KEY_REF_PATTERN.test(keyRef)) {
      throw new VaultKeyError(
        `Key reference "${keyRef}" is not allowed; use letters, digits, dot, underscore or dash.`,
      );
    }
    const iv = crypto.getRandomValues(new Uint8Array(IV_LENGTH));
    const encrypted = await crypto.subtle.encrypt(
      {
        name: ALGORITHM,
        iv,
        ...(associatedData === undefined
          ? {}
          : { additionalData: new TextEncoder().encode(associatedData) }),
      },
      key,
      new TextEncoder().encode(plaintext),
    );
    const combined = new Uint8Array(iv.length + encrypted.byteLength);
    combined.set(iv);
    combined.set(new Uint8Array(encrypted), iv.length);
    return `${legacy ? "v2" : CIPHERTEXT_VERSION}:${keyRef}:${toBase64(combined)}`;
  });
}

/**
 * Decrypts a tagged ciphertext with the key for its key reference.
 *
 * v2 records carried no associated data; v3 records do. Pass the same
 * `associatedData` that was used to encrypt a v3 record. The value is ignored
 * for v2 so callers can pass the binding unconditionally while legacy records
 * are still being read.
 */
export async function decrypt(
  ciphertext: string,
  key: CryptoKey,
  associatedData?: string,
): Promise<string> {
  return telemetry.withSpan("vault.decrypt", async () => {
    const { version, payload } = parseCiphertext(ciphertext);
    const binding = version === "v2" ? undefined : associatedData;
    const combined = fromBase64(payload);
    const iv = combined.subarray(0, IV_LENGTH);
    const data = combined.subarray(IV_LENGTH);
    try {
      const decrypted = await crypto.subtle.decrypt(
        {
          name: ALGORITHM,
          iv,
          ...(binding === undefined
            ? {}
            : { additionalData: new TextEncoder().encode(binding) }),
        },
        key,
        data,
      );
      return new TextDecoder().decode(decrypted);
    } catch {
      throw new VaultKeyError(
        "Failed to decrypt secret: the master key for this workspace is wrong, or the stored value was altered.",
      );
    }
  });
}
