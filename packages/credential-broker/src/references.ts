/**
 * Host-registered credential references for agent-facing operations.
 *
 * An agent names only an exact alias. The alias maps inside the verified
 * workspace to an internal vault key; the public descriptor carries provider
 * metadata from the credential catalog and never the storage mapping.
 * Unknown aliases, near matches and other workspaces resolve to nothing.
 */

import {
  createCredentialManifest,
  providerCredentialCatalog,
  type CredentialManifestEntry,
} from "@chester-hill-solutions/credential-catalog";

/** The only alias registered for the pilot. */
export const PILOT_REFERENCE = "vault://connection/github";
export const PILOT_OPERATION = "github.repository.inspect";

export interface CredentialReferenceDescriptor {
  readonly ref: string;
  readonly provider: string;
  readonly operations: readonly string[];
  /** Provider metadata from the catalog: labels, field shape, setup links. */
  readonly providerMetadata: CredentialManifestEntry;
}

export interface ResolvedCredentialReference {
  readonly ref: string;
  readonly provider: string;
  /** Verified workspace the host resolved this alias inside. */
  readonly workspaceId: string;
  /** Internal vault key; trusted host code only, never shown to an agent. */
  readonly credentialRef: string;
}

interface Registration {
  readonly descriptor: CredentialReferenceDescriptor;
  readonly provider: string;
  readonly credentialRef: string;
}

function deepFreeze<T>(value: T): T {
  if (typeof value === "object" && value !== null) {
    for (const child of Object.values(value)) deepFreeze(child);
    Object.freeze(value);
  }
  return value;
}

function pilotRegistration(): Registration {
  const [metadata] = createCredentialManifest({ github: providerCredentialCatalog.github });
  if (!metadata) throw new Error("GitHub credential metadata is unavailable.");
  const descriptor: CredentialReferenceDescriptor = deepFreeze({
    ref: PILOT_REFERENCE,
    provider: "github",
    operations: [PILOT_OPERATION],
    providerMetadata: metadata,
  });
  return { descriptor, provider: "github", credentialRef: "connection.github" };
}

const registrations = new Map<string, Registration>([
  [PILOT_REFERENCE, pilotRegistration()],
]);

const descriptors = deepFreeze([...registrations.values()].map((entry) => entry.descriptor));

const WORKSPACE_PATTERN = /^[A-Za-z0-9][A-Za-z0-9_.:-]{0,255}$/;

/** Public descriptors an agent may discover, limited to approved operations. */
export function listCredentialDescriptors(): readonly CredentialReferenceDescriptor[] {
  return descriptors;
}

/** Exact alias lookup; returns the public descriptor only. */
export function describeCredentialReference(ref: unknown): CredentialReferenceDescriptor | undefined {
  if (typeof ref !== "string") return undefined;
  const registration = registrations.get(ref);
  return registration?.descriptor;
}

/**
 * Resolve an agent-supplied alias inside a verified workspace. The alias never
 * encodes a workspace, and an invalid or foreign workspace yields nothing.
 */
export function resolveCredentialReference(
  ref: unknown,
  workspaceId: unknown,
): ResolvedCredentialReference | null {
  if (typeof ref !== "string" || typeof workspaceId !== "string") return null;
  if (!WORKSPACE_PATTERN.test(workspaceId)) return null;
  const registration = registrations.get(ref);
  if (!registration) return null;
  return deepFreeze({
    ref: ref,
    provider: registration.provider,
    workspaceId,
    credentialRef: registration.credentialRef,
  });
}
