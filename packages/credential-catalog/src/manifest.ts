import { providerCredentialCatalog } from "./catalog.js";
import type { CredentialFieldKind, ProviderCredentialDescriptor } from "./types.js";

export interface CredentialManifestField {
  key: string;
  label: string;
  secret: boolean;
  required: boolean;
  kind: CredentialFieldKind;
  docsUrl?: string;
}

export interface CredentialManifestEntry {
  id: string;
  displayName: string;
  fields: CredentialManifestField[];
  instructions: {
    title: string;
    steps: string[];
    docsUrl: string;
    createUrl: string;
  };
  scopes?: string[];
  revokeUrl: string;
}

/**
 * Provider metadata an agent may read: field names and properties, setup
 * instructions, docs and revocation links. Values, placeholders and defaults
 * are deliberately absent, so the manifest can be shown without leaking a
 * credential or teaching an agent a fake one.
 */
export function createCredentialManifest(
  descriptors: Record<string, ProviderCredentialDescriptor> = providerCredentialCatalog,
): CredentialManifestEntry[] {
  return Object.values(descriptors).map((descriptor) => ({
    id: descriptor.id,
    displayName: descriptor.displayName,
    fields: descriptor.fields.map((field) => ({
      key: field.key,
      label: field.label,
      secret: field.secret,
      required: field.required === true,
      kind: field.kind ?? "string",
      ...(field.docsUrl === undefined ? {} : { docsUrl: field.docsUrl }),
    })),
    instructions: {
      title: descriptor.instructions.title,
      steps: [...descriptor.instructions.steps],
      docsUrl: descriptor.instructions.docsUrl,
      createUrl: descriptor.instructions.createUrl,
    },
    ...(descriptor.scopes === undefined ? {} : { scopes: [...descriptor.scopes] }),
    revokeUrl: descriptor.revokeUrl,
  }));
}
