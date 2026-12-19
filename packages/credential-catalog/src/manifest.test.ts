import { describe, expect, test } from "bun:test";

import { createCredentialManifest, providerCredentialCatalog } from "./index.js";

describe("createCredentialManifest", () => {
  test("mirrors the catalog without values or placeholders", () => {
    const manifest = createCredentialManifest();
    const providers = Object.values(providerCredentialCatalog);

    expect(manifest.map((entry) => entry.id)).toEqual(providers.map((provider) => provider.id));

    const serialized = JSON.stringify(manifest);
    for (const [index, provider] of providers.entries()) {
      const entry = manifest[index]!;
      expect(entry.displayName).toBe(provider.displayName);
      expect(entry.revokeUrl).toBe(provider.revokeUrl);
      expect(entry.instructions).toEqual({
        title: provider.instructions.title,
        steps: [...provider.instructions.steps],
        docsUrl: provider.instructions.docsUrl,
        createUrl: provider.instructions.createUrl,
      });
      expect(entry.scopes).toEqual(
        provider.scopes === undefined ? undefined : [...provider.scopes],
      );
      expect(entry.fields.map((field) => field.key)).toEqual(
        provider.fields.map((field) => field.key),
      );

      for (const field of entry.fields) {
        expect(Object.keys(field).sort()).toEqual(
          [
            "key",
            "kind",
            "label",
            "required",
            "secret",
            ...(field.docsUrl === undefined ? [] : ["docsUrl"]),
          ].sort(),
        );
      }
      for (const field of provider.fields) {
        if (field.placeholder !== undefined) {
          expect(serialized).not.toContain(field.placeholder);
        }
      }
    }
  });

  test("secret fields expose metadata only", () => {
    const manifest = createCredentialManifest();
    for (const entry of manifest) {
      for (const field of entry.fields) {
        if (!field.secret) continue;
        expect("value" in field).toBe(false);
        expect("placeholder" in field).toBe(false);
        expect("default" in field).toBe(false);
      }
    }
  });

  test("accepts a custom descriptor record", () => {
    const [entry] = createCredentialManifest({ custom: providerCredentialCatalog.github });
    const github = createCredentialManifest().find((item) => item.id === "github");
    expect(entry?.id).toBe("github");
    expect(entry?.fields).toEqual(github?.fields);
  });
});
