import { describe, expect, test } from "bun:test";

import { providerCredentialCatalog } from "./index.js";

const documentedApiHosts: Record<string, string> = {
  resend: "api.resend.com",
  cloudflare: "api.cloudflare.com",
  github: "api.github.com",
  "google-search-console": "www.googleapis.com",
};

describe("provider credential catalog", () => {
  test("every descriptor has safe URLs, fields, and a fixed read-only API host", () => {
    for (const descriptor of Object.values(providerCredentialCatalog)) {
      expect(descriptor.revokeUrl).toBeTruthy();
      expect(descriptor.instructions.docsUrl).toBeTruthy();
      expect(descriptor.instructions.createUrl).toBeTruthy();
      for (const value of [
        descriptor.revokeUrl,
        descriptor.instructions.docsUrl,
        descriptor.instructions.createUrl,
      ]) {
        expect(new URL(value).protocol).toBe("https:");
      }

      expect(["GET", "HEAD"]).toContain(descriptor.verify.method);
      expect(descriptor.verify.host).toBe(documentedApiHosts[descriptor.id]);
      expect(descriptor.fields.length).toBeGreaterThan(0);
      for (const field of descriptor.fields) {
        if (!field.secret) expect(field.label.trim()).not.toBe("");
      }
    }
  });

  test("the catalog exposes only the requested providers", () => {
    expect(Object.keys(providerCredentialCatalog).sort()).toEqual([
      "cloudflare",
      "github",
      "googleSearchConsole",
      "resend",
    ]);
  });
});
