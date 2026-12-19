import { describe, expect, test } from "bun:test";

import {
  providerCredentialCatalog,
  validateCredentialInput,
  type CredentialField,
  type ProviderCredentialDescriptor,
} from "./index.js";

function descriptor(fields: CredentialField[]): ProviderCredentialDescriptor {
  return {
    id: "test",
    displayName: "Test",
    auth: { type: "bearer", field: "token" },
    fields,
    instructions: {
      title: "Test provider",
      steps: [],
      docsUrl: "https://example.com/docs",
      createUrl: "https://example.com/create",
    },
    revokeUrl: "https://example.com/revoke",
    verify: { method: "GET", host: "api.example.com", path: "/" },
  };
}

describe("validateCredentialInput", () => {
  test("accepts a complete input for every existing descriptor", () => {
    for (const provider of Object.values(providerCredentialCatalog)) {
      const input = Object.fromEntries(provider.fields.map((field) => [field.key, "test-value"]));
      expect(validateCredentialInput(provider, input)).toEqual({ ok: true });
    }
  });

  test("a required field that is missing or empty is 'missing'", () => {
    expect(validateCredentialInput(providerCredentialCatalog.resend, {})).toEqual({
      ok: false,
      errors: [{ field: "apiKey", reason: "missing" }],
    });
    expect(validateCredentialInput(providerCredentialCatalog.resend, { apiKey: "" })).toEqual({
      ok: false,
      errors: [{ field: "apiKey", reason: "missing" }],
    });
  });

  test("an optional field may be absent or empty", () => {
    const optional = descriptor([{ key: "note", label: "Note", secret: false, minLength: 5 }]);
    expect(validateCredentialInput(optional, {})).toEqual({ ok: true });
    expect(validateCredentialInput(optional, { note: "" })).toEqual({ ok: true });
  });

  test("a non-string value is 'not_string'", () => {
    const input = { token: 42 } as unknown as Record<string, string>;
    expect(
      validateCredentialInput(
        descriptor([{ key: "token", label: "Token", secret: true, required: true }]),
        input,
      ),
    ).toEqual({ ok: false, errors: [{ field: "token", reason: "not_string" }] });
  });

  test("a value shorter than minLength is 'too_short'", () => {
    expect(
      validateCredentialInput(
        descriptor([
          { key: "token", label: "Token", secret: true, required: true, minLength: 8 },
        ]),
        { token: "short" },
      ),
    ).toEqual({ ok: false, errors: [{ field: "token", reason: "too_short" }] });
    expect(
      validateCredentialInput(
        descriptor([
          { key: "token", label: "Token", secret: true, required: true, minLength: 8 },
        ]),
        { token: "long enough" },
      ),
    ).toEqual({ ok: true });
  });

  test("a value without the declared prefix is 'prefix'", () => {
    expect(
      validateCredentialInput(
        descriptor([
          { key: "token", label: "Token", secret: true, required: true, startsWith: "ghp_" },
        ]),
        { token: "other_123" },
      ),
    ).toEqual({ ok: false, errors: [{ field: "token", reason: "prefix" }] });
  });

  test("a value outside the enum is 'enum'", () => {
    const region = descriptor([
      {
        key: "region",
        label: "Region",
        secret: false,
        required: true,
        values: ["us", "eu"],
      },
    ]);
    expect(validateCredentialInput(region, { region: "apac" })).toEqual({
      ok: false,
      errors: [{ field: "region", reason: "enum" }],
    });
    expect(validateCredentialInput(region, { region: "eu" })).toEqual({ ok: true });
  });

  test("reports one stable error per bad field and never echoes a value", () => {
    const secret = "super-secret-value";
    const result = validateCredentialInput(
      descriptor([
        { key: "first", label: "First", secret: true, required: true },
        { key: "second", label: "Second", secret: true, required: true, minLength: 99 },
        { key: "third", label: "Third", secret: true, required: true },
      ]),
      { first: secret, second: secret },
    );

    expect(result).toEqual({
      ok: false,
      errors: [
        { field: "second", reason: "too_short" },
        { field: "third", reason: "missing" },
      ],
    });
    expect(JSON.stringify(result)).not.toContain(secret);
  });
});
