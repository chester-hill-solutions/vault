import { describe, expect, test } from "bun:test";
import { createCredentialRedactor } from "./redact.js";

const secretFields = [{ key: "apiKey", secret: true }] as const;

describe("createCredentialRedactor", () => {
  test("redacts a declared secret at any length", () => {
    const redactor = createCredentialRedactor({
      fields: secretFields,
      values: { apiKey: "abc" },
    });
    expect(redactor.redact("the value is abc")).toBe("the value is [redacted]");
  });

  test("does not redact a short ordinary word", () => {
    const redactor = createCredentialRedactor({ known: ["cat"] });
    expect(redactor.redact("the cat sat")).toBe("the cat sat");
  });

  test("does not redact a short non-secret field value", () => {
    const redactor = createCredentialRedactor({
      fields: [{ key: "user", secret: false }],
      values: { user: "abc" },
    });
    expect(redactor.redact("user abc")).toBe("user abc");
  });

  test("redacts secrets inside nested JSON", () => {
    const redactor = createCredentialRedactor({
      fields: secretFields,
      values: { apiKey: "abc" },
    });
    const payload = JSON.stringify({
      auth: { apiKey: "abc", expiresIn: 3600 },
      retries: [{ apiKey: "abc" }],
    });
    expect(redactor.redact(payload)).toBe(
      JSON.stringify({
        auth: { apiKey: "[redacted]", expiresIn: 3600 },
        retries: [{ apiKey: "[redacted]" }],
      }),
    );
  });

  test("redacts secrets in error messages and keeps the pattern rules", () => {
    const redactor = createCredentialRedactor({
      fields: secretFields,
      values: { apiKey: "abc" },
    });
    expect(
      redactor.redact(
        "login failed for abc: upstream timeout (API_KEY=supersecretvalue)",
      ),
    ).toBe(
      "login failed for [redacted]: upstream timeout (API_KEY=[redacted])",
    );
  });

  test("redacts the longest matching value first", () => {
    const redactor = createCredentialRedactor({
      fields: secretFields,
      values: { apiKey: "prefixsecretABCtail" },
      known: ["secretABC"],
    });
    expect(redactor.redact("prefixsecretABCtail")).toBe("[redacted]");
  });

  test("runs the heuristic pass with no options", () => {
    const redactor = createCredentialRedactor();
    expect(redactor.redact("API_KEY=abcdefgh")).toBe("API_KEY=[redacted]");
  });

  test("uses a custom replacement for exact and heuristic matches", () => {
    const redactor = createCredentialRedactor({
      fields: secretFields,
      values: { apiKey: "abc" },
      replacement: "<hidden>",
    });
    expect(redactor.redact("abc and API_KEY=zzzzzzzz")).toBe(
      "<hidden> and API_KEY=<hidden>",
    );
  });

  test("returns an empty string for non-string input", () => {
    const redactor = createCredentialRedactor();
    expect(redactor.redact(null)).toBe("");
    expect(redactor.redact(42)).toBe("");
  });

  test("rejects invalid options", () => {
    expect(() => createCredentialRedactor("not-an-object" as never)).toThrow(
      /options must be an object/,
    );
    expect(() =>
      createCredentialRedactor({ fields: "not-an-array" as never }),
    ).toThrow(TypeError);
    expect(() =>
      createCredentialRedactor({ fields: [null] as never }),
    ).toThrow(TypeError);
    expect(() =>
      createCredentialRedactor({ fields: [{ key: 1, secret: true }] as never }),
    ).toThrow(TypeError);
    expect(() =>
      createCredentialRedactor({
        fields: [{ key: "x", secret: "yes" }] as never,
      }),
    ).toThrow(TypeError);
    expect(() =>
      createCredentialRedactor({ values: null as never }),
    ).toThrow(TypeError);
    expect(() =>
      createCredentialRedactor({ values: "nope" as never }),
    ).toThrow(TypeError);
    expect(() =>
      createCredentialRedactor({ values: { x: 1 } as never }),
    ).toThrow(TypeError);
    expect(() =>
      createCredentialRedactor({ known: "nope" as never }),
    ).toThrow(TypeError);
    expect(() =>
      createCredentialRedactor({ known: [1] as never }),
    ).toThrow(TypeError);
    expect(() =>
      createCredentialRedactor({ replacement: "   " }),
    ).toThrow(TypeError);
  });
});
