import { describe, expect, it } from "bun:test";

import { createSecretPolicy, type SecretAction } from "./policy.js";

describe("createSecretPolicy", () => {
  it("denies by default, including unknown actions and empty grants", () => {
    const policy = createSecretPolicy([]);

    expect(policy.allows("provider:resend:apiKey", "read")).toBe(false);
    expect(policy.allows("provider:resend:apiKey", "write")).toBe(false);
    expect(policy.allows("provider:resend:apiKey", "read" as SecretAction)).toBe(
      false,
    );

    const unknownActionPolicy = createSecretPolicy([
      {
        prefix: "provider",
        actions: ["admin" as SecretAction],
      },
    ]);
    expect(
      unknownActionPolicy.allows(
        "provider:resend:apiKey",
        "admin" as SecretAction,
      ),
    ).toBe(false);
  });

  it("matches exact prefixes and colon-delimited descendants only", () => {
    const policy = createSecretPolicy([
      { prefix: "provider:resend", actions: ["read"] },
    ]);

    expect(policy.allows("provider:resend", "read")).toBe(true);
    expect(policy.allows("provider:resend:apiKey", "read")).toBe(true);
    expect(policy.allows("provider:resendx", "read")).toBe(false);
    expect(policy.allows("provider:resendx:apiKey", "read")).toBe(false);
  });

  it("uses the longest matching prefix without widening from a shorter grant", () => {
    const policy = createSecretPolicy([
      { prefix: "provider", actions: ["read", "write"] },
      { prefix: "provider:resend", actions: ["write"] },
    ]);

    expect(policy.allows("provider:mailgun:apiKey", "read")).toBe(true);
    expect(policy.allows("provider:resend:apiKey", "write")).toBe(true);
    expect(policy.allows("provider:resend:apiKey", "read")).toBe(false);
  });

  it("does not imply read from write or write from read", () => {
    const writeOnly = createSecretPolicy([
      { prefix: "write-only", actions: ["write"] },
    ]);
    const readOnly = createSecretPolicy([
      { prefix: "read-only", actions: ["read"] },
    ]);

    expect(writeOnly.allows("write-only:key", "write")).toBe(true);
    expect(writeOnly.allows("write-only:key", "read")).toBe(false);
    expect(readOnly.allows("read-only:key", "read")).toBe(true);
    expect(readOnly.allows("read-only:key", "write")).toBe(false);
  });

  it("describes grants in order without adding key names or values", () => {
    const grants = [
      { prefix: "provider:resend", actions: ["read"] as SecretAction[] },
      { prefix: "database:primary", actions: ["write"] as SecretAction[] },
    ];
    const policy = createSecretPolicy(grants);

    expect(policy.describe()).toEqual(grants);
    expect(JSON.stringify(policy.describe())).not.toContain("apiKey");
    expect(JSON.stringify(policy.describe())).not.toContain("private-value");

    const description = policy.describe();
    description[0].actions.push("delete");
    expect(policy.allows("provider:resend:apiKey", "delete")).toBe(false);
  });

  it("keeps an empty prefix bounded to the empty key and colon descendants", () => {
    const policy = createSecretPolicy([{ prefix: "", actions: ["read"] }]);

    expect(policy.allows("", "read")).toBe(true);
    expect(policy.allows(":child", "read")).toBe(true);
    expect(policy.allows("child", "read")).toBe(false);
  });

  it("rejects a non-array grants value at runtime", () => {
    expect(() => createSecretPolicy(null as never)).toThrow(
      "Secret grants must be an array.",
    );
  });
});
