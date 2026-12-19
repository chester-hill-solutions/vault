import { describe, expect, test } from "bun:test";
import { createRedactor } from "./redact.js";

describe("createRedactor", () => {
  test("removes a known exact value", () => {
    const redactor = createRedactor({ known: ["bare-value-123"] });
    expect(redactor.redact("credential: bare-value-123")).toBe(
      "credential: [redacted]",
    );
  });

  test("uses the longest matching known value first", () => {
    const redactor = createRedactor({
      known: ["secretABC", "prefixsecretABCtail"],
    });
    expect(redactor.redact("prefixsecretABCtail")).toBe("[redacted]");
  });

  test("runs the heuristic pass with no options", () => {
    const redactor = createRedactor();
    expect(redactor.redact("API_KEY=abcdefgh")).toBe("API_KEY=[redacted]");
    expect(redactor.redact("Authorization: Bearer token-1234")).toBe(
      "Authorization: Bearer [redacted]",
    );
  });

  test("leaves ordinary text unchanged", () => {
    expect(createRedactor().redact("No credentials are present here.")).toBe(
      "No credentials are present here.",
    );
  });

  test("ignores known values shorter than 8 characters", () => {
    const redactor = createRedactor({ known: ["abc1234"] });
    expect(redactor.redact("ordinary text contains abc1234")).toBe(
      "ordinary text contains abc1234",
    );
  });

  test("returns an empty string for non-string input", () => {
    expect(createRedactor().redact(null)).toBe("");
  });

  test("uses a custom replacement for exact and heuristic matches", () => {
    const redactor = createRedactor({
      known: ["bare-value-123"],
      replacement: "<hidden>",
    });
    expect(redactor.redact("bare-value-123 and API_KEY=abcdefgh")).toBe(
      "<hidden> and API_KEY=<hidden>",
    );
  });

  test("rejects known values that are not an array", () => {
    expect(() => createRedactor({ known: "not-an-array" as never })).toThrow(
      TypeError,
    );
  });

  test("rejects non-string known entries", () => {
    expect(() => createRedactor({ known: [123] as never })).toThrow(TypeError);
  });

  test("rejects a replacement that is empty after trimming", () => {
    expect(() => createRedactor({ replacement: "  " })).toThrow(TypeError);
  });

  test("rejects options that are not an object", () => {
    expect(() => createRedactor("not-an-object" as never)).toThrow(
      /options must be an object/,
    );
  });
});
