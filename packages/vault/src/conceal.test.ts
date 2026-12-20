import { describe, expect, test } from "bun:test";
import { createSecretConcealer } from "./redact.js";

function base64(value: string): string {
  return btoa(value);
}

describe("createSecretConcealer", () => {
  test("masks a short declared secret of any length above minLength", () => {
    const concealer = createSecretConcealer({ secrets: ["abc"] });
    expect(concealer.redact("value is abc.")).toBe("value is [redacted].");

    const short = createSecretConcealer({ secrets: ["ab"], minLength: 2 });
    expect(short.redact("xaby")).toBe("x[redacted]y");

    const ignored = createSecretConcealer({ secrets: ["ab"] });
    expect(ignored.redact("xaby")).toBe("xaby");
  });

  test("conceals URL-encoded, JSON-escaped, and base64 forms", () => {
    const secret = "p@ss/w?rd=\"q\"";
    const concealer = createSecretConcealer({ secrets: [secret] });
    const uri = encodeURIComponent(secret);
    const json = JSON.stringify(secret).slice(1, -1);
    const b64 = base64(secret);
    const b64url = b64.replace(/\+/g, "-").replace(/\//g, "_");

    for (const form of [secret, uri, uri.replace(/%[0-9A-F]{2}/g, (s) => s.toLowerCase()), json, b64, b64.replace(/=+$/, ""), b64url, b64url.replace(/=+$/, "")]) {
      const output = concealer.redact(`before ${form} after`);
      expect(output).toBe("before [redacted] after");
      expect(output).not.toContain(secret);
    }
  });

  test("uses a custom replacement and longest value first", () => {
    const concealer = createSecretConcealer({
      secrets: ["secretABC", "prefixsecretABCtail"],
      replacement: "<hidden>",
      encoded: false,
    });
    expect(concealer.redact("prefixsecretABCtail")).toBe("<hidden>");
    expect(concealer.redact("secretABC")).toBe("<hidden>");
  });

  test("does not run heuristic patterns unless requested", () => {
    const plain = createSecretConcealer({ secrets: ["zzz"] });
    expect(plain.redact("API_KEY=abcdefgh")).toBe("API_KEY=abcdefgh");
    const patterned = createSecretConcealer({ secrets: ["zzz"], patterns: true });
    expect(patterned.redact("API_KEY=abcdefgh")).toBe("API_KEY=[redacted]");
  });

  test("masks secrets split across any streamed chunk boundary", () => {
    const secret = "abc123XYZ";
    const concealer = createSecretConcealer({ secrets: [secret], encoded: false });
    const text = `prefix-${secret}-middle-${secret}-suffix`;
    const expected = "prefix-[redacted]-middle-[redacted]-suffix";
    for (let cut = 1; cut < secret.length; cut++) {
      const subject = createSecretConcealer({ secrets: [secret], encoded: false });
      const output = subject.push(text.slice(0, cut)) + subject.push(text.slice(cut)) + subject.flush();
      expect(output).toBe(expected);
    }
    for (let width = 1; width <= 4; width++) {
      const subject = createSecretConcealer({ secrets: [secret], encoded: false });
      let output = "";
      for (let index = 0; index < text.length; index += width) {
        output += subject.push(text.slice(index, index + width));
      }
      output += subject.flush();
      expect(output).toBe(expected);
    }
  });

  test("masks encoded forms split across chunk boundaries", () => {
    const secret = 'p@ss/w?rd="q"';
    const b64 = base64(secret);
    const b64url = b64.replace(/\+/g, "-").replace(/\//g, "_");
    const forms = [
      secret,
      encodeURIComponent(secret),
      encodeURIComponent(secret).replace(/%[0-9A-F]{2}/g, (s) => s.toLowerCase()),
      JSON.stringify(secret).slice(1, -1),
      b64,
      b64.replace(/=+$/, ""),
      b64url,
      b64url.replace(/=+$/, ""),
    ];
    for (const form of forms) {
      const concealer = createSecretConcealer({ secrets: [secret] });
      const text = `a${form}b`;
      expect(concealer.redact(text)).toBe("a[redacted]b");
      for (let width = 1; width <= 3; width++) {
        const streamed = createSecretConcealer({ secrets: [secret] });
        let output = "";
        for (let index = 0; index < text.length; index += width) {
          output += streamed.push(text.slice(index, index + width));
        }
        output += streamed.flush();
        expect(output).toBe("a[redacted]b");
      }
    }
  });

  test("matches whole-string redaction for arbitrary chunk boundaries", () => {
    let state = 0x12345678;
    const random = () => {
      state = (state * 1664525 + 1013904223) >>> 0;
      return state / 0x1_0000_0000;
    };
    const alphabet = "abAB+/=01@%_-";
    const pick = (length: number) =>
      Array.from({ length }, () => alphabet[Math.floor(random() * alphabet.length)]!).join("");
    for (let round = 0; round < 200; round++) {
      const secrets = Array.from({ length: 1 + Math.floor(random() * 3) }, () => pick(2 + Math.floor(random() * 5)));
      const text = Array.from({ length: 5 + Math.floor(random() * 20) }, () => alphabet[Math.floor(random() * alphabet.length)]!).join("");
      for (const encoded of [false, true]) {
        const concealer = createSecretConcealer({ secrets, minLength: 2, encoded });
        const expected = concealer.redact(text);
        const streamed = createSecretConcealer({ secrets, minLength: 2, encoded });
        let output = "";
        let index = 0;
        while (index < text.length) {
          const width = 1 + Math.floor(random() * 4);
          output += streamed.push(text.slice(index, index + width));
          index += width;
        }
        output += streamed.flush();
        expect(output).toBe(expected);
      }
    }
  });

  test("holds a partial secret tail until the next chunk or flush", () => {
    const concealer = createSecretConcealer({ secrets: ["abcdef"], encoded: false });
    expect(concealer.push("xxabc")).toBe("xx");
    expect(concealer.flush()).toBe("abc");

    const completed = createSecretConcealer({ secrets: ["abcdef"], encoded: false });
    expect(completed.push("xxabc")).toBe("xx");
    expect(completed.push("defyy")).toBe("[redacted]yy");
    expect(completed.flush()).toBe("");
  });

  test("does not leak the prefix of a secret that crosses the held tail", () => {
    const concealer = createSecretConcealer({ secrets: ["zab", "abcdef"], encoded: false });
    expect(concealer.push("xxzab")).toBe("xx[redacted]");
    expect(concealer.flush()).toBe("");
  });

  test("returns empty strings for non-string input and rejects invalid options", () => {
    const concealer = createSecretConcealer({ secrets: ["abc"] });
    expect(concealer.redact(null)).toBe("");
    expect(concealer.push(42)).toBe("");
    expect(() => createSecretConcealer(null as never)).toThrow(TypeError);
    expect(() => createSecretConcealer({ secrets: "nope" as never })).toThrow(TypeError);
    expect(() => createSecretConcealer({ secrets: [1 as never] })).toThrow(TypeError);
    expect(() => createSecretConcealer({ secrets: ["abc"], minLength: 0 })).toThrow(TypeError);
    expect(() => createSecretConcealer({ secrets: ["abc"], replacement: "  " })).toThrow(TypeError);
  });
});
