import { describe, expect, spyOn, test } from "bun:test";
import { trace, type Span, type Tracer } from "@opentelemetry/api";

import { providerCredentialCatalog, verifyCredential } from "./index.js";

const resend = providerCredentialCatalog.resend;
const cloudflare = providerCredentialCatalog.cloudflare;
const github = providerCredentialCatalog.github;
const googleSearchConsole = providerCredentialCatalog.googleSearchConsole;

async function fixture(name: string): Promise<string> {
  return Bun.file(new URL(`./fixtures/${name}`, import.meta.url)).text();
}

function fakeFetch(
  body: string,
  options: { status?: number; onRequest?: (url: URL, init?: RequestInit) => void } = {},
): typeof fetch {
  return (async (input, init) => {
    options.onRequest?.(new URL(String(input)), init);
    return new Response(body, { status: options.status ?? 200 });
  }) as typeof fetch;
}

describe("verifyCredential", () => {
  test("verifies Resend with its recorded domains response", async () => {
    const body = await fixture("resend-domains.json");
    const fetch = fakeFetch(body, {
      onRequest(url, init) {
        expect(url.href).toBe("https://api.resend.com/domains");
        expect(init?.method).toBe("GET");
        expect(init?.redirect).toBe("manual");
        expect(new Headers(init?.headers).get("authorization")).toBe("Bearer resend-secret");
      },
    });

    expect(await verifyCredential(resend, { apiKey: "resend-secret" }, { fetch })).toEqual({
      ok: true,
    });
  });

  test("verifies Cloudflare using Authorization: Bearer and its recorded response", async () => {
    const body = await fixture("cloudflare-token-verify.json");
    const fetch = fakeFetch(body, {
      onRequest(url, init) {
        expect(url.href).toBe(
          "https://api.cloudflare.com/client/v4/user/tokens/verify",
        );
        expect(new Headers(init?.headers).get("authorization")).toBe("Bearer cloudflare-secret");
      },
    });

    expect(
      await verifyCredential(
        cloudflare,
        { apiToken: "cloudflare-secret", accountId: "account-123" },
        { fetch },
      ),
    ).toEqual({ ok: true });
  });

  test("verifies GitHub and returns the login from its recorded response", async () => {
    const body = await fixture("github-user.json");
    const fetch = fakeFetch(body, {
      onRequest(url, init) {
        expect(url.href).toBe("https://api.github.com/user");
        expect(new Headers(init?.headers).get("authorization")).toBe("Bearer github-secret");
        expect(new Headers(init?.headers).get("x-github-api-version")).toBe("2022-11-28");
      },
    });

    expect(await verifyCredential(github, { token: "github-secret" }, { fetch })).toEqual({
      ok: true,
      accountLabel: "octocat",
    });
  });

  test("exchanges a refresh token then verifies Search Console", async () => {
    const body = await fixture("google-sites.json");
    const calls: string[] = [];
    const fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = new URL(String(input));
      calls.push(url.href);
      if (url.hostname === "oauth2.googleapis.com") {
        expect(url.pathname).toBe("/token");
        expect(init?.method).toBe("POST");
        const form = new URLSearchParams(String(init?.body));
        expect(form.get("grant_type")).toBe("refresh_token");
        expect(form.get("client_id")).toBe("client-123");
        expect(form.get("client_secret")).toBe("client-secret");
        expect(form.get("refresh_token")).toBe("refresh-123");
        return new Response(JSON.stringify({ access_token: "access-123" }), { status: 200 });
      }
      expect(url.href).toBe("https://www.googleapis.com/webmasters/v3/sites");
      expect(new Headers(init?.headers).get("authorization")).toBe("Bearer access-123");
      return new Response(body, { status: 200 });
    }) as typeof fetch;

    expect(
      await verifyCredential(
        googleSearchConsole,
        { clientId: "client-123", clientSecret: "client-secret", refreshToken: "refresh-123" },
        { fetch },
      ),
    ).toEqual({ ok: true, accountLabel: "2 properties" });
    expect(calls).toHaveLength(2);
  });

  test("rejects a Search Console descriptor pointed at another token host", async () => {
    const auth = googleSearchConsole.auth as Extract<typeof googleSearchConsole.auth, { type: "oauth2" }>;
    const hostile = { ...googleSearchConsole, auth: { ...auth, tokenHost: "evil.example" } };
    const fetch = (async () => new Response("{}")) as unknown as typeof fetch;
    expect(
      await verifyCredential(hostile, { clientId: "a", clientSecret: "b", refreshToken: "c" }, { fetch }),
    ).toEqual({ ok: false, reason: "bad_response" });
  });

  test("maps invalid_grant to unauthorized", async () => {
    const fetch = (async () =>
      new Response(JSON.stringify({ error: "invalid_grant" }), { status: 400 })) as typeof fetch;
    expect(
      await verifyCredential(
        googleSearchConsole,
        { clientId: "a", clientSecret: "b", refreshToken: "c" },
        { fetch },
      ),
    ).toEqual({ ok: false, reason: "unauthorized" });
  });

  test.each([
    [401, "unauthorized"],
    [403, "insufficient_scope"],
    [404, "not_found"],
    [408, "timeout"],
    [429, "rate_limited"],
    [500, "bad_response"],
  ] as const)("maps HTTP %i to %s", async (status, reason) => {
    const result = await verifyCredential(
      github,
      { token: "never-return-this-secret" },
      { fetch: fakeFetch("{}", { status }) },
    );
    expect(result).toEqual({ ok: false, reason });
    expect(JSON.stringify(result)).not.toContain("never-return-this-secret");
  });

  test("times out a fetch that does not settle", async () => {
    const fetch = (() => new Promise<Response>(() => {})) as typeof globalThis.fetch;
    expect(
      await verifyCredential(github, { token: "secret" }, { fetch, timeoutMs: 1 }),
    ).toEqual({ ok: false, reason: "timeout" });
  });

  test("times out a hanging OAuth2 token exchange with the overall deadline", async () => {
    const fetch = (() => new Promise<Response>(() => {})) as typeof globalThis.fetch;
    const started = Date.now();
    const result = await verifyCredential(
      googleSearchConsole,
      { clientId: "client-123", clientSecret: "client-secret", refreshToken: "refresh-123" },
      { fetch, timeoutMs: 1 },
    );
    expect(result).toEqual({ ok: false, reason: "timeout" });
    expect(Date.now() - started).toBeLessThan(3_000);
  });

  test("does not follow redirects", async () => {
    const fetch = (async (_input, init) => {
      expect(init?.redirect).toBe("manual");
      return new Response(null, { status: 302, headers: { Location: "https://evil.example" } });
    }) as typeof globalThis.fetch;

    expect(await verifyCredential(github, { token: "secret" }, { fetch })).toEqual({
      ok: false,
      reason: "bad_response",
    });
  });

  test("rejects malformed JSON", async () => {
    expect(
      await verifyCredential(github, { token: "secret" }, { fetch: fakeFetch("{") }),
    ).toEqual({ ok: false, reason: "bad_response" });
  });

  test("rejects a GitHub response without a login", async () => {
    expect(
      await verifyCredential(github, { token: "secret" }, { fetch: fakeFetch("{}") }),
    ).toEqual({ ok: false, reason: "bad_response" });
  });

  test("rejects a response over 1 MiB", async () => {
    expect(
      await verifyCredential(
        resend,
        { apiKey: "secret" },
        { fetch: fakeFetch("x".repeat(1024 * 1024 + 1)) },
      ),
    ).toEqual({ ok: false, reason: "bad_response" });
  });

  test("rejects a host mismatch before calling fetch", async () => {
    let calls = 0;
    const fetch = (() => {
      calls += 1;
      return Promise.resolve(new Response("{}"));
    }) as typeof globalThis.fetch;
    const attackerDescriptor = {
      ...resend,
      verify: { ...resend.verify, host: "attacker.example" },
    };

    expect(
      await verifyCredential(attackerDescriptor, { apiKey: "secret" }, { fetch }),
    ).toEqual({ ok: false, reason: "bad_response" });
    expect(calls).toBe(0);
  });

  test("classifies a thrown fetch as a network failure", async () => {
    const fetch = (() => Promise.reject(new Error("provider rejected a private credential"))) as
      typeof globalThis.fetch;
    expect(await verifyCredential(github, { token: "secret" }, { fetch })).toEqual({
      ok: false,
      reason: "network",
    });
  });

  test("tracing failures do not change the verification result or skip span cleanup", async () => {
    const body = await fixture("github-user.json");
    let calls = 0;
    let statusCalls = 0;
    let endCalls = 0;
    let attributeCalls = 0;
    let spanName = "";
    const tracer = spyOn(trace, "getTracer").mockReturnValue({
      startActiveSpan(name: string, callback: (span: Span) => unknown) {
        spanName = name;
        return callback({
          setStatus() {
            statusCalls += 1;
            throw new Error("status unavailable");
          },
          setAttribute() {
            attributeCalls += 1;
          },
          end() {
            endCalls += 1;
            throw new Error("end unavailable");
          },
        } as unknown as Span);
      },
    } as unknown as Tracer);

    try {
      const fetch = fakeFetch(body, { onRequest: () => { calls += 1; } });
      expect(await verifyCredential(github, { token: "secret" }, { fetch })).toEqual({
        ok: true,
        accountLabel: "octocat",
      });
      expect(calls).toBe(1);
      expect(spanName).toBe("credential.verify");
      expect(statusCalls).toBe(1);
      expect(endCalls).toBe(1);
      expect(attributeCalls).toBe(0);
    } finally {
      tracer.mockRestore();
    }
  });

  test("a tracer setup failure does not prevent verification", async () => {
    const body = await fixture("github-user.json");
    const tracer = spyOn(trace, "getTracer").mockImplementation(() => {
      throw new Error("tracing unavailable");
    });

    try {
      expect(
        await verifyCredential(github, { token: "secret" }, { fetch: fakeFetch(body) }),
      ).toEqual({ ok: true, accountLabel: "octocat" });
    } finally {
      tracer.mockRestore();
    }
  });
});
