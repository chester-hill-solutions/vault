import { describe, expect, test } from "bun:test";
import {
  createOAuth2TokenProvider,
  requestOAuth2AccessToken,
  providerCredentialCatalog,
} from "./index.js";

const google = providerCredentialCatalog.googleSearchConsole;
const values = { clientId: "client-123", clientSecret: "client-secret", refreshToken: "refresh-123" };

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), { status });
}

describe("requestOAuth2AccessToken", () => {
  test("exchanges a refresh token and reports its lifetime", async () => {
    let seen: { url: string; init?: RequestInit } | undefined;
    const now = () => 1_000_000;
    const result = await requestOAuth2AccessToken(google, values, {
      now,
      fetch: (async (input: RequestInfo | URL, init?: RequestInit) => {
        seen = { url: String(input), init };
        return jsonResponse({ access_token: "access-123", token_type: "Bearer", expires_in: 3600, scope: "webmasters" });
      }) as typeof fetch,
    });

    expect(seen?.url).toBe("https://oauth2.googleapis.com/token");
    expect(seen?.init?.method).toBe("POST");
    expect(seen?.init?.redirect).toBe("manual");
    const form = new URLSearchParams(String(seen?.init?.body));
    expect(form.get("grant_type")).toBe("refresh_token");
    expect(form.get("refresh_token")).toBe("refresh-123");
    expect(result).toEqual({
      ok: true,
      accessToken: "access-123",
      tokenType: "Bearer",
      expiresAt: 1_000_000 + 3_600_000,
      scope: "webmasters",
    });
  });

  test("maps provider refusals and rejects untrusted token hosts without fetching", async () => {
    const refused = await requestOAuth2AccessToken(google, values, {
      fetch: (async () => jsonResponse({ error: "invalid_grant" }, 400)) as typeof fetch,
    });
    expect(refused).toEqual({ ok: false, reason: "unauthorized" });

    const auth = google.auth as Extract<typeof google.auth, { type: "oauth2" }>;
    const hostile = { ...google, auth: { ...auth, tokenHost: "evil.example" } };
    let calls = 0;
    const result = await requestOAuth2AccessToken(hostile, values, {
      fetch: (async () => { calls += 1; return jsonResponse({ access_token: "x" }); }) as typeof fetch,
    });
    expect(result).toEqual({ ok: false, reason: "bad_response" });
    expect(calls).toBe(0);
  });

  test("rejects an oversized token response", async () => {
    const huge = "x".repeat(70 * 1024);
    const result = await requestOAuth2AccessToken(google, values, {
      fetch: (async () => new Response(huge)) as typeof fetch,
    });
    expect(result).toEqual({ ok: false, reason: "bad_response" });
  });

  test("times out a hanging token endpoint", async () => {
    const started = Date.now();
    const result = await requestOAuth2AccessToken(google, values, {
      timeoutMs: 1,
      fetch: (() => new Promise<Response>(() => {})) as typeof fetch,
    });
    expect(result).toEqual({ ok: false, reason: "timeout" });
    expect(Date.now() - started).toBeLessThan(3_000);
  });

  test("times out when response headers arrive but the token body stalls", async () => {
    const started = Date.now();
    const result = await requestOAuth2AccessToken(google, values, {
      timeoutMs: 1,
      fetch: (async () =>
        new Response(
          new ReadableStream({
            start(controller) {
              controller.enqueue(new TextEncoder().encode('{"access_token":"partial'));
            },
          }),
        )) as typeof fetch,
    });
    expect(result).toEqual({ ok: false, reason: "timeout" });
    expect(Date.now() - started).toBeLessThan(3_000);
  });
});

describe("createOAuth2TokenProvider", () => {
  test("caches until shortly before expiry, shares one in-flight exchange, and refreshes", async () => {
    let now = 1_000_000;
    let calls = 0;
    let release!: () => void;
    let gate: Promise<void> | undefined;
    const provider = createOAuth2TokenProvider(google, values, {
      now: () => now,
      refreshMarginMs: 60_000,
      fetch: (async () => {
        calls += 1;
        const id = calls;
        if (id === 1) {
          await gate;
        }
        return jsonResponse({ access_token: `access-${id}`, expires_in: 3600 });
      }) as typeof fetch,
    });
    gate = new Promise<void>((resolve) => { release = resolve; });

    const first = provider.getAccessToken();
    const concurrent = provider.getAccessToken();
    release();
    const [a, b] = await Promise.all([first, concurrent]);
    expect(a.ok && a.accessToken).toBe("access-1");
    expect(b.ok && b.accessToken).toBe("access-1");
    expect(calls).toBe(1);

    expect((await provider.getAccessToken() as { ok: true; accessToken: string }).accessToken).toBe("access-1");
    expect(calls).toBe(1);

    now += 3_540_000;
    expect((await provider.getAccessToken() as { ok: true; accessToken: string }).accessToken).toBe("access-2");
    expect(calls).toBe(2);

    provider.invalidate();
    expect((await provider.getAccessToken() as { ok: true; accessToken: string }).accessToken).toBe("access-3");
    expect(calls).toBe(3);
  });

  test("invalidate drops an in-flight exchange so the next caller starts fresh", async () => {
    let calls = 0;
    let release!: () => void;
    const gate = new Promise<void>((resolve) => { release = resolve; });
    const provider = createOAuth2TokenProvider(google, values, {
      fetch: (async () => {
        calls += 1;
        const id = calls;
        if (id === 1) await gate;
        return jsonResponse({ access_token: `access-${id}`, expires_in: 3600 });
      }) as typeof fetch,
    });

    const first = provider.getAccessToken();
    provider.invalidate();
    const second = provider.getAccessToken();
    release();
    expect(((await first) as { ok: true; accessToken: string }).accessToken).toBe("access-1");
    expect(((await second) as { ok: true; accessToken: string }).accessToken).toBe("access-2");
    expect(calls).toBe(2);
    expect(((await provider.getAccessToken()) as { ok: true; accessToken: string }).accessToken).toBe("access-2");
    expect(calls).toBe(2);
  });

  test("does not cache a token with no lifetime or a failed exchange", async () => {
    let calls = 0;
    const noLifetime = createOAuth2TokenProvider(google, values, {
      fetch: (async () => {
        calls += 1;
        return jsonResponse({ access_token: `access-${calls}` });
      }) as typeof fetch,
    });
    expect((await noLifetime.getAccessToken() as { ok: true; accessToken: string }).accessToken).toBe("access-1");
    expect((await noLifetime.getAccessToken() as { ok: true; accessToken: string }).accessToken).toBe("access-2");
    expect(calls).toBe(2);

    let failedCalls = 0;
    const failed = createOAuth2TokenProvider(google, values, {
      fetch: (async () => {
        failedCalls += 1;
        return failedCalls === 1 ? jsonResponse({}, 500) : jsonResponse({ access_token: "recovered", expires_in: 3600 });
      }) as typeof fetch,
    });
    expect(await failed.getAccessToken()).toEqual({ ok: false, reason: "bad_response" });
    expect((await failed.getAccessToken() as { ok: true; accessToken: string }).accessToken).toBe("recovered");
  });
});
