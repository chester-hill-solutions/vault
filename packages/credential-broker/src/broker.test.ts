import { describe, expect, test } from "bun:test";
import { providerCredentialCatalog } from "@chester-hill-solutions/credential-catalog";

import {
  CredentialUseError,
  createCredentialBroker,
  credentialUseResponse,
  useCredential,
  type CredentialAuditEvent,
  type CredentialBrokerDeps,
} from "./broker.js";
import { CREDENTIAL_OPERATIONS, credentialOperations } from "./operations.js";

const RESEND_KEY = "provider:resend:apiKey";
const CLOUDFLARE_KEY = "provider:cloudflare:apiToken";
const GITHUB_KEY = "provider:github:token";
const GOOGLE_CLIENT_ID = "provider:google-search-console:clientId";
const GOOGLE_CLIENT_SECRET = "provider:google-search-console:clientSecret";
const GOOGLE_REFRESH_TOKEN = "provider:google-search-console:refreshToken";
const RESEND_SECRET = "re_secret_value_123";
const CLOUDFLARE_SECRET = "cf_secret_value_456";
const GITHUB_SECRET = "github_pat_secret_789";

function deps(
  values: Record<string, string>,
  respond: (url: URL, init?: RequestInit) => Response | Promise<Response> = () => Response.json({ ok: true }),
  operations: (provider: string) => readonly { method: string; path: string }[] = credentialOperations,
  extra: Partial<CredentialBrokerDeps> = {},
) {
  const calls: Array<{ url: URL; init?: RequestInit }> = [];
  const reads: string[] = [];
  const broker: CredentialBrokerDeps = {
    catalog: Object.values(providerCredentialCatalog),
    operations,
    read: async (key: string) => {
      reads.push(key);
      return values[key] ?? null;
    },
    fetch: async (input: Request | string | URL, init?: RequestInit) => {
      const url = new URL(String(input));
      calls.push({ url, init });
      return respond(url, init);
    },
    ...extra,
  };
  return { calls, reads, broker };
}

describe("credential broker", () => {
  test("attaches a bearer credential and redacts it from the response", async () => {
    const { calls, broker } = deps({ [RESEND_KEY]: RESEND_SECRET }, () =>
      new Response(
        JSON.stringify({ key: RESEND_SECRET, ok: true }),
        { headers: { "content-type": "application/json" } },
      ),
    );
    const result = await useCredential(
      { provider: "resend", method: "GET", path: "/domains?limit=1" },
      broker,
    );
    expect(calls[0]?.url.toString()).toBe("https://api.resend.com/domains?limit=1");
    expect((calls[0]?.init?.headers as Headers).get("authorization")).toBe(`Bearer ${RESEND_SECRET}`);
    expect(result).toEqual({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({ key: "[redacted]", ok: true }),
    });
  });

  test("attaches a descriptor header credential", async () => {
    const { calls, broker } = deps({ [CLOUDFLARE_KEY]: CLOUDFLARE_SECRET });
    await useCredential({ provider: "cloudflare", path: "/client/v4/user/tokens/verify" }, broker);
    expect(calls[0]?.url.toString()).toBe("https://api.cloudflare.com/client/v4/user/tokens/verify");
    expect((calls[0]?.init?.headers as Headers).get("authorization")).toBe(`Bearer ${CLOUDFLARE_SECRET}`);
  });

  test("refuses unknown providers and missing credentials without a value", async () => {
    const unknown = await useCredential({ provider: "nope", path: "/" }, deps({}).broker).catch((error) => error);
    expect(unknown).toBeInstanceOf(CredentialUseError);
    expect(unknown.status).toBe(404);

    const missing = await useCredential({ provider: "resend", path: "/domains" }, deps({}).broker).catch((error) => error);
    expect(missing).toBeInstanceOf(CredentialUseError);
    expect(missing.status).toBe(409);
    expect(JSON.stringify({ message: missing.message, status: missing.status })).not.toContain("secret");
  });

  test("refuses an absolute URL, another host, a bad method and a body on GET", async () => {
    const cases = [
      { provider: "resend", path: "https://evil.example/steal" },
      { provider: "resend", path: "//evil.example/steal" },
      { provider: "resend", path: "/domains", method: "TRACE" },
      { provider: "resend", path: "/domains", body: "{}" },
    ];
    for (const input of cases) {
      const error = await useCredential(input, deps({ [RESEND_KEY]: RESEND_SECRET }).broker).catch((cause) => cause);
      expect(error).toBeInstanceOf(CredentialUseError);
      expect([400, 405]).toContain(error.status);
    }
  });

  test("strips caller authorization and passes only Accept and Content-Type", async () => {
    const error = await useCredential(
      {
        provider: "resend",
        path: "/domains",
        headers: { authorization: "Bearer attacker" },
      },
      deps({ [RESEND_KEY]: RESEND_SECRET }).broker,
    ).catch((cause) => cause);
    expect(error).toBeInstanceOf(CredentialUseError);
    expect(error.status).toBe(400);

    const allowed = deps({ [RESEND_KEY]: RESEND_SECRET });
    await useCredential(
      {
        provider: "resend",
        method: "POST",
        path: "/emails",
        body: "{}",
        headers: { Accept: "application/json", "Content-Type": "application/json" },
      },
      allowed.broker,
    );
    const headers = allowed.calls[0]?.init?.headers as Headers;
    expect(headers.get("accept")).toBe("application/json");
    expect(headers.get("content-type")).toBe("application/json");
    expect(headers.get("authorization")).toBe(`Bearer ${RESEND_SECRET}`);
  });

  test("refuses a redirect instead of following it", async () => {
    const { broker } = deps({ [RESEND_KEY]: RESEND_SECRET }, () =>
      new Response(null, { status: 302, headers: { location: "https://evil.example/" } }),
    );
    const error = await useCredential({ provider: "resend", path: "/domains" }, broker).catch((cause) => cause);
    expect(error).toBeInstanceOf(CredentialUseError);
    expect(error.status).toBe(502);
    expect(error.message).toBe("provider redirect refused");
  });

  test("refuses an oversized request or response and a network failure", async () => {
    const oversized = deps({ [RESEND_KEY]: RESEND_SECRET }, () => new Response("x".repeat(65 * 1024)));
    const large = await useCredential({ provider: "resend", path: "/domains" }, oversized.broker).catch((cause) => cause);
    expect(large).toBeInstanceOf(CredentialUseError);
    expect(large.status).toBe(502);

    const bigBody = deps({ [RESEND_KEY]: RESEND_SECRET });
    const tooBig = await useCredential(
      { provider: "resend", method: "POST", path: "/emails", body: "x".repeat(257 * 1024) },
      bigBody.broker,
    ).catch((cause) => cause);
    expect(tooBig).toBeInstanceOf(CredentialUseError);
    expect(tooBig.status).toBe(413);

    const failed = {
      catalog: Object.values(providerCredentialCatalog),
      operations: credentialOperations,
      read: async () => RESEND_SECRET,
      fetch: async () => { throw new Error("network down"); },
    };
    const down = await useCredential({ provider: "resend", path: "/domains" }, failed).catch((cause) => cause);
    expect(down).toBeInstanceOf(CredentialUseError);
    expect(down.status).toBe(502);
  });

  test("bounds provider requests and responses with a timeout", async () => {
    const hangingRequest = deps({ [RESEND_KEY]: RESEND_SECRET }, () => new Promise<Response>(() => {}), credentialOperations, {
      timeoutMs: 25,
    });
    const requestStarted = Date.now();
    const requestTimeout = await useCredential({ provider: "resend", path: "/domains" }, hangingRequest.broker)
      .catch((cause) => cause);
    expect(requestTimeout).toBeInstanceOf(CredentialUseError);
    expect(requestTimeout.status).toBe(502);
    expect(Date.now() - requestStarted).toBeLessThan(1_000);

    const hangingBody = deps({ [RESEND_KEY]: RESEND_SECRET }, () =>
      new Response(
        new ReadableStream({
          start(controller) {
            controller.enqueue(new TextEncoder().encode("partial"));
          },
        }),
      ), credentialOperations, { timeoutMs: 25 });
    const bodyStarted = Date.now();
    const bodyTimeout = await useCredential({ provider: "resend", path: "/domains" }, hangingBody.broker)
      .catch((cause) => cause);
    expect(bodyTimeout).toBeInstanceOf(CredentialUseError);
    expect(bodyTimeout.status).toBe(502);
    expect(bodyTimeout.message).toBe("provider response timed out");
    expect(Date.now() - bodyStarted).toBeLessThan(1_000);
  });

  test("refuses a mutation outside the provider policy before reading the credential", async () => {
    const { broker, reads, calls } = deps({ [RESEND_KEY]: RESEND_SECRET });
    const denied = await useCredential({ provider: "resend", method: "POST", path: "/domains" }, broker)
      .catch((cause) => cause);
    expect(denied).toBeInstanceOf(CredentialUseError);
    expect(denied.status).toBe(403);
    expect(reads).toEqual([]);
    expect(calls).toEqual([]);
  });

  test("allows the named writes and matches a wildcard segment", async () => {
    const send = deps({ [RESEND_KEY]: RESEND_SECRET });
    await useCredential({ provider: "resend", method: "POST", path: "/emails", body: "{}" }, send.broker);
    expect(send.calls[0]?.url.toString()).toBe("https://api.resend.com/emails");

    const cancel = deps({ [RESEND_KEY]: RESEND_SECRET });
    await useCredential({ provider: "resend", method: "POST", path: "/emails/re_1/cancel" }, cancel.broker);
    expect(cancel.calls[0]?.url.toString()).toBe("https://api.resend.com/emails/re_1/cancel");

    const github = deps({ [GITHUB_KEY]: GITHUB_SECRET });
    await useCredential({ provider: "github", method: "PATCH", path: "/repos/o/r/issues/1", body: "{}" }, github.broker);
    expect(github.calls[0]?.url.toString()).toBe("https://api.github.com/repos/o/r/issues/1");
  });

  test("refuses delete on a repository and any operation without a policy", async () => {
    const github = deps({ [GITHUB_KEY]: GITHUB_SECRET });
    const deleted = await useCredential({ provider: "github", method: "DELETE", path: "/repos/o/r" }, github.broker)
      .catch((cause) => cause);
    expect(deleted).toBeInstanceOf(CredentialUseError);
    expect(deleted.status).toBe(403);

    const closed = deps({ [RESEND_KEY]: RESEND_SECRET }, undefined, () => []);
    const blocked = await useCredential({ provider: "resend", path: "/domains" }, closed.broker).catch((cause) => cause);
    expect(blocked).toBeInstanceOf(CredentialUseError);
    expect(blocked.status).toBe(403);
    expect(closed.reads).toEqual([]);
  });

  test("conceals a one-character declared secret and its encoded forms", async () => {
    const { broker } = deps({ [RESEND_KEY]: "x" }, () =>
      Response.json({ token: "x", wrapped: "x", ok: true }),
    );
    const result = await useCredential({ provider: "resend", path: "/domains" }, broker);
    expect(result.body).toContain("[redacted]");
    expect(result.body).not.toContain(`"x"`);
  });

  test("conceals short secrets in URL-encoded, JSON-escaped and base64 forms", async () => {
    const secret = 'p@ss/w?rd="q"';
    const jsonEncoded = JSON.stringify(secret).slice(1, -1);
    const uriEncoded = encodeURIComponent(secret);
    const b64 = btoa(secret);
    const b64url = b64.replace(/\+/g, "-").replace(/\//g, "_");
    const forms = [
      secret,
      jsonEncoded,
      uriEncoded,
      uriEncoded.replace(/%[0-9A-F]{2}/g, (value) => value.toLowerCase()),
      b64,
      b64.replace(/=+$/, ""),
      b64url,
      b64url.replace(/=+$/, ""),
    ];
    const { broker } = deps({ [RESEND_KEY]: secret }, () =>
      new Response(forms.join("|"), { headers: { "content-type": "text/plain" } }),
    );
    const result = await useCredential({ provider: "resend", path: "/domains" }, broker);
    expect(result.body).toBe(forms.map(() => "[redacted]").join("|"));
    for (const form of forms) {
      expect(result.body).not.toContain(form);
    }
  });

  test("exchanges an OAuth2 refresh token, caches the access token, and conceals tokens", async () => {
    const values: Record<string, string> = {
      [GOOGLE_CLIENT_ID]: "client-123.apps.googleusercontent.com",
      [GOOGLE_CLIENT_SECRET]: "client-secret-value",
      [GOOGLE_REFRESH_TOKEN]: "refresh-token-value",
    };
    let now = 1_000_000;
    let tokenCalls = 0;
    const { calls, broker } = deps(
      values,
      (url) => {
        if (url.hostname === "oauth2.googleapis.com") {
          tokenCalls += 1;
          expect(url.pathname).toBe("/token");
          return Response.json({
            access_token: `access-token-${tokenCalls}`,
            token_type: "Bearer",
            expires_in: 3600,
          });
        }
        expect(url.hostname).toBe("www.googleapis.com");
        const authorization = (calls[calls.length - 1]?.init?.headers as Headers).get("authorization");
        return Response.json({
          sites: [],
          echoedAuthorization: authorization,
          echoedSecret: values[GOOGLE_CLIENT_SECRET],
          echoedRefresh: values[GOOGLE_REFRESH_TOKEN],
        });
      },
      credentialOperations,
      { now: () => now },
    );
    expect(CREDENTIAL_OPERATIONS["google-search-console"]).toEqual([{ method: "GET", path: "*" }]);
    const instance = createCredentialBroker(broker);
    const request = { provider: "google-search-console", method: "GET", path: "/webmasters/v3/sites" };

    const first = await instance.useCredential(request);
    expect(tokenCalls).toBe(1);
    expect(first.status).toBe(200);
    const firstAuthorization = (calls[1]?.init?.headers as Headers).get("authorization");
    expect(firstAuthorization).toBe("Bearer access-token-1");
    expect(first.body).not.toContain("access-token-1");
    expect(first.body).not.toContain("client-secret-value");
    expect(first.body).not.toContain("refresh-token-value");

    const second = await instance.useCredential(request);
    expect(tokenCalls).toBe(1);
    expect(second.body).toBe(first.body);
    const apiCalls = calls.filter((call) => call.url.hostname === "www.googleapis.com");
    expect(apiCalls).toHaveLength(2);
    expect((apiCalls[1]?.init?.headers as Headers).get("authorization")).toBe("Bearer access-token-1");

    now += 3_550_000;
    const refreshed = await instance.useCredential(request);
    expect(tokenCalls).toBe(2);
    const refreshedCall = calls[calls.length - 1];
    expect((refreshedCall?.init?.headers as Headers).get("authorization")).toBe("Bearer access-token-2");
    expect(refreshed.body).not.toContain("access-token-2");

    instance.invalidateTokens("google-search-console");
    await instance.useCredential(request);
    expect(tokenCalls).toBe(3);
  });

  test("reuses cached OAuth2 tokens when the same deps object is used again", async () => {
    let tokenCalls = 0;
    const { broker } = deps(
      {
        [GOOGLE_CLIENT_ID]: "client-123",
        [GOOGLE_CLIENT_SECRET]: "client-secret-value",
        [GOOGLE_REFRESH_TOKEN]: "refresh-token-value",
      },
      (url) => {
        if (url.hostname === "oauth2.googleapis.com") {
          tokenCalls += 1;
          return Response.json({ access_token: "access-token", expires_in: 3600 });
        }
        return Response.json({ sites: [] });
      },
      credentialOperations,
      { now: () => 1_000_000 },
    );
    const request = { provider: "google-search-console", path: "/webmasters/v3/sites" };
    await useCredential(request, broker);
    await useCredential(request, broker);
    expect(tokenCalls).toBe(1);
  });

  test("reports OAuth2 failures without echoing stored values", async () => {
    const clientSecret = "client-secret-value";
    const refreshToken = "refresh-token-value";
    const { broker } = deps(
      {
        [GOOGLE_CLIENT_ID]: "client-123",
        [GOOGLE_CLIENT_SECRET]: clientSecret,
        [GOOGLE_REFRESH_TOKEN]: refreshToken,
      },
      () => Response.json({ error: "invalid_grant" }, { status: 400 }),
    );
    const error = await useCredential(
      { provider: "google-search-console", path: "/webmasters/v3/sites" },
      broker,
    ).catch((cause) => cause);
    expect(error).toBeInstanceOf(CredentialUseError);
    expect(error.status).toBe(502);
    const serialized = JSON.stringify({ message: error.message, status: error.status });
    expect(serialized).not.toContain(clientSecret);
    expect(serialized).not.toContain(refreshToken);
  });

  test("records the attempt without the value, query string or body", async () => {
    const events: CredentialAuditEvent[] = [];
    const { broker } = deps({ [RESEND_KEY]: RESEND_SECRET });
    broker.audit = (event) => { events.push(event); };
    await useCredential({
      provider: "resend",
      method: "POST",
      path: "/emails?trace=keep-out",
      body: JSON.stringify({ text: RESEND_SECRET }),
    }, broker);
    expect(events).toHaveLength(1);
    expect(events[0]).toMatchObject({
      provider: "resend",
      method: "POST",
      path: "/emails",
      status: 200,
      outcome: "ok",
    });
    expect(events[0]?.durationMs).toBeGreaterThanOrEqual(0);
    const recorded = JSON.stringify(events[0]);
    expect(recorded).not.toContain(RESEND_SECRET);
    expect(recorded).not.toContain("keep-out");
  });

  test("records a refusal and ignores a failing sink", async () => {
    const events: CredentialAuditEvent[] = [];
    const { broker, reads, calls } = deps({ [RESEND_KEY]: RESEND_SECRET });
    broker.audit = (event) => {
      events.push(event);
      throw new Error("audit sink down");
    };
    const denied = await useCredential({ provider: "resend", method: "POST", path: "/domains" }, broker)
      .catch((cause) => cause);
    expect(denied).toBeInstanceOf(CredentialUseError);
    expect(denied.status).toBe(403);
    expect(events[0]).toMatchObject({ provider: "resend", method: "POST", path: "/domains", status: 403, outcome: "error" });
    expect(reads).toEqual([]);
    expect(calls).toEqual([]);
  });

  test("matches the pathname, not the query string", async () => {
    const { broker } = deps({ [RESEND_KEY]: RESEND_SECRET });
    const denied = await useCredential({ provider: "resend", method: "POST", path: "/domains?x=/emails" }, broker)
      .catch((cause) => cause);
    expect(denied).toBeInstanceOf(CredentialUseError);
    expect(denied.status).toBe(403);
  });

  test("wraps success and refusal responses as no-store JSON without secrets", async () => {
    const success = deps({ [RESEND_KEY]: RESEND_SECRET }, () => Response.json({ key: RESEND_SECRET }));
    const ok = await credentialUseResponse({ provider: "resend", path: "/domains" }, success.broker);
    expect(ok.status).toBe(200);
    expect(ok.headers.get("cache-control")).toBe("no-store");
    expect(await ok.text()).not.toContain(RESEND_SECRET);

    const failure = await credentialUseResponse({ provider: "resend", path: "/domains" }, deps({}).broker);
    expect(failure.status).toBe(409);
    expect(failure.headers.get("cache-control")).toBe("no-store");
    expect(await failure.json()).toEqual({ error: "credential is not stored" });
  });
});
