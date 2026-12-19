import { SpanStatusCode, trace, type Span } from "@opentelemetry/api";

import type { AuthStyle, ProviderCredentialDescriptor, VerifyResult } from "./types.js";

const DEFAULT_TIMEOUT_MS = 5_000;
const MIN_TIMEOUT_MS = 1_000;
const MAX_TIMEOUT_MS = 10_000;
const MAX_RESPONSE_BYTES = 1024 * 1024;
const TRUSTED_HOSTS: Record<string, string> = {
  resend: "api.resend.com",
  cloudflare: "api.cloudflare.com",
  github: "api.github.com",
  "google-search-console": "www.googleapis.com",
};
const TRUSTED_TOKEN_HOSTS: Record<string, string> = {
  "google-search-console": "oauth2.googleapis.com",
};
const TIMEOUT = Symbol("timeout");

function timeoutFor(value: number | undefined): number {
  if (value === undefined || !Number.isFinite(value)) return DEFAULT_TIMEOUT_MS;
  return Math.max(MIN_TIMEOUT_MS, Math.min(MAX_TIMEOUT_MS, value));
}

function readCredential(values: Record<string, string>, field: string): string | null {
  const value = values[field];
  return typeof value === "string" && value.length > 0 ? value : null;
}

function encodeBasicCredentials(user: string, password: string): string {
  const bytes = new TextEncoder().encode(`${user}:${password}`);
  let binary = "";
  for (let offset = 0; offset < bytes.length; offset += 0x8000) {
    binary += String.fromCharCode(...bytes.subarray(offset, offset + 0x8000));
  }
  return `Basic ${btoa(binary)}`;
}

function authorizationHeader(
  auth: AuthStyle,
  values: Record<string, string>,
): [string, string] | null {
  if (auth.type === "bearer") {
    const credential = readCredential(values, auth.field);
    return credential ? ["Authorization", `Bearer ${credential}`] : null;
  }

  if (auth.type === "basic") {
    const user = readCredential(values, auth.userField);
    const password = readCredential(values, auth.passField);
    return user && password ? ["Authorization", encodeBasicCredentials(user, password)] : null;
  }

  if (auth.type !== "header") return null;

  const separator = auth.header.indexOf(":");
  if (separator < 1 || /[\r\n]/.test(auth.header)) return null;
  const name = auth.header.slice(0, separator).trim();
  const prefix = auth.header.slice(separator + 1).trim();
  if (!/^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/.test(name)) return null;
  const credential = readCredential(values, auth.field);
  if (!credential) return null;
  return [name, prefix ? `${prefix} ${credential}` : credential];
}

function mappedFailure(status: number): VerifyResult {
  switch (status) {
    case 401:
      return { ok: false, reason: "unauthorized" };
    case 403:
      return { ok: false, reason: "insufficient_scope" };
    case 404:
      return { ok: false, reason: "not_found" };
    case 408:
    case 504:
      return { ok: false, reason: "timeout" };
    case 429:
      return { ok: false, reason: "rate_limited" };
    default:
      return { ok: false, reason: "bad_response" };
  }
}

type AuthResolution =
  | { ok: true; header: [string, string] }
  | { ok: false; reason: NonNullable<VerifyResult["reason"]> };

/**
 * OAuth2 exchanges a refresh token for an access token before the probe. The
 * token host is fixed per provider, the same way the API host is, so a
 * descriptor cannot point the credential at an arbitrary server.
 */
export async function resolveAuthorization(
  descriptor: ProviderCredentialDescriptor,
  values: Record<string, string>,
  fetcher: typeof fetch,
  signal: AbortSignal,
): Promise<AuthResolution> {
  const auth = descriptor.auth;
  if (auth.type !== "oauth2") {
    // A static header is computed, not fetched: there is no effect to trace.
    const header = authorizationHeader(auth, values);
    return header ? { ok: true, header } : { ok: false, reason: "bad_response" };
  }

  let work: Promise<AuthResolution> | undefined;

  const run = async (span?: Span): Promise<AuthResolution> => {
    try {
      const result = await exchange();
      try {
        span?.setStatus({ code: result.ok ? SpanStatusCode.OK : SpanStatusCode.ERROR });
      } catch {
        // Telemetry is best effort; preserve the authorization decision.
      }
      return result;
    } catch (error) {
      try {
        span?.setStatus({ code: SpanStatusCode.ERROR });
      } catch {
        // Telemetry is best effort; preserve the original error.
      }
      throw error;
    } finally {
      try {
        span?.end();
      } catch {
        // A broken exporter must not change the decision.
      }
    }
  };

  const exchange = async (): Promise<AuthResolution> => {
    const trustedTokenHost = TRUSTED_TOKEN_HOSTS[descriptor.id];
    if (
      !trustedTokenHost ||
      auth.tokenHost !== trustedTokenHost ||
      auth.tokenPath !== "/token"
    ) {
      return { ok: false, reason: "bad_response" };
    }

    const clientId = readCredential(values, auth.clientIdField);
    const clientSecret = readCredential(values, auth.clientSecretField);
    const refreshToken = readCredential(values, auth.refreshTokenField);
    if (!clientId || !clientSecret || !refreshToken) {
      return { ok: false, reason: "bad_response" };
    }

  const response = await fetcher(`https://${auth.tokenHost}${auth.tokenPath}`, {
    method: "POST",
    headers: {
      Accept: "application/json",
      "Content-Type": "application/x-www-form-urlencoded",
    },
    body: new URLSearchParams({
      client_id: clientId,
      client_secret: clientSecret,
      refresh_token: refreshToken,
      grant_type: "refresh_token",
    }),
    redirect: "manual",
    signal,
  });

  if (response.status !== 200) {
    // invalid_grant is a 400; both it and 401 mean the credential is no longer valid.
    const reason =
      response.status === 400 || response.status === 401
        ? "unauthorized"
        : mappedFailure(response.status).reason ?? "bad_response";
    return { ok: false, reason };
  }

  let body: unknown;
  try {
    body = await response.json();
  } catch {
    return { ok: false, reason: "bad_response" };
  }
  const token = (body as { access_token?: unknown })?.access_token;
  if (typeof token !== "string" || token.length === 0) {
    return { ok: false, reason: "bad_response" };
  }
  return { ok: true, header: ["Authorization", `Bearer ${token}`] };
  };

  try {
    const pending = trace.getTracer("@chester-hill-solutions/credential-catalog").startActiveSpan(
      "credential.authorize",
      (span) => (work ??= Promise.resolve().then(() => run(span))),
    );
    if (pending !== work) void Promise.resolve(pending).catch(() => {});
  } catch {
    // Preserve authorization when tracing is unavailable.
  }

  return (work ??= Promise.resolve().then(() => run()));
}

export function verifyCredential(
  descriptor: ProviderCredentialDescriptor,
  values: Record<string, string>,
  options?: { fetch?: typeof fetch; timeoutMs?: number },
): Promise<VerifyResult> {
  let work: Promise<VerifyResult> | undefined;

  const run = async (span?: Span): Promise<VerifyResult> => {
    try {
      const result = await execute();
      try {
        span?.setStatus({ code: result.ok ? SpanStatusCode.OK : SpanStatusCode.ERROR });
      } catch {
        // Telemetry is best effort; preserve the verification result.
      }
      return result;
    } catch (error) {
      try {
        span?.setStatus({ code: SpanStatusCode.ERROR });
      } catch {
        // Telemetry cannot replace a verification error.
      }
      throw error;
    } finally {
      try {
        span?.end();
      } catch {
        // Telemetry cannot change the verification outcome.
      }
    }
  };

  const execute = async (): Promise<VerifyResult> => {
    const readBoundedBody = async (response: Response): Promise<Uint8Array | null> => {
      if (!response.body) return new Uint8Array();

      const reader = response.body.getReader();
      const chunks: Uint8Array[] = [];
      let total = 0;

      try {
        while (true) {
          const { done, value } = await reader.read();
          if (done) break;
          total += value.byteLength;
          if (total > MAX_RESPONSE_BYTES) {
            // A stuck cancellation cannot turn the required size failure into a timeout.
            void reader.cancel().catch(() => undefined);
            return null;
          }
          chunks.push(value);
        }
      } finally {
        reader.releaseLock();
      }

      const body = new Uint8Array(total);
      let offset = 0;
      for (const chunk of chunks) {
        body.set(chunk, offset);
        offset += chunk.byteLength;
      }
      return body;
    };

    const trustedHost = TRUSTED_HOSTS[descriptor.id];
    if (
      !trustedHost ||
      descriptor.verify.host !== trustedHost ||
      (descriptor.verify.method !== "GET" && descriptor.verify.method !== "HEAD") ||
      !descriptor.verify.path.startsWith("/") ||
      descriptor.verify.path.startsWith("//") ||
      /[?#\r\n]/.test(descriptor.verify.path)
    ) {
      return { ok: false, reason: "bad_response" };
    }

    let url: URL;
    try {
      url = new URL(`https://${descriptor.verify.host}${descriptor.verify.path}`);
    } catch {
      return { ok: false, reason: "bad_response" };
    }
    if (url.origin !== `https://${descriptor.verify.host}`) {
      return { ok: false, reason: "bad_response" };
    }

    const fetcher = options?.fetch ?? globalThis.fetch;
    if (typeof fetcher !== "function") return { ok: false, reason: "network" };

    const controller = new AbortController();
    const timeoutMs = timeoutFor(options?.timeoutMs);
    let timedOut = false;
    let timer: ReturnType<typeof setTimeout> | undefined;

    const authorization = await resolveAuthorization(
      descriptor,
      values,
      fetcher,
      controller.signal,
    );
    if (!authorization.ok) return { ok: false, reason: authorization.reason };

    const request = async (): Promise<VerifyResult> => {
      const response = await fetcher(url, {
        method: descriptor.verify.method,
        headers: {
          Accept: "application/json",
          [authorization.header[0]]: authorization.header[1],
          ...(descriptor.id === "github"
            ? { "X-GitHub-Api-Version": "2022-11-28", "User-Agent": "chs-credential-catalog" }
            : {}),
        },
        redirect: "manual",
        signal: controller.signal,
      });

      if (response.status !== 200) {
        void response.body?.cancel().catch(() => undefined);
        return mappedFailure(response.status);
      }

      const bytes = await readBoundedBody(response);
      if (!bytes) return { ok: false, reason: "bad_response" };
      if (descriptor.verify.method === "HEAD") return { ok: true };

      let body: unknown;
      try {
        body = JSON.parse(new TextDecoder().decode(bytes));
      } catch {
        return { ok: false, reason: "bad_response" };
      }

      if (!descriptor.verify.accountLabel) return { ok: true };
      try {
        const accountLabel = descriptor.verify.accountLabel(body);
        return accountLabel === null
          ? { ok: false, reason: "bad_response" }
          : { ok: true, accountLabel };
      } catch {
        return { ok: false, reason: "bad_response" };
      }
    };

    const deadline = new Promise<typeof TIMEOUT>((resolve) => {
      timer = setTimeout(() => {
        timedOut = true;
        controller.abort();
        resolve(TIMEOUT);
      }, timeoutMs);
    });

    try {
      const result = await Promise.race([request(), deadline]);
      return result === TIMEOUT ? { ok: false, reason: "timeout" } : result;
    } catch {
      return { ok: false, reason: timedOut ? "timeout" : "network" };
    } finally {
      if (timer !== undefined) clearTimeout(timer);
    }
  };

  try {
    const pending = trace.getTracer("@chester-hill-solutions/credential-catalog").startActiveSpan(
      "credential.verify",
      (span) => (work ??= Promise.resolve().then(() => run(span))),
    );
    if (pending !== work) void Promise.resolve(pending).catch(() => {});
  } catch {
    // Preserve credential verification when tracing is unavailable.
  }

  return (work ??= Promise.resolve().then(() => run()));
}
