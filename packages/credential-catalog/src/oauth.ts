import { createTelemetry } from "@chester-hill-solutions/telemetry";
import type { ProviderCredentialDescriptor, VerifyResult } from "./types.js";

const telemetry = createTelemetry("@chester-hill-solutions/credential-catalog");
const DEFAULT_TIMEOUT_MS = 5_000;
const MIN_TIMEOUT_MS = 1_000;
const MAX_TIMEOUT_MS = 10_000;
const MAX_TOKEN_RESPONSE_BYTES = 64 * 1024;
const TIMEOUT = Symbol("timeout");

/** Token endpoints are fixed per provider id; descriptors cannot redirect them. */
export const TRUSTED_OAUTH2_TOKEN_HOSTS: Readonly<Record<string, string>> = {
  "google-search-console": "oauth2.googleapis.com",
};

export type OAuth2FailureReason = NonNullable<VerifyResult["reason"]>;

export type OAuth2TokenResult =
  | {
      ok: true;
      accessToken: string;
      tokenType: string;
      /** Absolute Unix time in milliseconds, or null when the provider omitted a lifetime. */
      expiresAt: number | null;
      scope?: string;
      /** Present when the provider rotated the refresh token. */
      refreshToken?: string;
    }
  | { ok: false; reason: OAuth2FailureReason };

export interface OAuth2TokenOptions {
  fetch?: typeof fetch;
  /** Bounds the whole exchange, defaulting to 5 s and clamped to 1–10 s. */
  timeoutMs?: number;
  signal?: AbortSignal;
  now?: () => number;
}

function timeoutFor(value: number | undefined): number {
  if (value === undefined || !Number.isFinite(value)) return DEFAULT_TIMEOUT_MS;
  return Math.max(MIN_TIMEOUT_MS, Math.min(MAX_TIMEOUT_MS, value));
}

function readCredential(values: Record<string, string>, field: string): string | null {
  const value = values[field];
  return typeof value === "string" && value.length > 0 ? value : null;
}

function mappedFailure(status: number): OAuth2FailureReason {
  switch (status) {
    case 400:
    case 401:
      return "unauthorized";
    case 403:
      return "insufficient_scope";
    case 404:
      return "not_found";
    case 408:
    case 504:
      return "timeout";
    case 429:
      return "rate_limited";
    default:
      return "bad_response";
  }
}

async function readBoundedText(response: Response, limit: number): Promise<string | null> {
  if (!response.body) return "";
  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > limit) {
        void reader.cancel().catch(() => undefined);
        return null;
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }
  const joined = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    joined.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return new TextDecoder().decode(joined);
}

/** Exchange only at the catalog's fixed token endpoint. */
export function requestOAuth2AccessToken(
  descriptor: ProviderCredentialDescriptor,
  values: Record<string, string>,
  options: OAuth2TokenOptions = {},
): Promise<OAuth2TokenResult> {
  return telemetry.withSpan("credential.oauth.exchange", () =>
    exchangeToken(descriptor, values, options), result => !result.ok);
}

async function exchangeToken(
  descriptor: ProviderCredentialDescriptor,
  values: Record<string, string>,
  options: OAuth2TokenOptions = {},
): Promise<OAuth2TokenResult> {
  const auth = descriptor.auth;
  if (auth.type !== "oauth2") return { ok: false, reason: "bad_response" };
  const trustedHost = TRUSTED_OAUTH2_TOKEN_HOSTS[descriptor.id];
  if (!trustedHost || auth.tokenHost !== trustedHost || auth.tokenPath !== "/token") {
    return { ok: false, reason: "bad_response" };
  }
  const clientId = readCredential(values, auth.clientIdField);
  const clientSecret = readCredential(values, auth.clientSecretField);
  const refreshToken = readCredential(values, auth.refreshTokenField);
  if (!clientId || !clientSecret || !refreshToken) return { ok: false, reason: "bad_response" };

  const fetcher = options.fetch ?? globalThis.fetch;
  if (typeof fetcher !== "function") return { ok: false, reason: "network" };
  const now = options.now ?? Date.now;
  const timeoutMs = timeoutFor(options.timeoutMs);
  const controller = new AbortController();
  let timedOut = false;
  let timer: ReturnType<typeof setTimeout> | undefined;
  const external = options.signal;
  const onAbort = () => controller.abort();
  if (external) {
    if (external.aborted) controller.abort();
    else external.addEventListener("abort", onAbort, { once: true });
  }

  const deadline = new Promise<typeof TIMEOUT>((resolve) => {
    timer = setTimeout(() => {
      timedOut = true;
      controller.abort();
      resolve(TIMEOUT);
    }, timeoutMs);
  });

  const exchange = async (): Promise<OAuth2TokenResult> => {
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
      signal: controller.signal,
    });

    if (response.status !== 200) {
      void response.body?.cancel().catch(() => undefined);
      return { ok: false, reason: mappedFailure(response.status) };
    }
    const text = await readBoundedText(response, MAX_TOKEN_RESPONSE_BYTES);
    if (text === null) return { ok: false, reason: "bad_response" };
    let body: unknown;
    try {
      body = JSON.parse(text);
    } catch {
      return { ok: false, reason: "bad_response" };
    }
    if (typeof body !== "object" || body === null) return { ok: false, reason: "bad_response" };
    const record = body as Record<string, unknown>;
    const accessToken = record.access_token;
    if (typeof accessToken !== "string" || accessToken.length === 0) {
      return { ok: false, reason: "bad_response" };
    }
    const tokenType = typeof record.token_type === "string" && record.token_type.length > 0
      ? record.token_type
      : "Bearer";
    const rawExpires = record.expires_in;
    const expiresIn = typeof rawExpires === "number"
      ? rawExpires
      : typeof rawExpires === "string" && rawExpires.trim() !== "" && Number.isFinite(Number(rawExpires))
        ? Number(rawExpires)
        : NaN;
    const expiresAt = Number.isFinite(expiresIn) && expiresIn > 0
      ? now() + Math.floor(expiresIn * 1000)
      : null;
    return {
      ok: true,
      accessToken,
      tokenType,
      expiresAt,
      ...(typeof record.scope === "string" ? { scope: record.scope } : {}),
      ...(typeof record.refresh_token === "string" && record.refresh_token.length > 0
        ? { refreshToken: record.refresh_token }
        : {}),
    };
  };

  try {
    const result = await Promise.race([exchange(), deadline]);
    if (result === TIMEOUT) return { ok: false, reason: "timeout" };
    return result;
  } catch {
    return { ok: false, reason: timedOut || controller.signal.aborted ? "timeout" : "network" };
  } finally {
    if (timer !== undefined) clearTimeout(timer);
    external?.removeEventListener("abort", onAbort);
  }
}

export interface OAuth2TokenProviderOptions extends OAuth2TokenOptions {
  /** Refresh this many milliseconds before expiry. Defaults to 60 s. */
  refreshMarginMs?: number;
}

export interface OAuth2TokenProvider {
  /** Returns a cached access token until shortly before expiry. */
  getAccessToken(): Promise<OAuth2TokenResult>;
  /** Drop the cached token; the next call refreshes. */
  invalidate(): void;
}

/**
 * A small single-flight token source for a host credential broker.
 *
 * Successful tokens with a lifetime are cached until `expiresAt - margin`;
 * concurrent callers share one exchange, and a failed exchange is not cached.
 * Tokens without a lifetime are returned but not cached.
 */
export function createOAuth2TokenProvider(
  descriptor: ProviderCredentialDescriptor,
  values: Record<string, string>,
  options: OAuth2TokenProviderOptions = {},
): OAuth2TokenProvider {
  const now = options.now ?? Date.now;
  const refreshMarginMs = Math.max(0, options.refreshMarginMs ?? 60_000);
  let cached: { result: Extract<OAuth2TokenResult, { ok: true }>; refreshAt: number } | undefined;
  let inflight: Promise<OAuth2TokenResult> | undefined;
  let generation = 0;

  return {
    invalidate() {
      generation += 1;
      cached = undefined;
      // A request started before invalidation must not satisfy later callers.
      inflight = undefined;
    },
    getAccessToken() {
      if (cached && now() < cached.refreshAt) return Promise.resolve(cached.result);
      if (!inflight) {
        const started = generation;
        const request = requestOAuth2AccessToken(descriptor, values, options).then((result) => {
          if (inflight === request) inflight = undefined;
          if (started === generation) {
            if (result.ok && result.expiresAt !== null) {
              const refreshAt = result.expiresAt - refreshMarginMs;
              cached = refreshAt > now() ? { result, refreshAt } : undefined;
            } else {
              cached = undefined;
            }
          }
          return result;
        });
        inflight = request;
      }
      return inflight;
    },
  };
}
