/**
 * Use a stored provider credential without returning its value to the agent.
 *
 * The host owns the ciphertext and this broker. A conversation forwards a
 * bounded request; this module reads the credential, attaches the provider's
 * auth header (exchanging an OAuth2 refresh token when needed), calls the
 * provider's fixed host, and returns the provider's response with every
 * credential value (and its encoded forms) concealed. The plaintext never
 * leaves this module except on the outbound provider request.
 *
 * Two ports carry the policy. The catalog fixes the host and the auth style,
 * and the `operations` port says which methods and paths are permitted on that
 * host. An unknown provider, a disallowed operation, an absolute URL, a
 * different host, a redirect or an unsupported auth style is refused before
 * any credential is read.
 */

import {
  createOAuth2TokenProvider,
  type OAuth2TokenProvider,
  type OAuth2TokenResult,
  type ProviderCredentialDescriptor,
} from "@chester-hill-solutions/credential-catalog";
import { createSecretConcealer } from "@chester-hill-solutions/vault/core";
import { createTelemetry } from "@chester-hill-solutions/telemetry";

const telemetry = createTelemetry("@chester-hill-solutions/credential-broker");

const REQUEST_LIMIT = 256 * 1024;
const RESPONSE_LIMIT = 64 * 1024;
const HEADER_LIMIT = 32;
const PATH_LIMIT = 2_048;
const DEFAULT_TIMEOUT_MS = 15_000;
const METHODS = new Set(["GET", "POST", "PUT", "PATCH", "DELETE"]);
const ALLOWED_HEADERS = new Set(["accept", "content-type"]);
const TIMEOUT = Symbol("timeout");

export interface CredentialUseInput {
  provider: string;
  method?: string;
  path: string;
  headers?: Record<string, string>;
  body?: string;
}

export interface CredentialUseResult {
  status: number;
  contentType: string;
  body: string;
}

/**
 * One permitted request shape on the provider host.
 *
 * `path` is a pathname pattern; `*` matches any run of characters, so
 * `/emails/X/cancel` matches `/emails/abc/cancel`. A query string is never
 * part of the match.
 */
export interface CredentialOperation {
  method: string;
  path: string;
}

/**
 * What the host records after a credential-use attempt.
 *
 * The pathname is the only request detail kept: never a query string, header
 * or body, and never the credential value.
 */
export interface CredentialAuditEvent {
  at: string;
  provider: string;
  method: string;
  path: string;
  /** The provider response status, or the broker's refusal status. */
  status: number;
  durationMs: number;
  outcome: "ok" | "error";
}

export type CredentialAudit = (event: CredentialAuditEvent) => void | Promise<void>;

export interface CredentialBrokerDeps {
  /** The provider descriptors the host trusts. */
  catalog: readonly ProviderCredentialDescriptor[];
  /** The operations the host permits for a provider id. A provider with no entry permits nothing. */
  operations(provider: string): readonly CredentialOperation[];
  read(key: string): Promise<string | null>;
  fetch(input: Request | string | URL, init?: RequestInit): Promise<Response>;
  /** Optional: record the attempt. A sink failure never changes the result. */
  audit?: CredentialAudit;
  /** Optional clock for OAuth2 token expiry and audit timestamps. */
  now?: () => number;
  /** Optional bound for one provider exchange and its response body. Defaults to 15 s. */
  timeoutMs?: number;
}

export interface CredentialBroker {
  useCredential(value: unknown): Promise<CredentialUseResult>;
  credentialUseResponse(value: unknown): Promise<Response>;
  /** Drop cached OAuth2 access tokens after a credential or token is revoked. */
  invalidateTokens(provider?: string): void;
}

export class CredentialUseError extends Error {
  constructor(readonly status: number, message: string) {
    super(message);
    this.name = "CredentialUseError";
  }
}

// Reusing one deps object (a workspace-scoped reader) keeps its OAuth2 token
// cache alive without putting a global cache across workspaces.
const fallbackTokenCaches = new WeakMap<CredentialBrokerDeps, Map<string, OAuth2TokenProvider>>();

function tokenCacheFor(deps: CredentialBrokerDeps): Map<string, OAuth2TokenProvider> {
  let cache = fallbackTokenCaches.get(deps);
  if (!cache) {
    cache = new Map();
    fallbackTokenCaches.set(deps, cache);
  }
  return cache;
}

function descriptorFor(
  catalog: readonly ProviderCredentialDescriptor[],
  provider: string,
): ProviderCredentialDescriptor | undefined {
  return catalog.find((descriptor) => descriptor.id === provider);
}

function record(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function providerOf(value: Record<string, unknown>): string {
  if (typeof value.provider !== "string" || value.provider.length === 0 || value.provider.length > 64) {
    throw new CredentialUseError(400, "provider is required");
  }
  return value.provider;
}

function methodOf(value: Record<string, unknown>): string {
  const method = typeof value.method === "string" ? value.method.toUpperCase() : "GET";
  if (!METHODS.has(method)) throw new CredentialUseError(405, "method is not allowed");
  return method;
}

function pathOf(value: Record<string, unknown>): string {
  if (typeof value.path !== "string" || !value.path.startsWith("/") || value.path.length > PATH_LIMIT) {
    throw new CredentialUseError(400, "path must be a relative path on the provider host");
  }
  return value.path;
}

function headersOf(value: unknown): Record<string, string> | undefined {
  if (value === undefined) return undefined;
  if (!record(value)) throw new CredentialUseError(400, "headers must be an object");
  const safe: Record<string, string> = {};
  for (const [name, header] of Object.entries(value).slice(0, HEADER_LIMIT)) {
    const lower = name.toLowerCase();
    if (!ALLOWED_HEADERS.has(lower) || typeof header !== "string" || header.length > 1_024) {
      throw new CredentialUseError(400, "header is not allowed");
    }
    safe[lower] = header;
  }
  return Object.keys(safe).length > 0 ? safe : undefined;
}

function bodyOf(value: unknown, method: string): string | undefined {
  if (value === undefined) return undefined;
  if (typeof value !== "string") throw new CredentialUseError(400, "body must be text");
  if (new TextEncoder().encode(value).byteLength > REQUEST_LIMIT) {
    throw new CredentialUseError(413, "body is too large");
  }
  if (method === "GET" || method === "HEAD") throw new CredentialUseError(400, "GET requests cannot carry a body");
  return value;
}

function inputOf(value: unknown): CredentialUseInput & { method: string } {
  if (!record(value)) throw new CredentialUseError(400, "request must be an object");
  const provider = providerOf(value);
  const method = methodOf(value);
  const path = pathOf(value);
  const headers = headersOf(value.headers);
  const body = bodyOf(value.body, method);
  return {
    provider,
    method,
    path,
    ...(body !== undefined ? { body } : {}),
    ...(headers ? { headers } : {}),
  };
}

function target(descriptor: ProviderCredentialDescriptor, path: string): URL {
  const base = new URL(`https://${descriptor.verify.host}`);
  const url = new URL(path, base);
  if (url.origin !== base.origin || url.username || url.password) {
    throw new CredentialUseError(400, "path must stay on the provider host");
  }
  return url;
}

/** Glob match for a pathname, with `*` matching any run of characters. */
function pathMatches(pattern: string, pathname: string): boolean {
  const parts = pattern.split("*");
  if (parts.length === 1) return pathname === pattern;
  const head = parts[0] ?? "";
  if (!pathname.startsWith(head)) return false;
  let index = head.length;
  for (const part of parts.slice(1, -1)) {
    const found = pathname.indexOf(part, index);
    if (found < 0) return false;
    index = found + part.length;
  }
  const tail = parts[parts.length - 1] ?? "";
  return pathname.length >= index + tail.length && pathname.endsWith(tail);
}

function operationAllows(
  operations: readonly CredentialOperation[],
  method: string,
  pathname: string,
): boolean {
  return operations.some(
    (operation) =>
      (operation.method === "*" || operation.method.toUpperCase() === method) &&
      pathMatches(operation.path, pathname),
  );
}

function assertOperation(
  deps: CredentialBrokerDeps,
  descriptor: ProviderCredentialDescriptor,
  method: string,
  pathname: string,
): void {
  if (!operationAllows(deps.operations(descriptor.id), method, pathname)) {
    throw new CredentialUseError(403, `operation ${method} ${pathname} is not allowed for this provider`);
  }
}

type SupportedAuth = Extract<
  ProviderCredentialDescriptor["auth"],
  { type: "bearer" } | { type: "header" } | { type: "oauth2" }
>;

function supportedAuth(descriptor: ProviderCredentialDescriptor): SupportedAuth {
  const auth = descriptor.auth;
  if (auth.type === "bearer" || auth.type === "header" || auth.type === "oauth2") return auth;
  throw new CredentialUseError(501, "credential type is not supported yet");
}

async function readRequired(deps: CredentialBrokerDeps, key: string): Promise<string> {
  const value = await deps.read(key);
  if (value === null || value.length === 0) {
    throw new CredentialUseError(409, "credential is not stored");
  }
  return value;
}

interface AuthAttachment {
  name: string;
  value: string;
  secrets: string[];
}

function oauthFailure(reason: NonNullable<Extract<OAuth2TokenResult, { ok: false }>["reason"]>): CredentialUseError {
  switch (reason) {
    case "timeout":
      return new CredentialUseError(502, "provider authorization timed out");
    case "unauthorized":
    case "insufficient_scope":
      return new CredentialUseError(502, "provider authorization was refused");
    default:
      return new CredentialUseError(502, "provider authorization failed");
  }
}

async function authFor(
  descriptor: ProviderCredentialDescriptor,
  auth: SupportedAuth,
  deps: CredentialBrokerDeps,
  tokens: Map<string, OAuth2TokenProvider>,
): Promise<AuthAttachment> {
  if (auth.type === "oauth2") {
    const clientId = await readRequired(deps, `provider:${descriptor.id}:${auth.clientIdField}`);
    const clientSecret = await readRequired(deps, `provider:${descriptor.id}:${auth.clientSecretField}`);
    const refreshToken = await readRequired(deps, `provider:${descriptor.id}:${auth.refreshTokenField}`);
    const values = {
      [auth.clientIdField]: clientId,
      [auth.clientSecretField]: clientSecret,
      [auth.refreshTokenField]: refreshToken,
    };
    let provider = tokens.get(descriptor.id);
    if (!provider) {
      const fetcher = ((input: RequestInfo | URL, init?: RequestInit) =>
        deps.fetch(input, init)) as typeof fetch;
      provider = createOAuth2TokenProvider(descriptor, values, {
        fetch: fetcher,
        ...(deps.timeoutMs === undefined ? {} : { timeoutMs: deps.timeoutMs }),
        ...(deps.now === undefined ? {} : { now: deps.now }),
      });
      tokens.set(descriptor.id, provider);
    }
    const result = await provider.getAccessToken();
    if (!result.ok) throw oauthFailure(result.reason);
    const secrets = [clientSecret, refreshToken, result.accessToken];
    if (result.refreshToken) secrets.push(result.refreshToken);
    return { name: "authorization", value: `Bearer ${result.accessToken}`, secrets };
  }

  const secret = await readRequired(deps, `provider:${descriptor.id}:${auth.field}`);
  if (auth.type === "bearer") {
    return { name: "authorization", value: `Bearer ${secret}`, secrets: [secret] };
  }
  const separator = auth.header.indexOf(":");
  if (separator <= 0) throw new CredentialUseError(500, "credential descriptor is malformed");
  const name = auth.header.slice(0, separator).trim();
  const prefix = auth.header.slice(separator + 1).trim();
  return {
    name: name.toLowerCase(),
    value: `${prefix} ${secret}`.trim(),
    secrets: [secret],
  };
}

function upstreamHeaders(input: CredentialUseInput, auth: AuthAttachment): Headers {
  const headers = new Headers();
  for (const [name, value] of Object.entries(input.headers ?? {})) headers.set(name, value);
  headers.set(auth.name, auth.value);
  return headers;
}

async function boundedBytes(response: Response, limit: number, timeoutMs: number): Promise<Uint8Array> {
  const body = response.body;
  if (!body) return new Uint8Array();
  const reader = body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  let timer: ReturnType<typeof setTimeout> | undefined;
  let timedOut = false;
  const deadline = new Promise<typeof TIMEOUT>((resolve) => {
    timer = setTimeout(() => {
      timedOut = true;
      resolve(TIMEOUT);
      void reader.cancel().catch(() => undefined);
    }, timeoutMs);
  });
  try {
    for (;;) {
      const next = await Promise.race([reader.read(), deadline]);
      // Cancelling can resolve a pending read as done in the same turn;
      // the timeout flag keeps a partial body from becoming a success.
      if (next === TIMEOUT || timedOut) throw new CredentialUseError(502, "provider response timed out");
      if (next.done) break;
      total += next.value.byteLength;
      if (total > limit) {
        void reader.cancel().catch(() => undefined);
        throw new CredentialUseError(502, "provider response was too large");
      }
      chunks.push(next.value);
    }
  } catch (error) {
    if (error instanceof CredentialUseError) throw error;
    throw new CredentialUseError(502, "provider response timed out");
  } finally {
    if (timer !== undefined) clearTimeout(timer);
    try {
      reader.releaseLock();
    } catch {
      // The reader may still be locked by a cancelled stream.
    }
  }
  const joined = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    joined.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return joined;
}

async function responseOf(
  response: Response,
  secrets: readonly string[],
  timeoutMs: number,
): Promise<CredentialUseResult> {
  if (response.status >= 300 && response.status < 400) {
    void response.body?.cancel().catch(() => undefined);
    throw new CredentialUseError(502, "provider redirect refused");
  }
  const bytes = await boundedBytes(response, RESPONSE_LIMIT, timeoutMs);
  const body = new TextDecoder().decode(bytes);
  const concealer = createSecretConcealer({
    secrets: secrets.filter((secret) => secret.length > 0),
    minLength: 1,
  });
  return {
    status: response.status,
    contentType: response.headers.get("content-type") ?? "application/octet-stream",
    body: concealer.redact(body),
  };
}

/** The safe audit fields, extracted even when the request itself is invalid. */
function auditFields(value: unknown): { provider: string; method: string; path: string } {
  if (!record(value)) return { provider: "unknown", method: "GET", path: "[invalid]" };
  const provider = typeof value.provider === "string" && value.provider.length > 0
    ? value.provider.slice(0, 64)
    : "unknown";
  const method = typeof value.method === "string" ? value.method.toUpperCase().slice(0, 16) : "GET";
  const raw = typeof value.path === "string" ? value.path : "";
  const pathname = raw.split("?")[0]?.split("#")[0] ?? "";
  const path = pathname.startsWith("/") ? pathname.slice(0, PATH_LIMIT) : "[invalid]";
  return { provider, method, path };
}

async function emitAudit(
  deps: CredentialBrokerDeps,
  value: unknown,
  attempt: { started: number; status: number; outcome: "ok" | "error" },
): Promise<void> {
  if (!deps.audit) return;
  const now = deps.now ?? Date.now;
  try {
    await deps.audit({
      at: new Date(now()).toISOString(),
      ...auditFields(value),
      status: attempt.status,
      durationMs: Math.max(0, now() - attempt.started),
      outcome: attempt.outcome,
    });
  } catch {
    // An audit sink is never allowed to change the credential result.
  }
}

async function useCredentialWith(
  value: unknown,
  deps: CredentialBrokerDeps,
  tokens: Map<string, OAuth2TokenProvider>,
): Promise<CredentialUseResult> {
  const now = deps.now ?? Date.now;
  const started = now();
  try {
    const result = await performCredentialUse(value, deps, tokens);
    await emitAudit(deps, value, { started, status: result.status, outcome: "ok" });
    return result;
  } catch (error) {
    await emitAudit(deps, value, {
      started,
      status: error instanceof CredentialUseError ? error.status : 502,
      outcome: "error",
    });
    throw error;
  }
}

async function performCredentialUse(
  value: unknown,
  deps: CredentialBrokerDeps,
  tokens: Map<string, OAuth2TokenProvider>,
): Promise<CredentialUseResult> {
  const input = inputOf(value);
  const descriptor = descriptorFor(deps.catalog, input.provider);
  if (!descriptor) throw new CredentialUseError(404, "provider is not supported");
  const url = target(descriptor, input.path);
  const style = supportedAuth(descriptor);
  assertOperation(deps, descriptor, input.method, url.pathname);
  const auth = await authFor(descriptor, style, deps, tokens);
  const timeoutMs = deps.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  const controller = new AbortController();
  let timer: ReturnType<typeof setTimeout> | undefined;
  const deadline = new Promise<typeof TIMEOUT>((resolve) => {
    timer = setTimeout(() => {
      controller.abort();
      resolve(TIMEOUT);
    }, timeoutMs);
  });
  let response: Response;
  try {
    const raced = await Promise.race([
      deps.fetch(url, {
        method: input.method,
        headers: upstreamHeaders(input, auth),
        ...(input.body !== undefined ? { body: input.body } : {}),
        redirect: "manual",
        signal: controller.signal,
      }),
      deadline,
    ]);
    if (raced === TIMEOUT) throw new CredentialUseError(502, "provider request timed out");
    response = raced;
  } catch (error) {
    if (error instanceof CredentialUseError) throw error;
    throw new CredentialUseError(502, "provider request failed");
  } finally {
    if (timer !== undefined) clearTimeout(timer);
  }
  return responseOf(response, auth.secrets, timeoutMs);
}

export async function useCredential(value: unknown, deps: CredentialBrokerDeps): Promise<CredentialUseResult> {
  return telemetry.withSpan(
    "credential_broker.use",
    () => useCredentialWith(value, deps, tokenCacheFor(deps)),
  );
}

async function responseWith(
  value: unknown,
  deps: CredentialBrokerDeps,
  tokens: Map<string, OAuth2TokenProvider>,
): Promise<Response> {
  try {
    const result = await useCredentialWith(value, deps, tokens);
    return Response.json(result, { headers: { "cache-control": "no-store" } });
  } catch (error) {
    const status = error instanceof CredentialUseError ? error.status : 502;
    const message = error instanceof CredentialUseError ? error.message : "credential use failed";
    return Response.json({ error: message }, { status, headers: { "cache-control": "no-store" } });
  }
}

/** Route wrapper: a broker failure is a small JSON error, never a credential. */
export async function credentialUseResponse(
  value: unknown,
  deps: CredentialBrokerDeps,
): Promise<Response> {
  return telemetry.withSpan(
    "credential_broker.response",
    () => responseWith(value, deps, tokenCacheFor(deps)),
    (response) => response.status >= 400,
  );
}

/**
 * A broker instance with its own OAuth2 token cache. Keep one per workspace
 * (or per vault reader) and reuse it across credential-use requests so access
 * tokens are reused until shortly before expiry. Call `invalidateTokens` after
 * the stored credential changes or the provider revokes a token.
 */
export function createCredentialBroker(deps: CredentialBrokerDeps): CredentialBroker {
  const tokens = new Map<string, OAuth2TokenProvider>();
  return {
    useCredential: (value: unknown) => useCredentialWith(value, deps, tokens),
    credentialUseResponse: (value: unknown) => responseWith(value, deps, tokens),
    invalidateTokens(provider?: string) {
      if (provider === undefined) tokens.clear();
      else tokens.delete(provider);
    },
  };
}
