import { providerCredentialCatalog } from "./catalog.js";
import type { VerifyResult } from "./types.js";
import { verifyCredential } from "./verify.js";

type Failure = { ok: false; reason: NonNullable<VerifyResult["reason"]> };
type Transport = { fetch?: typeof fetch };

export type GitHubAccountLoginResult = { ok: true; login: string } | Failure;
export type GitHubRepositoryInspection =
  | { ok: true; accessible: true; push?: boolean }
  | Failure;

function invalid(): Failure {
  return { ok: false, reason: "bad_response" };
}

function canonicalRepository(resource: string): boolean {
  if (typeof resource !== "string") return false;
  const match = /^([a-z0-9](?:[a-z0-9-]{0,37}[a-z0-9])?)\/([a-z0-9_.-]{1,100})$/i.exec(resource);
  return !!match && !match[1].includes("--") && !/\.(git)?$/i.test(match[2]);
}

// Keep the transport host-owned. Never pass through user options, a URL, or a
// mutable public descriptor as the authority for a credential-bearing request.
async function probe<T extends { ok: true }>(
  token: string,
  path: string,
  project: (body: unknown) => T | undefined,
  options?: Transport,
): Promise<T | Failure> {
  if (typeof token !== "string" || !/^[a-z0-9_]{20,255}$/i.test(token)) return invalid();
  let value: T | undefined;
  const result = await verifyCredential(
    {
      ...providerCredentialCatalog.github,
      id: "github",
      auth: { type: "bearer", field: "token" },
      verify: {
        method: "GET",
        host: "api.github.com",
        path,
        accountLabel(body) {
          value = project(body);
          return value ? "verified" : null;
        },
      },
    },
    { token },
    { fetch: options?.fetch },
  );
  return result.ok && value ? value : { ok: false, reason: result.reason ?? "bad_response" };
}

/** Resolve the GitHub identity of a submitted or host-authorized token. */
export function githubAccountLogin(
  token: string,
  options?: Transport,
): Promise<GitHubAccountLoginResult> {
  return probe(token, "/user", (body) => {
    if (!body || typeof body !== "object" || !("login" in body)) return;
    const login = body.login;
    if (typeof login !== "string" || !/^[a-z0-9][a-z0-9_-]{0,38}$/i.test(login)) return;
    if (login.toLowerCase().includes(token.toLowerCase())) return;
    return { ok: true, login };
  }, options);
}

/** Inspect a host-approved owner/repo. Push is a provider hint, never a grant. */
export async function inspectGitHubRepository(
  token: string,
  resource: string,
  options?: Transport,
): Promise<GitHubRepositoryInspection> {
  if (!canonicalRepository(resource)) return invalid();
  return probe(token, `/repos/${resource}`, (body) => {
    if (!body || typeof body !== "object" || !("full_name" in body)) return;
    const name = body.full_name;
    if (typeof name !== "string" || !canonicalRepository(name) ||
        name.toLowerCase() !== resource.toLowerCase()) return;
    const permissions = "permissions" in body ? body.permissions : undefined;
    if (permissions && typeof permissions === "object" && "push" in permissions &&
        typeof permissions.push === "boolean") {
      return { ok: true, accessible: true, push: permissions.push };
    }
    return { ok: true, accessible: true };
  }, options);
}
