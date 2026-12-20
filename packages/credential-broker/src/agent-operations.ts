/**
 * Agent-facing operation registry and safe projection for the pilot.
 *
 * The registry defines the exact input shape, canonical resource and safe
 * result schema. Provider outcomes are validated separately from successful
 * handler execution: only a strict `ok: true` can become `accessible: true`.
 */

import {
  PILOT_OPERATION,
  resolveCredentialReference,
  type ResolvedCredentialReference,
} from "./references.js";
import { createTelemetry } from "@chester-hill-solutions/telemetry";

const telemetry = createTelemetry("@chester-hill-solutions/credential-broker");

export const GITHUB_INSPECT_OPERATION = PILOT_OPERATION;

export const SAFE_INSPECT_REASONS = [
  "unauthorized",
  "insufficient_scope",
  "not_found",
  "rate_limited",
  "timeout",
  "network",
  "bad_response",
] as const;

export type SafeInspectReason = (typeof SAFE_INSPECT_REASONS)[number];

const SAFE_REASON_SET: ReadonlySet<string> = new Set(SAFE_INSPECT_REASONS);

export type InspectParseFailure =
  | "invalid_request"
  | "unsupported_operation"
  | "invalid_resource"
  | "unknown_reference";

export interface ParsedInspectRequest {
  readonly reference: ResolvedCredentialReference;
  readonly operation: typeof GITHUB_INSPECT_OPERATION;
  readonly resource: string;
}

export type InspectParseResult =
  | { readonly ok: true; readonly request: ParsedInspectRequest }
  | { readonly ok: false; readonly reason: InspectParseFailure };

const REQUEST_KEYS = ["ref", "operation", "resource"] as const;
const OWNER_PATTERN = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$/;
const REPOSITORY_PATTERN = /^[A-Za-z0-9._-]{1,100}$/;

/**
 * Canonical GitHub repository resource: `owner/repo`, lower case.
 * URL forms, extra path segments, whitespace and traversal are refused.
 */
export function normalizeGitHubRepositoryResource(value: unknown): string | null {
  if (typeof value !== "string" || value.length < 3 || value.length > 140) return null;
  if (/[\s\x00-\x1f\x7f]/u.test(value)) return null;
  const parts = value.split("/");
  if (parts.length !== 2) return null;
  const [owner, repository] = parts as [string, string];
  if (!OWNER_PATTERN.test(owner) || !REPOSITORY_PATTERN.test(repository)) return null;
  if (repository === "." || repository === "..") return null;
  return `${owner}/${repository}`.toLowerCase();
}

function readOwnDataValue(value: object, key: string): unknown {
  const descriptor = Object.getOwnPropertyDescriptor(value, key);
  return descriptor && "value" in descriptor ? descriptor.value : undefined;
}

/** Validate the exact request shape before any credential is read. */
export function parseGitHubInspectRequest(value: unknown, workspaceId: unknown): InspectParseResult {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    return { ok: false, reason: "invalid_request" };
  }
  const keys = Reflect.ownKeys(value);
  if (keys.length !== REQUEST_KEYS.length || !REQUEST_KEYS.every((key) => keys.includes(key))) {
    return { ok: false, reason: "invalid_request" };
  }
  for (const key of REQUEST_KEYS) {
    const descriptor = Object.getOwnPropertyDescriptor(value, key);
    if (!descriptor || !("value" in descriptor)) return { ok: false, reason: "invalid_request" };
  }
  const ref = readOwnDataValue(value, "ref");
  const operation = readOwnDataValue(value, "operation");
  const rawResource = readOwnDataValue(value, "resource");
  if (typeof ref !== "string" || typeof operation !== "string" || typeof rawResource !== "string") {
    return { ok: false, reason: "invalid_request" };
  }
  if (operation !== GITHUB_INSPECT_OPERATION) {
    return { ok: false, reason: "unsupported_operation" };
  }
  const resource = normalizeGitHubRepositoryResource(rawResource);
  if (resource === null) return { ok: false, reason: "invalid_resource" };
  const reference = resolveCredentialReference(ref, workspaceId);
  if (reference === null) return { ok: false, reason: "unknown_reference" };
  return {
    ok: true,
    request: Object.freeze({ reference, operation: GITHUB_INSPECT_OPERATION, resource }),
  };
}

export type GitHubInspectOutcome =
  | { readonly ok: true; readonly accountLabel?: string | null }
  | { readonly ok: false; readonly reason: SafeInspectReason };

export interface GitHubInspectHandlerContext {
  readonly secret: string;
  readonly operation: typeof GITHUB_INSPECT_OPERATION;
  readonly resource: string;
  readonly workspaceId: string;
  readonly credentialRef: string;
  readonly revision: string;
}

/**
 * Trusted host handler contract, matching C `inspectGrant`:
 * `{ok: true}` or `{ok: false, reason}`. It must not return provider payloads.
 */
export type GitHubInspectHandler = (context: GitHubInspectHandlerContext) => Promise<GitHubInspectOutcome>;

export type SafeInspectResult =
  | { readonly accessible: true }
  | { readonly accessible: false; readonly reason: SafeInspectReason };

export interface InspectClassification {
  readonly outcome: "succeeded" | "refused";
  readonly reason?: SafeInspectReason;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/** Project a provider outcome onto the closed safe result schema. */
export function projectInspectOutcome(outcome: unknown): SafeInspectResult {
  const refused = (reason: SafeInspectReason = "bad_response"): SafeInspectResult =>
    Object.freeze({ accessible: false, reason });
  if (!isRecord(outcome)) return refused();
  const keys = Reflect.ownKeys(outcome);
  if (outcome.ok === true) {
    if (keys.some((key) => key !== "ok" && key !== "accountLabel")) return refused();
    if ("accountLabel" in outcome &&
      outcome.accountLabel !== null && outcome.accountLabel !== undefined && typeof outcome.accountLabel !== "string") {
      return refused();
    }
    return Object.freeze({ accessible: true });
  }
  if (outcome.ok === false) {
    if (keys.some((key) => key !== "ok" && key !== "reason")) return refused();
    const reason = typeof outcome.reason === "string" && SAFE_REASON_SET.has(outcome.reason)
      ? (outcome.reason as SafeInspectReason)
      : "bad_response";
    return refused(reason);
  }
  return refused();
}

export function classifyInspectResult(result: SafeInspectResult): InspectClassification {
  return result.accessible
    ? { outcome: "succeeded" }
    : { outcome: "refused", reason: result.reason };
}

/**
 * Bind the trusted handler without exposing the credential to callers. The
 * returned executor is what a credential operation passes its secret to.
 */
export function createGitHubInspectExecutor(
  handler: GitHubInspectHandler,
  context: Omit<GitHubInspectHandlerContext, "secret">,
): (secret: string) => Promise<SafeInspectResult> {
  if (typeof handler !== "function") throw new TypeError("Inspect handler must be a function.");
  const snapshot = Object.freeze({ ...context });
  return async (secret: string) => {
    return telemetry.withSpan("credential_broker.github_inspect", async () => {
      if (typeof secret !== "string" || secret.length === 0) {
        return Object.freeze({ accessible: false, reason: "bad_response" });
      }
      const outcome = await handler({ ...snapshot, secret });
      return projectInspectOutcome(outcome);
    }, (result) => !result.accessible);
  };
}
