import { createTelemetry } from "@chester-hill-solutions/telemetry";
import type { SecretReader } from "./vault.js";

const telemetry = createTelemetry("@chester-hill-solutions/vault");

/** Canonical identifiers compared exactly. No field is itself an authority. */
export interface CredentialOperationRequest {
  readonly actorId: string;
  readonly workspaceId: string;
  readonly operation: string;
  readonly credentialRef: string;
  readonly resource: string;
  readonly revision: string;
}

export interface CredentialOperationGrant extends CredentialOperationRequest {
  /** Absolute Unix time in milliseconds, supplied by the trusted host. */
  readonly expiresAt: number;
}

type Failure = "denied" | "unavailable" | "uncertain";

export type CredentialOperationResult<T> =
  | { ok: true; value: T }
  | { ok: false; reason: Failure };

export interface CredentialOperationAudit {
  readonly actorId: string;
  readonly workspaceId: string;
  readonly operation: string;
  readonly revision: string;
  readonly at: number;
  readonly outcome: "attempt" | "ok" | Failure;
}

export interface CredentialOperationOptions<T> {
  vault: SecretReader;
  grant: CredentialOperationGrant;
  /** Consult current authority, resource binding and credential revision on every call. */
  authorize(grant: CredentialOperationGrant): boolean | Promise<boolean>;
  audit(event: CredentialOperationAudit): void | Promise<void>;
  /** Trusted fixed operation. Project a safe result before returning. */
  execute(secret: string): Promise<T>;
}

const fields = [
  "actorId", "workspaceId", "operation", "credentialRef", "resource", "revision",
] as const;

function snapshot(source: CredentialOperationGrant): CredentialOperationGrant {
  const { actorId, workspaceId, operation, credentialRef, resource, revision, expiresAt } = source;
  const grant = { actorId, workspaceId, operation, credentialRef, resource, revision, expiresAt };
  for (const field of fields) {
    const value = grant[field];
    if (typeof value !== "string" || !value || /[\s\x00-\x1f\x7f]/u.test(value)) {
      throw new TypeError("Invalid credential operation identifier.");
    }
  }
  if (!Number.isSafeInteger(expiresAt)) throw new TypeError("Invalid credential operation expiry.");
  return Object.freeze(grant);
}

function matches(request: CredentialOperationRequest, grant: CredentialOperationGrant): boolean {
  if (!request || typeof request !== "object" || Reflect.ownKeys(request).length !== fields.length) {
    return false;
  }
  return fields.every(field => Object.getOwnPropertyDescriptor(request, field)?.value === grant[field]);
}

/**
 * The trusted host binds one handler before dispatch. Callers receive only
 * the operation, never the reader, a configurable transport or an injector.
 */
export function createCredentialOperation<T>(options: CredentialOperationOptions<T>) {
  const grant = snapshot(options.grant);
  const { authorize, audit, execute } = options;
  const read = options.vault.getSecret.bind(options.vault);
  if (typeof authorize !== "function" || typeof audit !== "function" || typeof execute !== "function") {
    throw new TypeError("Missing credential operation handler.");
  }

  function record(outcome: CredentialOperationAudit["outcome"]) {
    const { actorId, workspaceId, operation, revision } = grant;
    return audit({ actorId, workspaceId, operation, revision, at: Date.now(), outcome });
  }

  async function refuse(reason: Failure): Promise<CredentialOperationResult<T>> {
    try {
      await record(reason);
    } catch {
      // Sink failure must never reveal a cause or make an uncertain effect retryable.
    }
    return { ok: false, reason };
  }

  async function use(request: CredentialOperationRequest): Promise<CredentialOperationResult<T>> {
    let attempted = false;
    try {
      if (!matches(request, grant) || Date.now() >= grant.expiresAt) return refuse("denied");
      await record("attempt");
      if ((await authorize(grant)) !== true || Date.now() >= grant.expiresAt) return refuse("denied");
      const secret = await read(grant.workspaceId, grant.credentialRef);
      if (typeof secret !== "string" || !secret) return refuse("unavailable");

      // No awaits between the final authority decision and invoking the handler.
      if ((await authorize(grant)) !== true || Date.now() >= grant.expiresAt) return refuse("denied");
      attempted = true;
      const value = await execute(secret);
      if (Object.is(value, secret)) return refuse("uncertain");
      await record("ok");
      return { ok: true, value };
    } catch {
      return refuse(attempted ? "uncertain" : "unavailable");
    }
  }

  return (request: CredentialOperationRequest) =>
    telemetry.withSpan("vault.credential.use", () => use(request), result => !result.ok);
}
