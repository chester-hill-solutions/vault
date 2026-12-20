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

export type CredentialOperationOutcome = "succeeded" | "refused" | "uncertain";

export type CredentialOperationAdmissionDecision<T> =
  | undefined
  | void
  | { readonly kind: "replay"; readonly result: CredentialOperationResult<T> };

export interface CredentialOperationAdmission<T = unknown> {
  /**
   * Final admission point inside the trusted path, after the read and final
   * authority check and before the handler runs. Must durably debit, dedupe
   * and append the admission, or throw to refuse before dispatch. Returning a
   * replay decision returns the existing status without invoking the handler.
   */
  admit(
    grant: CredentialOperationGrant,
  ): CredentialOperationAdmissionDecision<T> | Promise<CredentialOperationAdmissionDecision<T>>;
  /**
   * Record the terminal attempt outcome. Throwing means the outcome write is
   * missing: the operation returns uncertain and never refunds or retries.
   */
  complete(
    outcome: CredentialOperationOutcome,
    grant: CredentialOperationGrant,
    reason?: string,
  ): void | Promise<void>;
}

export interface CredentialOperationClassification {
  readonly outcome: "succeeded" | "refused";
  readonly reason?: string;
}

export interface CredentialOperationOptions<T> {
  vault: SecretReader;
  grant: CredentialOperationGrant;
  /** Consult current authority, resource binding and credential revision on every call. */
  authorize(grant: CredentialOperationGrant): boolean | Promise<boolean>;
  audit(event: CredentialOperationAudit): void | Promise<void>;
  /** Trusted fixed operation. Project a safe result before returning. */
  execute(secret: string): Promise<T>;
  /**
   * Optional delegated admission. Legacy callers omit it and keep the
   * existing side-effect-free authorization behaviour.
   */
  admission?: CredentialOperationAdmission<T>;
  /** Map a handler result to a terminal attempt outcome; defaults succeeded. */
  classify?(value: T): CredentialOperationClassification;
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
  const { authorize, audit, execute, admission, classify } = options;
  const read = options.vault.getSecret.bind(options.vault);
  if (typeof authorize !== "function" || typeof audit !== "function" || typeof execute !== "function") {
    throw new TypeError("Missing credential operation handler.");
  }
  if (
    admission !== undefined &&
    (typeof admission !== "object" || admission === null ||
      typeof admission.admit !== "function" || typeof admission.complete !== "function")
  ) {
    throw new TypeError("Invalid credential operation admission.");
  }
  if (classify !== undefined && typeof classify !== "function") {
    throw new TypeError("Invalid credential operation classification.");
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
    let admitted = false;
    let completed = false;
    try {
      if (!matches(request, grant) || Date.now() >= grant.expiresAt) return refuse("denied");
      await record("attempt");
      if ((await authorize(grant)) !== true || Date.now() >= grant.expiresAt) return refuse("denied");
      const secret = await read(grant.workspaceId, grant.credentialRef);
      if (typeof secret !== "string" || !secret) return refuse("unavailable");

      if ((await authorize(grant)) !== true || Date.now() >= grant.expiresAt) return refuse("denied");
      if (admission) {
        let decision: CredentialOperationAdmissionDecision<T>;
        try {
          decision = await admission.admit(grant);
        } catch {
          // Admission or receipt storage is unavailable: fail closed before dispatch.
          return refuse("unavailable");
        }
        if (decision && typeof decision === "object" && decision.kind === "replay") {
          return decision.result;
        }
        admitted = true;
      }
      // No awaits between the final admission point and invoking the handler.
      attempted = true;
      const value = await execute(secret);
      if (Object.is(value, secret)) {
        if (admission) {
          try {
            await admission.complete("uncertain", grant);
            completed = true;
          } catch {
            // The admitted attempt remains visibly unresolved.
          }
        }
        return refuse("uncertain");
      }
      if (admission) {
        let outcome: CredentialOperationOutcome = "uncertain";
        let reason: string | undefined;
        try {
          const classified = classify ? classify(value) : { outcome: "succeeded" as const };
          if (classified.outcome === "succeeded" && classified.reason === undefined) {
            outcome = "succeeded";
          } else if (classified.outcome === "refused") {
            outcome = "refused";
            reason = classified.reason;
          } else {
            throw new TypeError("Invalid credential operation classification.");
          }
        } catch {
          outcome = "uncertain";
          reason = "classification_failed";
        }
        try {
          await admission.complete(outcome, grant, reason);
          completed = true;
        } catch {
          // Missing terminal write: the admission stays unresolved; never retry.
          return refuse("uncertain");
        }
        if (outcome === "uncertain") return refuse("uncertain");
      }
      await record("ok");
      return { ok: true, value };
    } catch {
      if (admitted && admission && !completed) {
        try {
          await admission.complete("uncertain", grant);
        } catch {
          // The admitted attempt remains visibly unresolved.
        }
      }
      return refuse(attempted ? "uncertain" : "unavailable");
    }
  }

  return (request: CredentialOperationRequest) =>
    telemetry.withSpan("vault.credential.use", () => use(request), result => !result.ok);
}
