/**
 * One-time secret intake.
 *
 * An agent that needs a credential it should never see asks a human through a
 * short-lived page. The page is a capability URL: the id and the form token are
 * both unguessable, the link expires, and a successful submission writes the
 * value through `SecretWriter`. The caller receives a receipt with the key
 * name, never the value, so the plaintext stays out of prompts, logs and model
 * context.
 *
 * This module is transport-free: it takes a standard `Request` and returns a
 * standard `Response`, so the same behaviour runs on Workers, Bun and Node.
 * Exposing the page is the host's job; see `@chester-hill-solutions/vault/request` in
 * consumers that add a tunnel or a hosted route.
 */

import { withActiveSpan } from "@chester-hill-solutions/telemetry";

import { errorResponse, formPage, page, receivedPage } from "./request-page.js";

/** Plaintext write access. The intake never reads a value back. */
export interface SecretWriter {
  setSecret(workspaceId: string, key: string, value: string): Promise<void>;
}

export type SecretRequestAuditAction = "submitted" | "denied" | "failed";

export interface SecretRequestAuditEvent {
  action: SecretRequestAuditAction;
  outcome: "ok" | "denied" | "error";
  requestId: string;
  workspaceId: string;
  key: string;
  at: string;
}

/** Best-effort lifecycle notification. It must never receive a value. */
export type SecretRequestAudit = (event: SecretRequestAuditEvent) => void;

export type SecretIntakeStage = "pending" | "received" | "cancelled" | "expired";

export interface SecretIntakeRequest {
  /** Vault workspace that receives the secret. */
  workspaceId: string;
  /** Vault key the secret is stored under. */
  key: string;
  /** Human-facing description of what is being requested. */
  label: string;
  /** Optional guidance, such as where to find the value. */
  hint?: string;
  /** Link lifetime. Defaults to ten minutes and is bounded to one minute–one hour. */
  ttlMs?: number;
}

export interface SecretIntakeTicket {
  id: string;
  /** Path the host should mount, beginning with the configured prefix. */
  path: string;
  expiresAt: string;
}

export interface SecretIntakeReceipt {
  id: string;
  workspaceId: string;
  key: string;
  receivedAt: string;
}

export interface SecretIntakeResult {
  stage: SecretIntakeStage;
  receipt?: SecretIntakeReceipt;
}

export interface SecretIntakeOptions {
  /** Write-only access. The intake cannot read a value back. */
  write: SecretWriter;
  audit?: SecretRequestAudit;
  /** Defaults to `/secret`; no trailing slash. */
  pathPrefix?: string;
  /** Defaults to `Vault`; shown on the page so the human knows who is asking. */
  appName?: string;
  /** Defaults to ten minutes. Clamped to 60s–1h. */
  ttlMs?: number;
  /** Defaults to 8 KiB per submission. */
  maxValueBytes?: number;
  /** Defaults to 16 concurrent requests. */
  maxPending?: number;
  /** Defaults to 8 failed submissions before the link is burned. */
  maxAttempts?: number;
  now?: () => number;
  randomBytes?: (size: number) => Uint8Array;
}

export interface SecretIntake {
  request(input: SecretIntakeRequest): SecretIntakeTicket;
  handle(request: Request): Promise<Response>;
  result(id: string): SecretIntakeResult | undefined;
  cancel(id: string): boolean;
  pending(): number;
}

interface PendingSecret {
  id: string;
  formToken: string;
  workspaceId: string;
  key: string;
  label: string;
  hint: string;
  expiresAt: number;
  attempts: number;
  stage: SecretIntakeStage;
  submitting: boolean;
  settledAt?: number;
  receipt?: SecretIntakeReceipt;
}

const MIN_TTL_MS = 60_000;
const MAX_TTL_MS = 3_600_000;
const DEFAULT_TTL_MS = 600_000;
const DEFAULT_MAX_VALUE_BYTES = 8 * 1024;
const DEFAULT_MAX_PENDING = 16;
const DEFAULT_MAX_ATTEMPTS = 8;
const SETTLED_RETENTION_MS = 300_000;

function clamp(value: number, minimum: number, maximum: number): number {
  return Math.min(Math.max(value, minimum), maximum);
}

function randomHex(randomBytes: (size: number) => Uint8Array, size: number): string {
  return Array.from(randomBytes(size), (byte) => byte.toString(16).padStart(2, "0")).join("");
}

function constantTimeEqual(left: string, right: string): boolean {
  const a = new TextEncoder().encode(left);
  const b = new TextEncoder().encode(right);
  if (a.byteLength !== b.byteLength) return false;
  let difference = 0;
  for (let index = 0; index < a.byteLength; index++) difference |= (a[index] ?? 0) ^ (b[index] ?? 0);
  return difference === 0;
}

export function createSecretIntake(options: SecretIntakeOptions): SecretIntake {
  return withActiveSpan("@chester-hill-solutions/vault", "vault.secret_request", () => {
    const prefix = normalizePrefix(options.pathPrefix);
    const appName = options.appName ?? "Vault";
    const defaultTTL = clamp(options.ttlMs ?? DEFAULT_TTL_MS, MIN_TTL_MS, MAX_TTL_MS);
    const maxValueBytes = clamp(options.maxValueBytes ?? DEFAULT_MAX_VALUE_BYTES, 1, 65_536);
    const maxPending = clamp(options.maxPending ?? DEFAULT_MAX_PENDING, 1, 128);
    const maxAttempts = clamp(options.maxAttempts ?? DEFAULT_MAX_ATTEMPTS, 1, 100);
    const now = options.now ?? Date.now;
    const randomBytes = options.randomBytes ?? ((size) => crypto.getRandomValues(new Uint8Array(size)));
    const records = new Map<string, PendingSecret>();

    function normalizePrefix(prefix: string | undefined): string {
      const value = prefix ?? "/secret";
      if (!value.startsWith("/") || value.endsWith("/") || value.includes("?") || value.includes("#")) {
        throw new TypeError("Secret intake pathPrefix must be an absolute path without a trailing slash.");
      }
      return value;
    }

    async function readBoundedText(request: Request, limit: number): Promise<string | undefined> {
      const declared = Number(request.headers.get("content-length") ?? "0");
      if (Number.isFinite(declared) && declared > limit) return undefined;
      if (!request.body) return "";
      const reader = request.body.getReader();
      const chunks: Uint8Array[] = [];
      let total = 0;
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        total += value.byteLength;
        if (total > limit) {
          await reader.cancel().catch(() => undefined);
          return undefined;
        }
        chunks.push(value);
      }
      const joined = new Uint8Array(total);
      let offset = 0;
      for (const chunk of chunks) {
        joined.set(chunk, offset);
        offset += chunk.byteLength;
      }
      return new TextDecoder().decode(joined);
    }

    function purge(): void {
      const time = now();
      for (const record of records.values()) {
        if (record.stage === "pending") {
          if (record.expiresAt <= time) {
            record.stage = "expired";
            record.settledAt = time;
          }
          continue;
        }
        if (record.settledAt !== undefined && record.settledAt + SETTLED_RETENTION_MS <= time) {
          records.delete(record.id);
        }
      }
    }

    function pendingCount(): number {
      let count = 0;
      for (const record of records.values()) if (record.stage === "pending") count++;
      return count;
    }

    function audit(action: SecretRequestAuditAction, outcome: "ok" | "denied" | "error", record: PendingSecret): void {
      try {
        options.audit?.({
          action,
          outcome,
          requestId: record.id,
          workspaceId: record.workspaceId,
          key: record.key,
          at: new Date(now()).toISOString(),
        });
      } catch {
        // An audit sink cannot change the outcome of a request.
      }
    }

    function cancel(id: string): boolean {
      const record = records.get(id);
      if (!record || record.stage !== "pending" || record.submitting) return false;
      record.stage = "cancelled";
      record.settledAt = now();
      return true;
    }

    async function submit(record: PendingSecret, request: Request, path: string): Promise<Response> {
      const site = request.headers.get("sec-fetch-site");
      if (site === "cross-site") return errorResponse(403, "Request refused", "Submit the form from the page it was served on.");
      const media = (request.headers.get("content-type") ?? "").split(";", 1)[0]!.trim().toLowerCase();
      if (media !== "application/x-www-form-urlencoded") {
        return errorResponse(415, "Request refused", "This form accepts a standard form submission.");
      }
      const body = await readBoundedText(request, maxValueBytes * 4 + 4_096);
      if (body === undefined) return errorResponse(413, "Request refused", "That submission was too large.");
      const form = new URLSearchParams(body);
      if (!constantTimeEqual(form.get("token") ?? "", record.formToken)) {
        record.attempts += 1;
        audit("denied", "denied", record);
        if (record.attempts >= maxAttempts) {
          record.stage = "expired";
          record.settledAt = now();
        }
        return errorResponse(403, "Request refused", "This link is not valid for that submission.");
      }
      // Reading the body yields, so the link may have been cancelled, used or
      // expired since handle() checked it. Re-check before acting on it.
      if (record.stage !== "pending") {
        if (record.stage === "cancelled") {
          return errorResponse(410, "Request cancelled", "Nothing was stored.");
        }
        if (record.stage === "received") {
          return errorResponse(409, "Already stored", "This link has already stored a secret.");
        }
        return errorResponse(410, "Link expired", "Ask the agent for a new link.");
      }
      if (form.get("action") === "cancel") {
        // A write already in flight is no longer cancellable: claiming
        // "Nothing was stored" here would be false if the write succeeds.
        if (record.submitting) {
          return errorResponse(409, "Already submitting", "This secret is already being stored and can no longer be cancelled.");
        }
        record.stage = "cancelled";
        record.settledAt = now();
        return page("Request cancelled", "<p>Nothing was stored. You can close this tab.</p>");
      }
      const value = form.get("value") ?? "";
      if (value.length === 0) return errorResponse(422, "Nothing submitted", "Enter the secret, or cancel the request.");
      if (new TextEncoder().encode(value).byteLength > maxValueBytes) {
        return errorResponse(413, "Request refused", "That secret is larger than this request accepts.");
      }
      if (record.submitting) return errorResponse(409, "Already submitting", "This secret is already being stored.");
      record.submitting = true;
      try {
        await options.write.setSecret(record.workspaceId, record.key, value);
      } catch {
        record.submitting = false;
        record.attempts += 1;
        audit("failed", "error", record);
        return errorResponse(500, "Could not store the secret", "The vault refused the write. Try again.");
      }
      record.submitting = false;
      record.stage = "received";
      record.settledAt = now();
      record.receipt = {
        id: record.id,
        workspaceId: record.workspaceId,
        key: record.key,
        receivedAt: new Date(record.settledAt).toISOString(),
      };
      audit("submitted", "ok", record);
      return receivedPage(record, appName);
    }

    const intake: SecretIntake = {
      request(input) {
        purge();
        if (pendingCount() >= maxPending) throw new Error("Too many pending secret requests.");
        if (!input.workspaceId || input.workspaceId.length > 256) throw new TypeError("Secret intake workspace is invalid.");
        if (!input.key || input.key.length > 256) throw new TypeError("Secret intake key is invalid.");
        if (!input.label || input.label.length > 200) throw new TypeError("Secret intake label is invalid.");
        if (input.hint !== undefined && input.hint.length > 300) throw new TypeError("Secret intake hint is too long.");
        const time = now();
        const ttl = clamp(input.ttlMs ?? defaultTTL, MIN_TTL_MS, MAX_TTL_MS);
        const id = randomHex(randomBytes, 32);
        const record: PendingSecret = {
          id,
          formToken: randomHex(randomBytes, 32),
          workspaceId: input.workspaceId,
          key: input.key,
          label: input.label,
          hint: input.hint ?? "",
          expiresAt: time + ttl,
          attempts: 0,
          stage: "pending",
          submitting: false,
        };
        records.set(id, record);
        return { id, path: `${prefix}/${id}`, expiresAt: new Date(record.expiresAt).toISOString() };
      },

      async handle(request) {
        purge();
        const method = request.method.toUpperCase();
        if (method !== "GET" && method !== "POST") {
          return new Response("Method not allowed", { status: 405, headers: { allow: "GET, POST", "cache-control": "no-store" } });
        }
        const path = new URL(request.url).pathname;
        if (!path.startsWith(`${prefix}/`)) return errorResponse(404, "Not found", "This page does not exist.");
        const id = path.slice(prefix.length + 1);
        const record = records.get(id);
        if (!record) return errorResponse(404, "Not found", "This link has already been used or never existed.");
        if (record.stage === "expired") return errorResponse(410, "Link expired", "Ask the agent for a new link.");
        if (record.stage === "cancelled") return errorResponse(410, "Request cancelled", "Nothing was stored.");
        if (record.stage === "received") return errorResponse(410, "Already used", "This link has already stored a secret.");
        if (method === "POST") return submit(record, request, path);
        return formPage(record, path, appName, now(), maxValueBytes);
      },

      result(id) {
        purge();
        const record = records.get(id);
        if (!record) return undefined;
        return record.receipt ? { stage: record.stage, receipt: record.receipt } : { stage: record.stage };
      },

      cancel,

      pending: pendingCount,
    };
    return intake;
  });
}
