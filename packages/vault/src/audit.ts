export type VaultAuditAction =
  | "secret.read"
  | "secret.write"
  | "secret.delete"
  | "secret.rotate"
  | "secret.denied";

export type VaultAuditOutcome = "ok" | "denied" | "error";

export interface VaultAuditEvent {
  action: VaultAuditAction;
  outcome: VaultAuditOutcome;
  workspaceId: string;
  key: string;
  at: string;
  subject?: string;
  requestId?: string;
}

export interface VaultAuditSink {
  record(event: VaultAuditEvent): void | Promise<void>;
}

export function createNoopAuditSink(): VaultAuditSink {
  return { record: () => {} };
}

export function createMemoryAuditSink(): VaultAuditSink & {
  events: VaultAuditEvent[];
} {
  const events: VaultAuditEvent[] = [];
  return {
    events,
    record(event) {
      if (event === null || typeof event !== "object") {
        throw new TypeError("Vault audit event must be an object.");
      }
      events.push(event);
    },
  };
}
