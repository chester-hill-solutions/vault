import {
  createCredentialBroker,
  credentialOperations,
  credentialUseResponse,
  CREDENTIAL_OPERATIONS,
  CredentialUseError,
  useCredential,
  describeCredentialReference,
  listCredentialDescriptors,
  resolveCredentialReference,
  parseGitHubInspectRequest,
  normalizeGitHubRepositoryResource,
  projectInspectOutcome,
  classifyInspectResult,
  createGitHubInspectExecutor,
  GITHUB_INSPECT_OPERATION,
  PILOT_REFERENCE,
  SAFE_INSPECT_REASONS,
  type CredentialAuditEvent,
  type CredentialBroker,
  type CredentialBrokerDeps,
  type CredentialOperation,
  type CredentialReferenceDescriptor,
  type CredentialUseInput,
  type CredentialUseResult,
  type GitHubInspectHandler,
  type GitHubInspectOutcome,
  type InspectParseResult,
  type ResolvedCredentialReference,
  type SafeInspectResult,
} from "./index.js";

const input: CredentialUseInput = { provider: "resend", method: "GET", path: "/domains" };
void input;
const operation: CredentialOperation = { method: "GET", path: "*" };
void operation;
const operations: readonly CredentialOperation[] = credentialOperations("resend");
void operations;
const table: Readonly<Record<string, readonly CredentialOperation[]>> = CREDENTIAL_OPERATIONS;
void table;

declare const deps: CredentialBrokerDeps;
const result: Promise<CredentialUseResult> = useCredential(input, deps);
const response: Promise<Response> = credentialUseResponse(input, deps);
const broker: CredentialBroker = createCredentialBroker(deps);
const brokerResult: Promise<CredentialUseResult> = broker.useCredential(input);
const brokerResponse: Promise<Response> = broker.credentialUseResponse(input);
const invalidated: void = broker.invalidateTokens("resend");
void result;
void response;
void brokerResult;
void brokerResponse;
void invalidated;

declare const event: CredentialAuditEvent;
const _at: string = event.at;
const _outcome: "ok" | "error" = event.outcome;
const _duration: number = event.durationMs;
void _at;
void _outcome;
void _duration;

const error = new CredentialUseError(403, "no");
const _status: number = error.status;
void _status;

// @ts-expect-error Requests use a provider id string, not an arbitrary object.
const badInput: CredentialUseInput = { provider: 42, path: "/" };
void badInput;
declare const resultValue: CredentialUseResult;
// @ts-expect-error The broker result is bounded to status, contentType and body.
void resultValue.headers;

// Host-registered references and the pilot operation contract.
const descriptors: readonly CredentialReferenceDescriptor[] = listCredentialDescriptors();
const descriptor: CredentialReferenceDescriptor | undefined = describeCredentialReference(PILOT_REFERENCE);
const resolved: ResolvedCredentialReference | null = resolveCredentialReference(PILOT_REFERENCE, "tenant:agent");
void descriptors;
void descriptor;
void resolved;
// Untrusted workspace values are accepted at runtime and resolve to nothing.
const unresolved: ResolvedCredentialReference | null = resolveCredentialReference(PILOT_REFERENCE, 42);
void unresolved;

const normalized: string | null = normalizeGitHubRepositoryResource("chester-hill-solutions/vault");
void normalized;
const parsed: InspectParseResult = parseGitHubInspectRequest({
  ref: PILOT_REFERENCE,
  operation: GITHUB_INSPECT_OPERATION,
  resource: "chester-hill-solutions/vault",
}, "tenant:agent");
if (parsed.ok) {
  const resource: string = parsed.request.resource;
  const workspace: string = parsed.request.reference.workspaceId;
  void resource;
  void workspace;
} else {
  const reason: string = parsed.reason;
  void reason;
}

declare const outcome: GitHubInspectOutcome;
const projected: SafeInspectResult = projectInspectOutcome(outcome);
const classification = classifyInspectResult(projected);
const classificationOutcome: "succeeded" | "refused" = classification.outcome;
void classificationOutcome;
const reasons: readonly string[] = SAFE_INSPECT_REASONS;
void reasons;

const handler: GitHubInspectHandler = async () => ({ ok: true });
const execute = createGitHubInspectExecutor(handler, {
  operation: GITHUB_INSPECT_OPERATION,
  resource: "chester-hill-solutions/vault",
  workspaceId: "tenant:agent",
  credentialRef: "connection.github",
  revision: "rev-1",
});
const safeResult: Promise<SafeInspectResult> = execute("synthetic");
void safeResult;
// @ts-expect-error Handler outcomes carry no arbitrary fields.
const badOutcome: GitHubInspectOutcome = { ok: true, raw: "secret" };
void badOutcome;
// @ts-expect-error Parse results expose no raw provider payload.
void parseGitHubInspectRequest({} as never, "ws").request;
