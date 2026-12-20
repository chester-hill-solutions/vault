# Vault delivery plan — delegated credential use for agents

**Status:** proposed execution plan · 19 December 2026 · planning only
**First release decision:** Can one authenticated agent inspect one approved GitHub repository once, with durable evidence of the decision and result, without receiving the credential?

## 1. Mission and observable results

Make it possible to delegate a task without handing over the key. The human controls the resource, action and duration. The agent can discover capabilities, request access, recover status after a restart and explain what happened. The host retains control of identity, secret material and provider traffic.

| Result | Evidence required to close |
|---|---|
| K1 — Useful first task | In the hosted pilot, discover a connection, request inspection, approve once, return only `accessible` and a receipt ID. Repeat with denial and expiry; zero provider calls in both cases. |
| K2 — Enforceable authority | A test matrix changes each binding independently. All mismatches fail. Concurrent callers competing for one use produce at most one admitted dispatch, including across host restarts. |
| K3 — Accountable execution | Every admitted dispatch has a durable prior record. Every record can be traced to a decision and a terminal outcome or visibly unresolved attempt. No blind retries after ambiguous results. |
| K4 — Controlled disclosure | Synthetic credential markers absent from agent-visible metadata, results, tool errors, receipts, logs and traces. No raw read or arbitrary HTTP operation in the agent tool list. |
| K5 — Adoptable release | Reproducible packages install in the actual consumer; migration, disablement and recovery rehearsed. Hosted and standalone earn separate sign-offs; additional providers pass the same contract suite. |

**Priority:** prove K1–K4 on a single read before opening new operations. K5 is required for each shipped target. A library test pass cannot close a consumer gate.

## 2. Baseline, assumptions and reuse

- **V** = this repository, `5c1a53c` plus the current uncommitted changes. **C** = `chester-hill-solutions/cf-opencode`, reference checkout `../cf-opencode-main` at `316815b`. Reconcile with its current delivery branch before editing. Paths below are relative to those roots. Proposed files are marked `+`; each owner also owns corresponding tests.
- Prior local report: 156 Vault, 52 catalog and 20 broker tests passed. This is historical evidence for the working tree, not a reproducible release or a check run for this plan. C still pins Vault 0.9.0 and catalog 0.4.0 archives. All three V packages are private.
- [Credential operations](packages/vault/src/credential-operation.ts) already match six fields exactly, check expiry and call `authorize` before **and** after reading. Preserve the existing API and result categories. [Scope policy](packages/vault/src/policy.ts) bounds storage access; it cannot express provider actions by itself.
- C `src/agent-github-broker.ts:36–89` binds `connection.github` to a repository and revision, supports PAT and GitHub App checks, and commits connection changes transactionally. Its current actor is a user. Keep user, delegated agent and session distinct. Reuse its trusted handler, not a generic GitHub GET. C `src/agent-access-grant.ts` supplies a revision/receipt pattern, not permission to use a provider.
- [Broker operations](packages/credential-broker/src/operations.ts) permit broad paths. Treat these as transport limits only. [Intake](packages/vault/src/request.ts) collects a value; approving its use is a different decision. [OAuth](packages/credential-catalog/src/oauth.ts) supplies token exchange, not durable rotating-token storage.
- Reference design: Deadbolt [broker](https://github.com/anomalyco/deadbolt/blob/6468da0f1bde63fb3817a2ec916fce17b47598a5/docs/broker.md) and [secrets](https://github.com/anomalyco/deadbolt/blob/6468da0f1bde63fb3817a2ec916fce17b47598a5/docs/secrets.md). Borrow the separation of references, approval and execution. No new daemon, identity provider, database or package is assumed.
- Evidence boundary: no live provider, production storage, published archive or running consumer is qualified here. The first deployment assumes one authoritative transactional Settings store per agent. If identity, policy and revision cannot be checked coherently, stop that rollout at the design gate.

## 3. Contracts to lock before implementation

These are proposed defaults for execution. The parent records exceptions against the affected ID before dispatch.

### Pilot interaction

1. An authenticated agent sees only approved-to-discover operations. For a missing connection the host can offer its existing trusted setup flow. The agent sees status, never a value. Connecting does not grant access.
2. Agent requests `{ref: "vault://connection/github", operation: "github.repository.inspect", resource: "chester-hill-solutions/vault"}`. The host resolves the reference inside the authenticated workspace. No actor, storage key, revision, URL, headers or expiry is accepted as authority from the caller.
3. A trusted host screen shows the agent, requesting user/session, exact operation, repository, expiry and use count. The authorized connection owner can **Allow once** or **Deny**. Default: pending for at most five minutes; once approved, one use within five minutes, capped by all earlier authority/credential expiries. No implicit approval on timeout. Session grants come later.
4. The tool polls status or resumes by request ID. It submits a host-scoped operation ID for use. A duplicate ID returns the existing authorized status; an ID with different bindings is refused. An ID alone confers no access.
5. The host returns a typed result and receipt. A denied, expired, revoked or consumed grant requires a new decision. The agent can release unused authority; the owner can revoke it.

### Trusted boundary and records

| Record | Minimum contract |
|---|---|
| Identity | Verified tenant/workspace, agent, delegating user, session and authority expiry from the host. Recheck current membership and session at decision and use. No trusting chat text, labels or client-supplied identity. |
| Reference | Exact, host-registered alias → internal credential binding. Reject unknown aliases and unsupported syntax. No cross-workspace lookup, interpolation or arbitrary key traversal. Unknown and inaccessible look alike to unauthorized callers. |
| Operation | Registry entry defines resource normalization, allowed arguments, trusted handler and safe result schema. Intersect host policy, credential restrictions and lease. Deny by default. Validate provider outcome separately from successful handler execution. |
| Request / lease | Immutable binding to identity, internal credential revision, operation, canonical resource and policy revision. Include issuer, decision, timestamps, remaining uses and revocation. Credential replacement/disconnect invalidates use; re-encryption alone does not change logical revision. |
| Receipt | Scoped request, lease and attempt IDs; actor/agent, decision maker, operation, approved resource identifier, revision, times, coarse outcome/reason. Use opaque IDs for sensitive labels. No free text, tokens, URLs with queries, payloads or raw upstream errors. Owner-only history by default; agents see their own limited status. |

**State and concurrency.** Request: `pending → approved | denied | cancelled | expired`. Approval and issuance are one transaction. Lease: `active → consumed | revoked | expired`; always enforce time on access, even before cleanup. Release is idempotent revocation. Attempt: `admitted → succeeded | refused | uncertain`; a crash may leave an unresolved admission. Separate pre-dispatch denials from provider refusals.

- Keep the two existing authorization checks side-effect free. Add a distinct final admission point **inside the trusted operation path**, after the read and before provider execution. Atomically recheck local authority/revision/expiry, debit once, deduplicate and append admission. Never debit in `authorize`; never put network I/O inside a retried transaction.
- Define admission as the point after which revocation cannot recall a request. Recheck external membership immediately before admission; document any cross-store consistency window. Do not represent external checks as atomic with local storage. Fail closed on unavailable authority or receipt storage before dispatch.
- After admission, do not refund or automatically retry on timeout, crash or missing outcome write. Return `uncertain` when effect is unknown; show unresolved attempts for owner reconciliation. Do not claim exactly-once provider effects. Recheck visibility before returning results after revocation.
- Existing best-effort Vault audit stays diagnostic. The durable ledger is required for delegated operations. Define retention, access, deletion and deduplication horizons at D0; keep deduplication through the full replay window. No permanent storage of response bodies.
- Only the trusted host can choose the transport. The pilot agent must have no alternative raw-read, environment-injection or generic provider route for the same credential. Concealment complements typed result projection; it is not process isolation.

## 4. Execution model

```mermaid
flowchart LR
  D0 --> A1 --> A2
  D0 --> B1 --> B2
  D0 --> R1
  A2 --> I1
  B2 --> I1
  I1 --> R2
  R1 --> R2
  R2 --> H1
  H1 --> H2
  H1 --> H3
  H2 --> Q1
  H3 --> Q1
  Q1 --> G1
  G1 --> L1
  G1 --> O1
  G1 --> S1
  G1 --> T1
```

Share one contract and one integrated fixture. Parallelize the pure policy, ledger and packaging work; serialize public exports, consumer wiring and release changes. The graph shows the pilot critical path and follow-on entry points; the tables below govern all dependencies.

| Owner | Assignment and actual dispatch type |
|---|---|
| P | Fixed parent chat: contract decisions, integration judgment, gate reviews and scope changes. No separate invocation. |
| A | Persistent `general`, `openai/gpt-6-luna#medium`: references, typed operations, metadata and adapters. |
| B | Persistent `general`, `openai/gpt-6-luna#high`: transaction invariants, admission, lifecycle and storage fixtures. |
| H | Persistent `general`, `openai/gpt-6-luna#high`: consumer storage and host integration, only once C changes are in scope. |
| R | Persistent `general`, `openai/gpt-6-luna#medium`: package integration, consumer artifacts, checks and handover. |
| Q | Independent read-only `general`, `openai/gpt-6-luna#high`: trace authority and recovery against integrated evidence. No edits. |

Model variants confirmed in the runtime during planning; recheck at dispatch. These are planned assignments, not launches. Start only owners with ready work. Reuse each context for sequential IDs. Where prior EM continuity is useful, give the existing manager this file as the delivery record; do not add a second implementation team.

**Dispatch briefs.** Send the ID, this plan's contract section, relevant source paths, predecessor evidence and allowed files. A uses the existing manifest and operation fixtures; B uses `credential-operation.test.ts` and a deterministic transactional fixture; H uses the verified agent/Settings path and existing connection flow; R owns shared entry points, build metadata and provenance. No owner may expand permissions or change another owner's contract. Return changed paths, test names/counts, failures and outstanding guarantees. Claim shared paths before edits. Record decisions and links against IDs here, not in competing roadmaps.

**Escalation.** On a missing invariant or failed bounded attempt, P resolves the smallest design question using a concrete trace. After two failed attempts, split the task or change the approach. One independent review, owner fixes and focused recheck; reopen only for new evidence. No reason to dispatch a larger model for routine work.

## 5. Pilot backlog — P0

Owner codes include the exact model/effort above. Each row includes adjacent regression tests and an evidence handoff. All items open. `V/v`, `V/b`, `V/c` abbreviate `packages/{vault,credential-broker,credential-catalog}/src` in V.

| ID | Owner · depends | Owned target and work | Done when |
|---|---|---|---|
| D0 | P · — | Record decisions here after tracing C `src/{agent-github-broker,agent-github,vault,settings-credential-audit}.ts` and actual agent tool ingress. Confirm authenticated session source, approver role, logical revision, transaction locality, retention, route inventory and deployable consumer branch. | Map one request to verified identities, one store and one approver; identify competing paths and exact UI/tool files. Unresolved binding blocks H1. |
| A1 | A · D0 | V/b `+references.ts`; reuse V/c `manifest.ts` metadata. Register only the pilot alias; separate public descriptor from storage mapping. | Table tests for permitted, missing, undiscoverable and foreign-workspace references; descriptor snapshot contains no keys, values or arbitrary URLs. |
| A2 | A · A1 | V/b `+agent-operations.ts`; define exact inspect input and result projection using C `inspectGrant` as the handler contract. Do not broaden `operations.ts`. | Wrong operation, resource, extra fields and unsupported inputs rejected before read. False provider result cannot become an accessible receipt. |
| B1 | B · D0 | V/v `+delegation.ts`; pure request/decision/lease transitions with injected clock and IDs, immutable binding, compare-current revision and explicit terminal states. | Deterministic expiry boundaries, cancel vs approve, duplicate decision, wrong approver, release and stale revision tests pass. |
| B2 | B · B1 | V/v `+delegation-store.ts`, `+delegation-store.test.ts`; minimal transaction port for issue, admit, finish and status; memory fixture only. | Concurrent admission has one winner. Failed transaction debits nothing. Replayed ID never dispatches twice. Interrupted completion remains visible after fixture reopen. |
| R1 | R · D0 | V `README.md`, `verify.sh` inspection and `+packages/credential-broker/README.md`; inventory current dirty files, dist exports, pinned inputs, packaging conventions and v2/v3 reader matrix. | Baseline manifest distinguishes original archives, working source and new broker. Existing parity script preserved; incompatible reader rollback documented. |
| I1 | B · A2,B2 | V/v `credential-operation.ts` and tests. Add backward-compatible final admission hook or dedicated delegated wrapper sharing the existing path. Keep existing legacy callers working. | Trace proves two pure checks, at most one debit, durable admission before handler, safe terminal classification on audit/handler failure. Existing operation tests green. |
| R2 | R · I1,R1 | V/v `core.ts`, `index.ts`, V/b `index.ts`, type fixtures, package manifests/lock and release fixture. Export only needed APIs; build uniquely versioned local archives with resolved internal dependencies. | Clean temporary consumer loads all public entries from packed files without workspace links. Hashes recorded. Old pinned versions never reused for new bytes. |
| H1 | H · R2 | C `tools/vendor/`, package manifest/lock, `src/+agent-credential-store.ts` and Settings wiring identified by D0. Implement B2 port with existing transactional storage and scoped status/history. | Actual worker storage tests cover restart, two simultaneous decisions/admissions, disconnect, replacement, receipt failure and tenant isolation. No production writes. |
| H2 | H · H1 | C `src/agent-github-broker.ts`, `src/+agent-credential-tools.ts` and D0 tool entry. Bind verified context to request/status/use/release; reuse PAT and App inspection. Restrict competing access for pilot principal. | Both connection types retain current checks; human connection management still works; agent cannot select raw transport. Missing credentials direct owner to setup. |
| H3 | A · H1 | C D0-designated owner settings component and decision handler only. Reuse existing authenticated settings UI and UI kit; server verifies approver and binds displayed revision. | Allow once, deny, revoke, expiry, stale page and repeated submission work; scoped history shows pending and uncertain attempts. Keyboard and accessible status checked. |
| Q1 | Q · H2,H3 | Read-only integrated walkthrough of C pilot, V admission, packed dependencies and negative cases below. | Evidence by K1–K5, with file/test references and a concrete blocker for every unmet claim. Return defects to original owners. |
| G1 | P · Q1 + fixes | Decide hosted pilot readiness; R supplies final check log, migration rehearsal, disablement steps and artifact digests. | All local gates passed; separately record staging result and explicit rollout authority. No broad enablement from a local pass. |

**First reviewable slice:** A1–I1 with a synthetic host, one alias, one action, one use and one durable-admission contract. This proves library behavior only. R2–G1 establishes whether the hosted product can enforce it.

## 6. Expansion backlog — gated by the pilot

These are sequenced work packages. Parent decision rows produce the exact file map for host-dependent work before execution. No wildcard permission is grandfathered into the named operation registry.

| ID | Owner · depends | Target / bounded assignment | Done when |
|---|---|---|---|
| L1 | B · G1 | V/v `delegation.ts`, `delegation-store.ts`: add finite use counts and session expiry bounded by policy; H follows with C store conformance. | N uses admit at most N across concurrent callers; session end, policy change and owner revoke stop subsequent admissions. |
| L2 | A · L1 | C H3 owner UI: add session choice, visible remaining uses and release; deny by default for unsupported hosts. | One-time behavior unchanged; session grant cannot move between agents or sessions. |
| O1 | P · G1 | Decide OAuth credential-set revision and persistence boundary using V/c `oauth.ts`, V/b `broker.ts`, C `src/settings-credentials.ts`. Define one Google read operation, exact scope/resource, replacement-token failure policy and cross-instance refresh coordination. | Record one atomic replacement path, recovery on failed persistence and visibility rules; block rotating providers without durable support. |
| O2 | B · O1,L1 | V/c `oauth.ts`, V/b `broker.ts` and tests: scope cache to workspace/binding/revision; accept host persistence callback; invalidate on change. | Synthetic concurrent refresh, replaced token, rejected persistence, expiry, disconnect and timeout tests pass. No stale token returned after invalidation. |
| O3 | H · O2 | C `src/settings-credentials.ts`, `src/credential-broker.ts` and H1 adapter; A separately adds O1 operation to V/b `agent-operations.ts` before consumer packaging. | Approved Google operation returns projected data only for the bound resource. Two workspaces never share a provider cache. Refresh failure prompts reconnection when required. |
| O4 | B · O2 | V/v `vault.ts`, `create-vault.ts` and metadata tests; define explicit delegated expiry enforcement and successful-use timestamps without changing raw recovery reads. | Expired credential cannot be delegated. Metadata updates cannot overwrite a newer credential. Verification, use and encryption rotation are distinct events. |
| O5 | H · O3,O4 | C `src/settings-credentials.ts`, H3 history view and existing host scheduling entry selected at O1. Add owner health, stale/expiring notices and verified reconnect flow. | Deterministic clock proves due checks, bounded retries and deduplicated notices. Local disconnect and confirmed provider revocation are labeled separately. |
| S1 | P · G1 | Trace C `runtime/opencode/secret-request/{host,broker,local-vault,audit,run,streams}.ts`; decide local owner identity, restart-safe transaction support and process boundary. | Record enforceable capabilities. Without durable admission, delegated use stays disabled; document host-only alternatives. |
| S2 | H · S1 | C standalone `host.ts`, `broker.ts`, `local-vault.ts`, `audit.ts` in that directory. Reuse V contracts; replace duplicated provider logic only after parity tests. | Same K1–K4 suite passes locally after restart, including consent and owner history. Existing intake and command tests pass. |
| T1 | A · G1 | V/b `+agent-tools.ts` and `agent-operations.ts`: share descriptors and typed handlers for list, describe, setup/status, request/status, use, release and scoped history. Reuse H2 semantics. | Schema snapshots and denied cases prove no raw read, write, configurable HTTP or unapproved verification. |
| T2 | P · T1,S1 | Select existing CHS MCP/CLI host and exact entry files; define authenticated transport, session binding and output conventions. | Record adapter ownership and compatibility tests. Add a package only if existing hosts cannot expose the shared contract. |
| T3 | A · T2,S2 | T2 MCP entry then CLI entry; thin adapters over T1. Keep setup in trusted human UI. | Same fixture and denial matrix passes over both transports. No values in arguments, stdout, stderr or tool descriptions. |
| X1 | P · S2 | Evaluate C portable provider/Git proxy work (`41f7d3d`, `2b6466f`) against one named tool need. Decide supported isolation, destinations and cleanup guarantees. | Choose one supported runtime and document which credentials remain ineligible for child processes. |
| X2 | H · X1 | C X1-selected proxy entry and standalone `run.ts`, `streams.ts`. Prefer broker/proxy. Keep plaintext injection a separate explicit host mode. | One approved tool succeeds; revoke or session close denies future requests. Verify cleanup, bounded output and split-value concealment. Unsupported isolation stays disabled. |
| W1 | P · G1,L2 | Specify first write, e.g. `github.issue.create`: exact repository, approved payload snapshot, human preview, idempotency and reconciliation rules. | No write enabled until payload changes invalidate approval and ambiguous results can be reconciled. |
| W2 | A · W1,T1 | V/b `agent-operations.ts` and fixtures; H then binds the named C handler and H3 preview. | One approved fixture write at most; edited payload, another repo and repeat dispatch refused. Timeout yields visible uncertainty, not automatic resubmission. |
| G2 | R · each expansion | Repeat package and affected-host gates per vertical slice; serialize shared archive updates. P signs off each capability independently. | Capability matrix names host, operation, tested version, evidence, backout and remaining limitations. |

**Scheduling:** H2 and H3 can overlap after H1 freezes its port. After G1, decisions can overlap; serialize B's L1 → O2 → O4, A's shared registry edits and H's consumer changes. Prioritize hosted lifecycle, then standalone, then additional transports. Keep W2 disabled until W1 passes. Every new provider must name a resource, policy, safe result, lifecycle and test fixture.

**Deferred beyond this backlog:** full password-manager UI, enterprise OIDC federation, automatic provider-specific key issuance/rotation/revocation, general-purpose shell isolation, unbounded session access and universal provider coverage. A host's existing login supplies identity; OAuth token refresh does not establish agent identity. No claim of universal leak prevention, tamper-proof audit, exactly-once upstream execution or atomic rotation on nontransactional stores.

## 7. Verification and release rubric

Run checks during implementation, not as part of creating this plan. Use synthetic fixtures and deterministic clocks/barriers. Keep a short evidence ledger per ID: source revision, artifact digest, command, pass/fail count, relevant test names, environment and unresolved gates.

**Existing V checks**, from a clean checkout with the intended lockfile:

```sh
bun install --frozen-lockfile --ignore-scripts
bun run typecheck
bun run test
bun run build
git diff --check
```

Targeted loops: `bun run --cwd packages/vault test`, `bun run --cwd packages/credential-catalog test`, `bun run --cwd packages/credential-broker test`. Root checks cover all three. Inspect untracked deliverables separately. `bun run verify` compares two historical upstream archives; preserve that provenance check on its matching baseline. It is expected to differ on evolved source. R2 must add independent new-artifact parity and clean-install evidence, not silently reset the old hashes.

**Existing C checks**, after reconciling scripts with the selected branch and installing the candidate archives:

```sh
bun run typecheck
bun test tests/credential-broker.test.ts tests/settings-credential-audit.test.ts tests/vault-records.test.ts
bun test runtime/opencode/secret-request/
bun run test:workers
bun run check:tenancy-boundaries
bun run test
git diff --check
```

Run the consumer's required CI on the integrated revision. Targeted checks are for iteration; avoid rerunning unchanged suites unless integration changes the tested state.

| Proposed proof | Required observations | Blocks |
|---|---|---|
| Happy path and setup | Missing → trusted setup → connected but unapproved → approved → one successful inspect → consumed. PAT and App; negative provider result is not success. | K1 |
| Binding and discovery | Change tenant, agent, user, session, resource, operation, policy or revision individually. Check list, status, decision, use and history. No unauthorized provider call. | K2,K4 |
| Concurrency and time | Race approvals, use vs revoke, two consumers, replacement during read, expiry exactly at deadline and restart after admission. Test both transaction orderings. | K2,K3 |
| Storage and provider failures | Refuse before dispatch on failed admission. Simulate crash or completion failure after dispatch; show unresolved record, no replay. Check response after late revocation. | K3 |
| Disclosure | Synthetic markers in raw and encoded fixture responses, error paths and split streams. Inspect serialized UI/tool output, receipt rows, logs and telemetry. Verify no competing access path for pilot identity. | K4 |
| Compatibility | Clean packed install, type imports, old v2 fixture, v3 reads, logical replacement vs re-encryption, real transactional host fixture, disable and restart. | K5 |

**Manual staging gate:** authorized test tenant, disposable repository and test identity only. An owner and a second unauthorized user walk the same request. Confirm displayed scope, deny, allow once, revoke, restart, receipt history and disablement. Compare provider-side observations with admissions. Mark simulated vs live checks separately; no production rollout from mock evidence. For writes or new providers repeat the corresponding live gate independently.

## 8. Rollout, risks and backout

1. **Artifacts first.** Capture current consumer pins and hashes. Prepare additive storage and a compatible reader release before v3 writes. Current local Vault writes v3; do not install it into mixed-reader production until all readers can read v3 or a separately tested staged writer gate exists.
2. **Default off.** Enable one named read for one test tenant behind host configuration. Verify no broader fallback. Track counts of admitted, denied, expired, uncertain, pending age and receipt failures without sensitive labels.
3. **Stop conditions.** Any unauthorized dispatch, duplicate debit/dispatch, credential disclosure, missing admission or incompatible reader stops expansion. Fail closed for affected capabilities. Surface unresolved attempts to the owner before resuming.
4. **Backout.** Disable new requests and admissions, revoke outstanding leases, invalidate token caches, preserve receipts and reconcile in-flight attempts. Disable adapters before removing routes. Never restore consumed leases from old snapshots or replay upstream actions to repair history.
5. **Data compatibility.** Roll back code only to a build that reads all stored versions and honors revocations. Keep old key material available until migration is verified. Do not restore v2-only readers over v3 data. If a provider replaced a refresh token, retain the newest committed revision or require reconnection; restoring obsolete tokens is not recovery.

## 9. Deliverables and execution gate

- **Plan delivered:** this file. No implementation, external tickets, consumer mutations, publishing or deployment authorized by the planning request.
- **First execution batch:** D0, then A1/B1/R1 in parallel. Review the synthetic end-to-end slice at I1. Next deliver R2 artifacts and compatibility evidence. C changes require explicit consumer scope; using C as reference alone does not grant it.
- **Hosted candidate:** H1–Q1 with conformance tests, owner walkthrough, operator instructions and rollback evidence. G1 records whether staging and release conditions are met. Publishing, live provider use, migrations and production enablement are separate operator actions.
- **Subsequent releases:** G2 per capability. Maintain this plan's IDs and record evidence beside each gate. Report what is running separately from what has been built.

---

## 10. Execution record — D0 through R2 (synthetic pilot)

**Execution note.** No `functions.subagent` tool was exposed in this runtime, so the standing EM delivered D0–R2 directly under the plan defaults, preserving the plan's IDs, owners, order and gates. No C edits, commits, pushes, publishing, deployment, live providers or production data. C reference remains `316815b` clean; V is `5c1a53c` plus the working tree.

### D0 — decisions and H1 gates

Traced C `src/agent-github-broker.ts`, `agent-github.ts`, `vault.ts`, `settings-credential-audit.ts`, `browser-work-scope.ts`, `auth-session.ts`, `workspace-permissions.ts`, `settings-do.ts`, `settings-credentials.ts`, `agent-access-grant.ts`, `agent-tool-route.ts`, `conversation/agent-tools.ts`, `runtime/opencode/agent-capabilities/{server,credential-use-spec}.ts`, `web/settings/github-{panel.tsx,access.ts}`.

- **Identities / route inventory:** browser settings routes use `AuthActor kind:"session"` from `authenticateRequest`; workspace selection and `github.*` permissions are in `browser-work-scope.ts`/`workspace-permissions.ts` (only role `owner` has `github.read/inspect/manage/disconnect`). Agent tool ingress is `use_credential` in `runtime/opencode/agent-capabilities/server.ts` → `/api/agent/credential-use` with the conversation control token (`agent-tool-route.ts`, `conversation/agent-tools.ts`) → Settings `POST https://settings/credentials/use` (`settings-credentials.ts`). That ingress carries no delegating user/session identity today. GitHub connection routes: `/api/agent/connections/github` (+ `/start`, `/code`, callback) and DO URLs `https://settings/github/connection` / `code-connection`. UI files: `web/settings/github-panel.tsx`, `web/settings/github-access.ts`. Competing paths: `agent-github-code-broker.ts` (code verify), `settings-credentials.ts` (provider broker), `readNamedSecret`, `vault-access.ts`.
- **Approver:** owner role is the only GitHub-permission holder; no Allow once/Deny screen or decision handler exists yet.
- **Handler:** C `inspectGrant` accepts PAT or App `githubAppSelected`; `inspect` creates a `createCredentialOperation` request with `actorId: authority.userID`, `operation: github.repository.inspect`, `credentialRef: connection.github`, connection resource and metadata `revision`. Keep user, delegated agent and session distinct.
- **Store / revision / transaction locality:** authoritative connection metadata `github:metadata` and ciphertext live in the `github-connection:` DO with `ctx.storage.transaction` and expected-revision commit; Settings credentials/token cache live in the per-agent `tenant:<tenant>:agent:<agent>` DO with a serialized route queue. Ordinary provider credentials and `connection.github` are therefore in different DO storage today. Host must consolidate or document consistency before H1.
- **Retention / access / dedupe decisions:** pending ≤ 5 min, single-use lease ≤ 5 min capped by earliest authority/credential expiry; receipts/attempts retained 30 days; operation-ID dedupe retained for the same 30-day replay window; unresolved admitted attempts remain visible until owner reconciliation and are never silently pruned/refunded; no response bodies stored; agent sees limited own status, owner sees history by default; best-effort C audit (newest 200) is diagnostic only, not the durable ledger.
- **Unresolved H1 gates (block hosted work):** (1) verified agent + delegating user/session binding into agent tool ingress; (2) one authoritative transactional store for connection metadata, logical revision, credential and delegation ledger; (3) owner Allow once/Deny handler/UI binding displayed revision; (4) durable receipt/ledger storage with restart, scoped history and retained unresolved attempts; (5) restrict competing raw/named/code routes for pilot principal; (6) document external membership check consistency window before admission (fail closed); (7) reconcile C delivery branch and deployable target.
- **Synthetic pilot proceed:** these are recorded as H1 gates, not assumed; V library proof uses synthetic host/store/data only.

### Owners, implementation decisions and evidence by ID

| ID | Outcome and evidence |
|---|---|
| A1 | `packages/credential-broker/src/references.ts` + `references.test.ts`: single `vault://connection/github` alias; public descriptor reuses `createCredentialManifest` and exposes no internal key/host/values; verified-workspace resolution; missing/near-match/foreign tests pass. |
| A2 | `packages/credential-broker/src/agent-operations.ts` + `agent-operations.test.ts`: exact 3-field input, canonical `owner/repo`, safe reason set, strict `ok:true` projection, classify + trusted handler executor matching C `inspectGrant`; rejection before read and false-outcome tests pass. |
| B1 | `packages/vault/src/delegation.ts` + `delegation.test.ts`: immutable binding, injected clock/ids, pending/approved/denied/cancelled/expired requests, active/consumed/revoked/expired leases, admitted/succeeded/refused/uncertain attempts; boundary, race, wrong-approver, stale, release, no-refund tests pass. |
| B2 | `packages/vault/src/delegation-store.ts` + `delegation-store.test.ts`: minimal transaction port + serialized clone-on-write memory fixture with snapshot/reopen; one-winner concurrency, failed-transaction rollback, replay dedupe, interrupted-completion visibility tests pass. |
| R1 | `README.md`, `packages/credential-broker/README.md`, `verify.sh` inspected/unchanged: baseline manifest separates pinned archives, working source and new broker; inventory, exports, packaging conventions, v2/v3 reader matrix and rollback warning recorded. |
| I1 | `packages/vault/src/credential-operation.ts` + tests: backward-compatible `admission` hook (`admit` can return replay status; `complete`) and `classify`; two pure checks preserved, admission after read/final check before handler, no debit in authorize, uncertain on handler/completion failure without retry; existing and new trace tests pass. |
| Synthetic host | `packages/credential-broker/src/pilot-host.test.ts`: approved single use, deny, revoke, pending/lease expiry, binding mutation matrix, concurrency, duplicate replay, failed admission before dispatch, unresolved completion across reopen, provider refusal, missing credential, re-encryption keeps logical revision; disclosure marker checks pass. |
| R2 | Exports added to vault `core.ts`/`index.ts` and broker `index.ts`; type fixtures extended; versions bumped to vault 0.10.0, catalog 0.5.0, broker 0.1.0 (pinned 0.9.0/0.4.0 never reused); `scripts/release-fixture.ts` packs uniquely versioned tarballs with deterministic `bun pm pack --ignore-scripts` in isolated staging, resolves `workspace:*`, runs clean temp consumer install/smoke/typecheck and records SHA-256 in `.release/manifest.json` and `RELEASE.md`. Two consecutive `release:fixture` runs produced identical hashes: vault `2780d3a1854e247e0c6f53771fac738c031e7460f2d8fe809f90b886d641d850`, catalog `0a412fc0e00cc8bc6c88a77814ea00e1a9fcf82f2df90129f4fb31393a6c191a`, broker `9afc3ccebab61b9c1901e722f7fc440b057c0d850c9bc3d424f0c0bf95836100`. |

**Checks (final working tree):** `bun run typecheck` pass; `bun run test` 183 vault / 52 catalog / 42 broker, all pass; `bun run build` pass; `bun run release:fixture` repeated twice with byte-identical archive hashes (hashes in `RELEASE.md`); `git diff --check` pass. Historical `bun run verify` not run; archive parity intentionally diverges.

**Residual gates:** H1–Q1 hosted work as listed above; vault root entry requires optional `drizzle-orm` peer at import (consumer smoke supplies 0.45.2; `./core` stays driver-free); no hosted/live-provider/migration/staging evidence yet.
