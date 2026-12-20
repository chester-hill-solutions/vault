# @chester-hill-solutions/credential-broker

Host-neutral, agent-facing credential broker and delegated-operation building blocks.

- `broker.ts` — `useCredential`, `credentialUseResponse`, `createCredentialBroker`:
  fixed provider host, method/path allowlist, Accept/Content-Type-only headers,
  request/response size caps and bounded timeouts, redirect refusal, audit fields
  without query/body/value, OAuth2 token exchange and caching, and response
  concealment via `createSecretConcealer`.
- `operations.ts` — transport policy table (`CREDENTIAL_OPERATIONS`,
  `credentialOperations`). These are transport limits, not delegated approval.
- `references.ts` — the single pilot alias `vault://connection/github` mapped
  inside a verified workspace to the internal `connection.github` key. Public
  descriptors reuse `createCredentialManifest` metadata and contain no keys,
  values, hosts or internal refs.
- `agent-operations.ts` — `github.repository.inspect`: exact input validation,
  canonical `owner/repo` resource, trusted handler contract matching C
  `inspectGrant`, and closed safe projection (`accessible` only; strict
  `ok: true` is required). Negative provider outcomes are `refused` attempts,
  never accessible receipts.

Delegated use requires the vault package's pure delegation state machine and
transactional ledger (`createDelegationLedger`) wired through the operation's
admission hook. The synthetic host proof lives in
[`src/pilot-host.test.ts`](src/pilot-host.test.ts); it covers approval, denial,
revoke, expiry, concurrency, replay, failed admission, unresolved attempts after
reopen, binding mutations and disclosure checks using synthetic data only.

## Build and test

```sh
bun run --cwd packages/credential-broker typecheck
bun run --cwd packages/credential-broker test
bun run --cwd packages/credential-broker build
```

Hosted bindings (H1) are not assumed here: identity/session source, owner
approval UI, transactional host storage and durable receipts must be mapped
against the consumer before hosted sign-off. This package is private and is
packed only as a uniquely versioned local artifact for integration evidence.
