# Vault

- [Vault](packages/vault/src) — workspace credential storage, operation policy, durable delegation admission, audit events, redaction and storage adapters. Start with [the core exports](packages/vault/src/core.ts), [delegation](packages/vault/src/delegation.ts) and [operation tests](packages/vault/src/credential-operation.test.ts).
- [Credential catalog](packages/credential-catalog/src) — provider descriptors, validation, OAuth2 token exchange and verification fixtures.
- [Credential broker](packages/credential-broker/src) — host-neutral provider credential broker, host-registered references, pilot inspect operation and the synthetic-host integration tests. See its [README](packages/credential-broker/README.md).

## Transactional approvals

Vault 0.11.0 adds `createKeyValueDelegationStore` to the root and `/core`.
Use one verified workspace/agent scope per adapter and an atomic transaction
backend. Provide `recheckCurrent` to read connection and policy revisions
inside approval and admission. Both that snapshot and the caller identity
must match; the earliest expiry wins. Keep scopes bounded: each operation
loads the scope's records. The host owns retention and must preserve unresolved
attempts and the full deduplication window. See the [SQLite tests](packages/vault/src/delegation-key-value-store.test.ts).

## Baseline manifest (R1)

The repository holds three distinct layers. They are not the same bytes and must not share versions.

| Layer | Packages | Identity / provenance | State |
|---|---|---|---|
| Original pinned archives | vault 0.9.0, credential-catalog 0.4.0 | Aboiteau `75d2f81` vendor archives at the original source revision | Historical parity baseline only; [the PostgreSQL test fixture](packages/vault/test/database.ts) substitutes public PGlite and Drizzle for production builds. |
| Working source tree | vault, credential-catalog | [CHS #346](https://github.com/chester-hill-solutions/chester-hill-solutions/pull/346) with reader-first compatibility | Diverges intentionally: v3 bound ciphertext, CAS rotation, intake/redaction/OAuth fixes, delegation records, durable admission hooks and safe agent operations. |
| New broker package | credential-broker 0.1.2 | Local workspace package for hosted and standalone consumers | Depends on the working vault and credential-catalog packages. |

Historical archive identities:

- `chester-hill-solutions-credential-catalog-0.4.0.tgz` — `4d5be97909c7f9a876da12e0aaddb7ee2f2fa7878564e3bf5220df8db14a7962`
- `chester-hill-solutions-vault-0.9.0.tgz` — `17c45e1e27990a3086299e040b48075296400cc2f8a97b444ed638419842e928`

[Release evidence](RELEASE.md) distinguishes historical packages from current
artifacts. Reproduce the packed consumer with `bun run release:fixture`.
Use `bun run verify` for the pinned Aboiteau build comparison.

### Working exports and packaging conventions

- All packages are `private: true`, ESM (`type: module`), built with `tsc` into `dist/`, with declarations.
- Vault entries: `.`, `./core` (driver-free subset used by hosts and the broker), `./request`.
- Credential catalog entry: `.`.
- Credential broker entry: `.`; its packed manifest resolves internal dependencies to exact local versions rather than `workspace:*`.
- Tests run through Bun from source; type fixtures use `tsconfig.types-test.json`.

### Ciphertext reader matrix

| Reader | Writes | Reads v2 (legacy, unbound) | Reads v3 (AES-GCM bound to workspace + key) |
|---|---|---|---|
| Pinned archives (vault 0.9.0) | v2 | yes | **no** — fails format check |
| Vault 0.11.0 default | v3 | yes; `reencryptSecret` upgrades v2 to v3 | yes |
| Vault 0.11.0 reader-first | v2 for new/v2 rows; v3 stays bound | yes; key rotation preserves format | yes |

Use `new Vault(store, keyring, "reader-first")` only for a staged rollout.
Conditional creation and replacement are required (memory or serialized KV;
use `createKeyValueVaultStore(storage)` with a transaction method, or
`createKeyValueVaultStore(txn, undefined, "serialized")` only inside an
existing transaction or exclusive writer). Ordinary reads never rewrite
data. The standalone `encryptForWrite` helper requires the prior ciphertext
or `null` for absence; the caller must atomically guard the observed state.
The default constructor, `createVault` and `encrypt` retain v3 writes.

Rollback warning: once the working writer has written v3 rows, do **not** roll back to a v2-only reader over that data. Roll back only to a build that reads v3 and honors revocations; keep key material available until migration is verified. A v2 snapshot restore loses v3 rows written after it. Re-encryption rotation does not change the logical credential revision; replacement/disconnect does.

## Build, test and release

Use Bun 1.4.4, Node.js 26 and a POSIX shell with Bash, curl, shasum, tar and diff. From a clean checkout:

```sh
bun install --frozen-lockfile --ignore-scripts
bun run typecheck
bun run test
bun run build
bun run release:fixture   # packed artifacts + clean consumer + hashes
```

For a fully offline pack smoke after caching public dependencies, set
`VENDORED` to the absolute Aboiteau `tools/vendor` directory. The fixture
checks encoding and telemetry against the build lock before installing them
as local overrides; it never falls back to a download in that mode.
No CHS account, provider credential or live provider call is needed for any of these checks.
