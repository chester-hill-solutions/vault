# Vault

- [Vault](packages/vault/src) — workspace credential storage, operation policy, durable delegation admission, audit events, redaction and storage adapters. Start with [the core exports](packages/vault/src/core.ts), [delegation](packages/vault/src/delegation.ts) and [operation tests](packages/vault/src/credential-operation.test.ts).
- [Credential catalog](packages/credential-catalog/src) — provider descriptors, validation, OAuth2 token exchange and verification fixtures.
- [Credential broker](packages/credential-broker/src) — host-neutral provider credential broker, host-registered references, pilot inspect operation and the synthetic-host integration tests. See its [README](packages/credential-broker/README.md).

## Baseline manifest (R1)

The repository holds three distinct layers. They are not the same bytes and must not share versions.

| Layer | Packages | Identity / provenance | State |
|---|---|---|---|
| Original pinned archives | vault 0.9.0, credential-catalog 0.4.0 | Aboiteau `75d2f81` vendor archives pinned in [verify.sh](verify.sh) | Historical parity baseline only; [the PostgreSQL test fixture](packages/vault/test/database.ts) substitutes public PGlite and Drizzle for production builds. |
| Working source tree | vault, credential-catalog | `5c1a53c` plus the uncommitted hardening and delegated-use work | Diverges intentionally: v3 bound ciphertext, CAS rotation, intake/redaction/OAuth fixes, delegation records, durable admission hooks and safe agent operations. |
| New broker package | credential-broker 0.1.0 | No upstream archive; local workspace package built from this tree | Depends on the working vault and credential-catalog packages. |

Original archive pins are preserved in `verify.sh`:

- `chester-hill-solutions-credential-catalog-0.4.0.tgz` — `4d5be97909c7f9a876da12e0aaddb7ee2f2fa7878564e3bf5220df8db14a7962`
- `chester-hill-solutions-vault-0.9.0.tgz` — `17c45e1e27990a3086299e040b48075296400cc2f8a97b444ed638419842e928`

`bun run verify` still downloads those two archives and compares `dist/`. It is expected to differ on the evolved working tree and is intentionally left unchanged; new local artifact parity and clean-install evidence come from `bun run release:fixture` and [RELEASE.md](RELEASE.md) (R2). Old pinned versions are never reused for new bytes.

### Working tree inventory (R1)

- Vault working source: `encryption.ts`, `vault.ts`, `key-value-store.ts`, `d1-store.ts`, `postgres-store.ts`, `redact.ts`, `request.ts`, `credential-operation.ts`, `delegation.ts` (new), `delegation-store.ts` (new), `core.ts`, `index.ts`, their tests and `types.test-d.ts`.
- Credential catalog working source: `oauth.ts` (new), `verify.ts`, `index.ts`, tests and `types.test-d.ts`.
- New broker package: `packages/credential-broker/src/{broker,operations,references,agent-operations}.ts`, tests, `types.test-d.ts`, `README.md`, manifests and tsconfigs.
- Root and release: `package.json`, `bun.lock`, `README.md`, `PLAN.md`, `RELEASE.md`, `scripts/release-fixture.ts`, `.gitignore`. `verify.sh` is preserved unchanged.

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
| Working source (vault 0.10.0 candidate) | v3 | yes; `reencryptSecret` upgrades v2 to v3 | yes |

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

`bun run verify` retains the historical upstream archive comparison documented above.
No CHS account, provider credential or live provider call is needed for any of these checks.
