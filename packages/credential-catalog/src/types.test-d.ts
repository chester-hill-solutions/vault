import type { inspectGitHubRepository, CredentialFields, ProviderCredentialDescriptor } from "./index.js";

const validProbe: ProviderCredentialDescriptor["verify"]["method"] = "GET";
void validProbe;

// @ts-expect-error Credential probes must never write.
const invalidProbe: ProviderCredentialDescriptor["verify"]["method"] = "POST";
void invalidProbe;

const knownField: CredentialFields<"github"> = "token";
void knownField;

const knownUnion: CredentialFields<"cloudflare"> = "accountId";
void knownUnion;

// @ts-expect-error GitHub declares no apiKey field.
const unknownField: CredentialFields<"github"> = "apiKey";
void unknownField;

type Inspect = typeof inspectGitHubRepository;
declare const inspect: Inspect;
// @ts-expect-error Hosts cannot configure an authenticated URL or method.
void inspect("token", "org/repo", { method: "POST", url: "https://example.invalid" });
type Inspection = Awaited<ReturnType<Inspect>>;
declare const inspection: Inspection;
if (inspection.ok) {
  const hint: boolean | undefined = inspection.push;
  void hint;
  // @ts-expect-error Raw provider responses stay private.
  void inspection.body;
} else {
  // @ts-expect-error A failed read never conveys access.
  void inspection.accessible;
}
