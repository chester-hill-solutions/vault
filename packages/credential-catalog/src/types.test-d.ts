import type { inspectGitHubRepository, CredentialFields, ProviderCredentialDescriptor } from "./index.js";
import {
  createOAuth2TokenProvider,
  providerCredentialCatalog,
  requestOAuth2AccessToken,
  TRUSTED_OAUTH2_TOKEN_HOSTS,
  type OAuth2TokenProvider,
  type OAuth2TokenResult,
} from "./index.js";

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

const google = providerCredentialCatalog.googleSearchConsole;
const _token: Promise<OAuth2TokenResult> = requestOAuth2AccessToken(
  google,
  { clientId: "id", clientSecret: "secret", refreshToken: "refresh" },
  { timeoutMs: 5_000 },
);
void _token;
const _provider: OAuth2TokenProvider = createOAuth2TokenProvider(
  google,
  { clientId: "id", clientSecret: "secret", refreshToken: "refresh" },
  { refreshMarginMs: 60_000 },
);
const _providerToken: Promise<OAuth2TokenResult> = _provider.getAccessToken();
const _invalidate: void = _provider.invalidate();
void _providerToken;
void _invalidate;
const _trustedHost: string | undefined = TRUSTED_OAUTH2_TOKEN_HOSTS["google-search-console"];
void _trustedHost;
declare const tokenResult: OAuth2TokenResult;
if (tokenResult.ok) {
  const _accessToken: string = tokenResult.accessToken;
  const _expiresAt: number | null = tokenResult.expiresAt;
  void _accessToken;
  void _expiresAt;
}
