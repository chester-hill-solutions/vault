import type { ProviderCredentialDescriptor } from "./types.js";

export const providerCredentialCatalog = {
  resend: {
    id: "resend",
    displayName: "Resend",
    auth: { type: "bearer", field: "apiKey" },
    fields: [
      {
        key: "apiKey",
        label: "Resend API key",
        secret: true,
        placeholder: "re_…",
        required: true,
        kind: "string",
      },
    ],
    instructions: {
      title: "Create a Resend API key",
      steps: [
        "Create an API key with Full access; the domains verification endpoint needs access to account resources.",
        "Copy the key when Resend shows it, then store it securely.",
      ],
      docsUrl: "https://resend.com/docs/api-reference/domains/list-domains",
      createUrl: "https://resend.com/api-keys",
    },
    scopes: ["Full access is required for GET /domains; sending-only keys cannot use this verification probe."],
    revokeUrl: "https://resend.com/api-keys",
    verify: {
      method: "GET",
      host: "api.resend.com",
      path: "/domains",
    },
  },
  cloudflare: {
    id: "cloudflare",
    displayName: "Cloudflare",
    auth: { type: "header", field: "apiToken", header: "Authorization: Bearer" },
    fields: [
      {
        key: "apiToken",
        label: "Cloudflare API token",
        secret: true,
        placeholder: "cfut_…",
        required: true,
        kind: "string",
      },
      {
        key: "accountId",
        label: "Cloudflare account ID",
        secret: false,
        required: true,
        kind: "string",
      },
    ],
    instructions: {
      title: "Create a Cloudflare API token",
      steps: [
        "Create a token with only the permissions needed by the connected Cloudflare integration.",
        "Copy the token when Cloudflare shows it and enter the account ID used by that integration.",
      ],
      docsUrl: "https://developers.cloudflare.com/api/resources/user/subresources/tokens/methods/verify/",
      createUrl: "https://dash.cloudflare.com/profile/api-tokens",
    },
    revokeUrl: "https://dash.cloudflare.com/profile/api-tokens",
    verify: {
      method: "GET",
      host: "api.cloudflare.com",
      path: "/client/v4/user/tokens/verify",
    },
  },
  github: {
    id: "github",
    displayName: "GitHub",
    auth: { type: "bearer", field: "token" },
    fields: [
      {
        key: "token",
        label: "GitHub fine-grained personal access token",
        secret: true,
        placeholder: "github_pat_…",
        required: true,
        kind: "string",
      },
    ],
    instructions: {
      title: "Create a GitHub fine-grained personal access token",
      steps: [
        "Create a fine-grained token for the resource owner and choose the shortest practical expiration.",
        "Grant only the permissions needed by the integration; this identity verification probe needs no fine-grained token permissions.",
        "Copy the token when GitHub shows it, then store it securely.",
      ],
      docsUrl: "https://docs.github.com/en/rest/users/users#get-the-authenticated-user",
      createUrl: "https://github.com/settings/personal-access-tokens/new",
    },
    scopes: [
      "Fine-grained tokens need no permissions for GET /user. Classic tokens need read:user to include private profile fields.",
    ],
    revokeUrl: "https://github.com/settings/personal-access-tokens",
    verify: {
      method: "GET",
      host: "api.github.com",
      path: "/user",
      accountLabel(body) {
        if (typeof body !== "object" || body === null || !("login" in body)) return null;
        const login = body.login;
        return typeof login === "string" && login.trim() !== "" ? login : null;
      },
    },
  },
  googleSearchConsole: {
    id: "google-search-console",
    displayName: "Google Search Console",
    auth: {
      type: "oauth2",
      clientIdField: "clientId",
      clientSecretField: "clientSecret",
      refreshTokenField: "refreshToken",
      tokenHost: "oauth2.googleapis.com",
      tokenPath: "/token",
    },
    fields: [
      {
        key: "clientId",
        label: "Google OAuth client ID",
        secret: false,
        placeholder: "…apps.googleusercontent.com",
        required: true,
        kind: "string",
      },
      {
        key: "clientSecret",
        label: "Google OAuth client secret",
        secret: true,
        placeholder: "GOCSPX-…",
        required: true,
        kind: "string",
      },
      {
        key: "refreshToken",
        label: "Refresh token",
        secret: true,
        placeholder: "1//…",
        required: true,
        kind: "string",
      },
    ],
    instructions: {
      title: "Authorize Search Console",
      steps: [
        "Create a Desktop OAuth client in Google Cloud and enable the Search Console API.",
        "Run the repository's gsc-auth script once with the client ID and secret; it prints a refresh token.",
        "Store the refresh token, then add the Google account to each Search Console property as a user.",
      ],
      docsUrl: "https://developers.google.com/webmaster-tools/v1/searchanalytics/query",
      createUrl: "https://console.cloud.google.com/apis/credentials",
    },
    scopes: ["https://www.googleapis.com/auth/webmasters.readonly"],
    revokeUrl: "https://myaccount.google.com/permissions",
    verify: {
      method: "GET",
      host: "www.googleapis.com",
      path: "/webmasters/v3/sites",
      accountLabel(body) {
        if (typeof body !== "object" || body === null || !("siteEntry" in body)) return null;
        const sites = body.siteEntry;
        if (!Array.isArray(sites)) return null;
        return `${sites.length} ${sites.length === 1 ? "property" : "properties"}`;
      },
    },
  },
} as const satisfies Record<string, ProviderCredentialDescriptor>;

export type ProviderCredentialId = keyof typeof providerCredentialCatalog;

/** Literal credential field keys declared for one provider. */
export type CredentialFields<Id extends ProviderCredentialId> =
  (typeof providerCredentialCatalog)[Id]["fields"][number]["key"];
