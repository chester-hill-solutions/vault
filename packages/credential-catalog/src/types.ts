export type AuthStyle =
  | { type: "bearer"; field: string }
  | { type: "header"; field: string; header: string }
  | { type: "basic"; userField: string; passField: string }
  | {
      type: "oauth2";
      clientIdField: string;
      clientSecretField: string;
      refreshTokenField: string;
      tokenHost: string;
      tokenPath: string;
    };

export type CredentialFieldKind = "string" | "url" | "enum";

export interface CredentialField {
  key: string;
  label: string;
  secret: boolean;
  placeholder?: string;
  required?: boolean;
  kind?: CredentialFieldKind;
  minLength?: number;
  startsWith?: string;
  values?: readonly string[];
  docsUrl?: string;
}

export interface ProviderCredentialDescriptor {
  id: string;
  displayName: string;
  auth: AuthStyle;
  fields: readonly CredentialField[];
  instructions: {
    title: string;
    steps: readonly string[];
    docsUrl: string;
    createUrl: string;
  };
  scopes?: readonly string[];
  revokeUrl: string;
  verify: {
    method: "GET" | "HEAD";
    host: string;
    path: string;
    accountLabel?: (body: unknown) => string | null;
  };
}

export interface VerifyResult {
  ok: boolean;
  reason?:
    | "unauthorized"
    | "insufficient_scope"
    | "not_found"
    | "rate_limited"
    | "timeout"
    | "network"
    | "bad_response";
  accountLabel?: string;
}
