export type SecretAction = "read" | "write" | "delete" | "rotate";

export interface SecretGrant {
  prefix: string;
  actions: SecretAction[];
}

export interface SecretPolicy {
  allows(key: string, action: SecretAction): boolean;
  describe(): Array<{ prefix: string; actions: SecretAction[] }>;
}

const SECRET_ACTIONS: readonly SecretAction[] = [
  "read",
  "write",
  "delete",
  "rotate",
];

function matchesPrefix(key: string, prefix: string): boolean {
  return key === prefix || key.startsWith(`${prefix}:`);
}

export function createSecretPolicy(
  grants: readonly SecretGrant[],
): SecretPolicy {
  if (!Array.isArray(grants)) {
    throw new TypeError("Secret grants must be an array.");
  }

  const captured = grants.map(({ prefix, actions }) => ({
    prefix,
    actions: [...actions],
  }));

  return {
    allows(key, action) {
      if (!SECRET_ACTIONS.includes(action)) return false;

      let winner: (typeof captured)[number] | undefined;
      for (const grant of captured) {
        if (
          matchesPrefix(key, grant.prefix) &&
          (winner === undefined || grant.prefix.length > winner.prefix.length)
        ) {
          winner = grant;
        }
      }

      return winner?.actions.includes(action) ?? false;
    },
    describe() {
      return captured.map(({ prefix, actions }) => ({
        prefix,
        actions: [...actions],
      }));
    },
  };
}
