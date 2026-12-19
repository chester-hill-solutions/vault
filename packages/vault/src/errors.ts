export class VaultError extends Error {
  readonly code: string;

  constructor(message: string, code: string) {
    super(message);
    this.name = new.target.name;
    this.code = code;
  }
}

export class VaultKeyError extends VaultError {
  constructor(message: string, code = "VAULT_KEY") {
    super(message, code);
  }
}

export class VaultFormatError extends VaultKeyError {
  constructor(message: string) {
    super(message, "VAULT_FORMAT");
  }
}

export class VaultAccessError extends VaultError {
  constructor(message: string) {
    super(message, "VAULT_ACCESS");
  }
}

export class VaultNotFoundError extends VaultError {
  constructor(message: string) {
    super(message, "VAULT_NOT_FOUND");
  }
}
