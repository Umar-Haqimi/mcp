export const DEFAULT_REDACTED_FIELDS = [
  "env",
  "buildArgs",
  "composeFile",
  "dockerCompose",
  "environment",
  "buildSecrets",
  "previewBuildSecrets",
  "password",
  "currentPassword",
  "appPassword",
  "databasePassword",
  "databaseRootPassword",
  "redisPassword",
  "mariadbPassword",
  "mongoPassword",
  "mysqlPassword",
  "postgresPassword",
  "registryPassword",
  "token",
  "accessToken",
  "appToken",
  "apiToken",
  "botToken",
  "refreshToken",
  "secret",
  "clientSecret",
  "apiKey",
  "secretAccessKey",
  "accessKey",
  "encryptionKey",
  "licenseKey",
  "userKey",
  "privateKey",
  "privateKeyPass",
  "encPrivateKey",
  "encPrivateKeyPass",
  "sshKey",
  "sshPrivateKey",
  "customGitSSHKey",
  "dockerAuth",
];

// Settings whose names end in a sensitive suffix but never hold a secret.
// Redacting them would break read-then-update flows such as backup-update.
const NON_SECRET_FIELDS = new Set(["includeencryptionkey"]);

const REDACTED_PLACEHOLDER = "[REDACTED]";

// With `omit`, sensitive keys are left out of the result instead of being
// replaced by the placeholder.
export function redactSensitive<T>(data: T, fields: string[], { omit = false } = {}): T {
  if (fields.length === 0) return data;
  const suffixes = fields.map((f) => f.toLowerCase());
  return walk(data, suffixes, omit, new WeakSet()) as T;
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  if (value === null || typeof value !== "object") return false;
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function walk(value: unknown, suffixes: string[], omit: boolean, seen: WeakSet<object>): unknown {
  if (Array.isArray(value)) {
    if (seen.has(value)) return value;
    seen.add(value);
    return value.map((item) => walk(item, suffixes, omit, seen));
  }
  if (isPlainObject(value)) {
    if (seen.has(value)) return value;
    seen.add(value);
    const out: Record<string, unknown> = Object.create(null);
    for (const [key, val] of Object.entries(value)) {
      if (key === "__proto__" || key === "constructor" || key === "prototype") continue;
      const loweredKey = key.toLowerCase();
      if (
        !NON_SECRET_FIELDS.has(loweredKey) &&
        suffixes.some((suffix) => loweredKey.endsWith(suffix))
      ) {
        if (omit) continue;
        out[key] = val === null || val === undefined ? val : REDACTED_PLACEHOLDER;
      } else {
        out[key] = walk(val, suffixes, omit, seen);
      }
    }
    return out;
  }
  return value;
}
