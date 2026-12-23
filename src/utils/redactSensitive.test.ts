import { describe, expect, it } from "vitest";
import { DEFAULT_REDACTED_FIELDS, redactSensitive } from "./redactSensitive.js";

const redact = <T>(data: T) => redactSensitive(data, DEFAULT_REDACTED_FIELDS);

// toStrictEqual, so that a key left behind with an undefined value would fail.
const plain = <T>(data: T) => JSON.parse(JSON.stringify(data));

describe("redactSensitive", () => {
  it("removes exact default field names", () => {
    const result = redact({ password: "hunter2", env: "KEY=value", apiKey: "sk-123" });
    expect(Object.keys(result)).toStrictEqual([]);
  });

  it("removes provider-prefixed secret fields (issue #65)", () => {
    const result = redact({
      githubPrivateKey: "-----BEGIN RSA PRIVATE KEY-----",
      githubClientSecret: "ghs_abc",
      githubWebhookSecret: "whsec_abc",
      gitlabAccessToken: "glpat-abc",
      awsSecretAccessKey: "aws-abc",
    });
    expect(Object.keys(result)).toStrictEqual([]);
  });

  it("matches case-insensitively", () => {
    const result = redact({ PASSWORD: "x", GithubPrivateKey: "y" });
    expect(Object.keys(result)).toStrictEqual([]);
  });

  it("removes sensitive fields even when null or undefined", () => {
    const result = redact({ password: null, token: undefined });
    expect(Object.keys(result)).toStrictEqual([]);
  });

  it("removes S3 and encryption keys from destination lists", () => {
    const result = redact([
      {
        name: "s3",
        accessKey: "a",
        secretAccessKey: "b",
        encryptionEnabled: true,
        encryptionKey: "plaintext-key",
      },
    ]);
    expect(plain(result)).toStrictEqual([{ name: "s3", encryptionEnabled: true }]);
  });

  it("keeps the includeEncryptionKey backup setting readable", () => {
    const data = { includeEncryptionKey: true };
    expect(redact(data)).toEqual(data);
  });

  it("removes inside nested objects and arrays", () => {
    const result = redact({
      apps: [{ name: "web", env: "SECRET=1" }, { config: { registryPassword: "p" } }],
    });
    expect(plain(result)).toStrictEqual({ apps: [{ name: "web" }, { config: {} }] });
  });

  it("leaves non-sensitive fields untouched", () => {
    const data = { appName: "web", domain: "example.com", port: 3000, https: true };
    expect(redact(data)).toEqual(data);
  });

  it("returns data unchanged when the field list is empty", () => {
    const data = { password: "visible" };
    expect(redactSensitive(data, [])).toBe(data);
  });

  it("supports custom field lists via suffix match", () => {
    const result = redactSensitive({ myCustomField: "x", other: "y" }, ["customField"]);
    expect(plain(result)).toStrictEqual({ other: "y" });
  });

  it("does not hang on circular structures", () => {
    const data: Record<string, unknown> = { name: "a" };
    data.self = data;
    expect(() => redact(data)).not.toThrow();
  });

  it("drops prototype-pollution keys", () => {
    const data = JSON.parse('{"__proto__": {"polluted": true}, "name": "safe"}');
    const result = redact(data) as Record<string, unknown>;
    expect(Object.keys(result)).toEqual(["name"]);
  });

  // Known, accepted collateral of suffix matching: flag-style keys that end in a
  // sensitive word (e.g. isSecret) are also removed. Erring toward removal is
  // intentional for security-sensitive output.
  it("removes flag-like keys ending in a sensitive suffix", () => {
    const result = redact({ isSecret: true });
    expect(Object.keys(result)).toStrictEqual([]);
  });
});
