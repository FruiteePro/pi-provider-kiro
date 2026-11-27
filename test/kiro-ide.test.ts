import { mkdirSync, rmSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { getKiroIdeCredentials } from "../src/kiro-ide.js";

// test/setup.ts points HOME at a per-file temporary directory.
const cacheDir = join(homedir(), ".aws", "sso", "cache");

afterEach(() => {
  rmSync(cacheDir, { recursive: true, force: true });
});

describe("getKiroIdeCredentials", () => {
  // Issue #180: the region lands in Kiro and OIDC hostnames.
  it("lower-cases and trims a mis-cased token region", () => {
    mkdirSync(cacheDir, { recursive: true });
    writeFileSync(
      join(cacheDir, "kiro-auth-token.json"),
      JSON.stringify({
        accessToken: "ide-access",
        refreshToken: "ide-refresh",
        expiresAt: new Date(Date.now() + 3_600_000).toISOString(),
        region: "Eu-West-1 ",
      }),
    );

    expect(getKiroIdeCredentials()?.region).toBe("eu-west-1");
  });
});

describe("getKiroIdeCredentials for an enterprise External IdP session", () => {
  // Regression: an Entra/Okta session was packed into the IdC shape, which left
  // clientId empty and pointed the refresh at oidc.{region}.amazonaws.com. Every
  // renewal then failed with `400 invalid_grant` / "Token refresh failed: 400".
  it("keeps the clientId and token endpoint from the token file", () => {
    mkdirSync(cacheDir, { recursive: true });
    writeFileSync(
      join(cacheDir, "kiro-auth-token.json"),
      JSON.stringify({
        accessToken: "ide-access",
        refreshToken: "ide-refresh",
        expiresAt: new Date(Date.now() + 3_600_000).toISOString(),
        region: "us-east-1",
        authMethod: "external_idp",
        provider: "ExternalIdp",
        clientId: "1cb71f3e-2662-40f5-b411-eac2aa0ad622",
        tokenEndpoint: "https://login.microsoftonline.com/d4d9a3d9-c49d-49a7-9c48-11776b3eaacc/oauth2/v2.0/token",
      }),
    );

    const creds = getKiroIdeCredentials();
    expect(creds?.authMethod).toBe("external-idp");
    expect(creds?.clientId).toBe("1cb71f3e-2662-40f5-b411-eac2aa0ad622");
    expect(creds?.refresh).toBe(
      "ide-refresh|1cb71f3e-2662-40f5-b411-eac2aa0ad622|https://login.microsoftonline.com/d4d9a3d9-c49d-49a7-9c48-11776b3eaacc/oauth2/v2.0/token|external-idp",
    );
  });

  it("does not require a clientIdHash companion file", () => {
    mkdirSync(cacheDir, { recursive: true });
    writeFileSync(
      join(cacheDir, "kiro-auth-token.json"),
      JSON.stringify({
        accessToken: "ide-access",
        refreshToken: "ide-refresh",
        expiresAt: new Date(Date.now() + 3_600_000).toISOString(),
        authMethod: "ExternalIdp",
        clientId: "app-id",
        tokenEndpoint: "https://idp.example.com/token",
      }),
    );

    expect(getKiroIdeCredentials()?.refresh).toBe("ide-refresh|app-id|https://idp.example.com/token|external-idp");
  });

  it("still packs an IAM Identity Center session in the IdC shape", () => {
    mkdirSync(cacheDir, { recursive: true });
    writeFileSync(
      join(cacheDir, "kiro-auth-token.json"),
      JSON.stringify({
        accessToken: "ide-access",
        refreshToken: "ide-refresh",
        expiresAt: new Date(Date.now() + 3_600_000).toISOString(),
        authMethod: "IdC",
        clientIdHash: "abc123",
      }),
    );
    writeFileSync(
      join(cacheDir, "abc123.json"),
      JSON.stringify({ clientId: "sso-client", clientSecret: "sso-secret" }),
    );

    const creds = getKiroIdeCredentials();
    expect(creds?.authMethod).toBe("idc");
    expect(creds?.refresh).toBe("ide-refresh|sso-client|sso-secret|idc");
  });
});
