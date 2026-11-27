import { describe, expect, it } from "vitest";
import { isExternalIdpAccessToken, kiroTokenTypeHeaders } from "../src/token-type.js";

function makeJwt(payload: Record<string, unknown>): string {
  const encode = (value: unknown) => Buffer.from(JSON.stringify(value)).toString("base64url").replace(/=+$/, "");
  return `${encode({ alg: "RS256", kid: "test" })}.${encode(payload)}.signature`;
}

describe("isExternalIdpAccessToken", () => {
  it("recognises an external IdP token by its api://kiro audience", () => {
    const token = makeJwt({
      iss: "https://example.okta.com/oauth2/default",
      aud: "api://kiro",
      scp: ["codewhisperer:conversations", "codewhisperer:completions"],
    });
    expect(isExternalIdpAccessToken(token)).toBe(true);
  });

  it("rejects a JWT issued for a different audience and no Kiro scopes", () => {
    expect(isExternalIdpAccessToken(makeJwt({ aud: "https://example.com" }))).toBe(false);
    expect(isExternalIdpAccessToken(makeJwt({ aud: "api://someone-else", iss: "https://example.okta.com" }))).toBe(
      false,
    );
  });

  it("recognises an enterprise app audience with a codewhisperer scope", () => {
    // Entra ID hands the customer's OIDC app its own client-id audience, not api://kiro.
    const token = makeJwt({
      iss: "https://login.microsoftonline.com/tenant-id/v2.0",
      aud: "1cb71f3e-2662-40f5-b411-eac2aa0ad622",
      scp: "codewhisperer:conversations codewhisperer:completions",
    });
    expect(isExternalIdpAccessToken(token)).toBe(true);
  });

  it("recognises an aud list that contains api://kiro", () => {
    expect(isExternalIdpAccessToken(makeJwt({ aud: ["api://kiro", "other"] }))).toBe(true);
  });

  it("recognises an enterprise token whose scope claim is an array", () => {
    const token = makeJwt({
      iss: "https://example.okta.com/oauth2/default",
      aud: "0oa1b2c3d4E5f6G7h8i9",
      scope: ["codewhisperer:conversations"],
    });
    expect(isExternalIdpAccessToken(token)).toBe(true);
  });

  it("rejects AWS SSO and Builder ID tokens that carry codewhisperer scopes", () => {
    const token = makeJwt({
      iss: "https://oidc.us-east-1.amazonaws.com",
      aud: "codewhisperer-client",
      scp: "codewhisperer:conversations codewhisperer:completions",
    });
    expect(isExternalIdpAccessToken(token)).toBe(false);
    expect(kiroTokenTypeHeaders(token)).toEqual({});
  });

  it("rejects a non-AWS JWT that carries no codewhisperer scope", () => {
    const token = makeJwt({ iss: "https://login.microsoftonline.com/tenant-id/v2.0", aud: "some-other-app" });
    expect(isExternalIdpAccessToken(token)).toBe(false);
  });

  it("rejects the opaque tokens AWS SSO and Kiro desktop issue", () => {
    expect(isExternalIdpAccessToken("aoaEXAMPLEopaquessotoken")).toBe(false);
  });

  it("rejects malformed input without throwing", () => {
    expect(isExternalIdpAccessToken(undefined)).toBe(false);
    expect(isExternalIdpAccessToken("")).toBe(false);
    expect(isExternalIdpAccessToken("not.a.jwt")).toBe(false);
  });
});

describe("kiroTokenTypeHeaders", () => {
  it("adds tokentype: EXTERNAL_IDP for external IdP tokens", () => {
    expect(kiroTokenTypeHeaders(makeJwt({ aud: "api://kiro" }))).toEqual({ tokentype: "EXTERNAL_IDP" });
  });

  it("adds no header for AWS SSO and desktop tokens", () => {
    expect(kiroTokenTypeHeaders("aoaEXAMPLEopaquessotoken")).toEqual({});
    expect(kiroTokenTypeHeaders(undefined)).toEqual({});
  });
});
