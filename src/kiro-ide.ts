// ABOUTME: Reads credentials written by the Kiro IDE.
// ABOUTME: The IDE stores its auth token at ~/.aws/sso/cache/kiro-auth-token.json
// ABOUTME: on all platforms (Windows, macOS, Linux) after every successful login,
// ABOUTME: including IAM Identity Center (authMethod: "IdC"), Builder ID, and
// ABOUTME: enterprise External IdP sessions (authMethod: "external_idp").
// ABOUTME: For IdC a companion file, ~/.aws/sso/cache/{clientIdHash}.json, holds
// ABOUTME: the OIDC clientId/clientSecret needed to silently refresh the access
// ABOUTME: token via the standard AWS OIDC /token endpoint. External IdP sessions
// ABOUTME: instead carry clientId + tokenEndpoint in the token file and refresh
// ABOUTME: against the customer's own OIDC provider.

import { existsSync, readFileSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
import { normalizeRegion } from "./endpoints.js";
import type { KiroCredentials } from "./oauth.js";

// ~/.aws/sso/cache is the standard AWS SSO cache directory on all platforms.
// Node's os.homedir() returns the correct home directory on Windows, macOS and Linux.
const SSO_CACHE_DIR = join(homedir(), ".aws", "sso", "cache");
const KIRO_IDE_TOKEN_PATH = join(SSO_CACHE_DIR, "kiro-auth-token.json");

interface KiroIdeTokenFile {
  accessToken: string;
  refreshToken: string;
  expiresAt: string;
  region?: string;
  clientIdHash?: string;
  authMethod?: string;
  provider?: string;
  /**
   * Enterprise External IdP sessions (authMethod: "external_idp") keep the OIDC
   * app registration and the customer's token endpoint in the token file itself,
   * not in a `{clientIdHash}.json` companion — that pairing is an AWS SSO
   * convention, and it is absent for an Entra/Okta app.
   */
  clientId?: string;
  tokenEndpoint?: string;
  scopes?: string;
}

interface KiroIdeClientFile {
  clientId: string;
  clientSecret: string;
  expiresAt?: string;
}

/**
 * True for an enterprise External IdP session (Entra ID, Okta, …).
 *
 * The IDE writes `authMethod: "external_idp"` and `provider: "ExternalIdp"` with
 * a `|`-free spelling difference across versions, so match either field and
 * normalise the separators.
 */
function isExternalIdpTokenFile(tokenData: KiroIdeTokenFile): boolean {
  const markers = [tokenData.authMethod, tokenData.provider];
  return markers.some(
    (marker) => typeof marker === "string" && marker.replace(/[^a-z]/gi, "").toLowerCase() === "externalidp",
  );
}

function readKiroIdeToken(allowExpired: boolean): KiroCredentials | undefined {
  try {
    if (!existsSync(KIRO_IDE_TOKEN_PATH)) return undefined;

    const tokenData = JSON.parse(readFileSync(KIRO_IDE_TOKEN_PATH, "utf-8")) as KiroIdeTokenFile;
    if (!tokenData.accessToken || !tokenData.refreshToken) return undefined;

    const expiresAt = new Date(tokenData.expiresAt).getTime();
    if (!allowExpired && Date.now() >= expiresAt - 2 * 60 * 1000) return undefined;

    const region = normalizeRegion(tokenData.region) ?? "us-east-1";

    // Enterprise External IdP sessions (Entra ID, Okta, …) carry the OIDC app
    // registration in the token file itself and refresh against the customer's
    // token endpoint, not `oidc.{region}.amazonaws.com`. Packing those into the
    // IdC shape below left `clientId` empty and pointed the refresh at the wrong
    // host, so every renewal failed with `400 invalid_grant`.
    if (isExternalIdpTokenFile(tokenData)) {
      const clientId = tokenData.clientId ?? "";
      const tokenEndpoint = tokenData.tokenEndpoint ?? "";
      return {
        // External IdP refresh parts: <refresh>|<clientId>|<tokenEndpoint>|<scope>?|external-idp
        refresh: `${tokenData.refreshToken}|${clientId}|${tokenEndpoint}|${tokenData.scopes ? `${tokenData.scopes}|` : ""}external-idp`,
        access: tokenData.accessToken,
        expires: expiresAt - 2 * 60 * 1000,
        clientId,
        // The OIDC app is a public PKCE client, so there is never a secret.
        clientSecret: "",
        region,
        authMethod: "external-idp",
      };
    }

    // Load the OIDC client registration so refreshKiroTokenDirect can call the
    // AWS OIDC /token endpoint with a refresh_token grant without prompting the user.
    let clientId = "";
    let clientSecret = "";
    if (tokenData.clientIdHash) {
      const regPath = join(SSO_CACHE_DIR, `${tokenData.clientIdHash}.json`);
      if (existsSync(regPath)) {
        try {
          const reg = JSON.parse(readFileSync(regPath, "utf-8")) as KiroIdeClientFile;
          clientId = reg.clientId ?? "";
          clientSecret = reg.clientSecret ?? "";
        } catch {
          // Ignore — we can still use the token without a refresh client
        }
      }
    }

    return {
      // Pack into the same pipe-delimited format used by the rest of the refresh chain
      refresh: `${tokenData.refreshToken}|${clientId}|${clientSecret}|idc`,
      access: tokenData.accessToken,
      // Subtract 2-min buffer so we refresh before the actual AWS expiry
      expires: expiresAt - 2 * 60 * 1000,
      clientId,
      clientSecret,
      region,
      authMethod: "idc",
    };
  } catch {
    return undefined;
  }
}

/**
 * Returns valid (non-expired) Kiro IDE credentials read from
 * ~/.aws/sso/cache/kiro-auth-token.json, or undefined if the IDE has not
 * logged in or the token has already expired.
 */
export function getKiroIdeCredentials(): KiroCredentials | undefined {
  return readKiroIdeToken(false);
}

/**
 * Like getKiroIdeCredentials but also returns expired tokens so the caller can
 * attempt a silent OIDC refresh before falling back to the full login flow.
 */
export function getKiroIdeCredentialsAllowExpired(): KiroCredentials | undefined {
  return readKiroIdeToken(true);
}
