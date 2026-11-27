// ABOUTME: Derives the `tokentype` request header Kiro requires for external IdP bearer tokens.
// ABOUTME: Kiro rejects an external IdP access token with 403 unless the header is present.

/**
/**
 * Audience claim Kiro's external IdP integration issues when the customer's
 * OIDC app is registered for it. kiro-cli's own external IdP setup uses this
 * audience, so it is the strongest signal that a bearer token came from an
 * external IdP rather than AWS SSO.
 */
const EXTERNAL_IDP_AUDIENCE = "api://kiro";

/**
 * Issuer domains AWS mints its own SSO / Builder ID tokens with. Those tokens
 * carry `codewhisperer:*` scopes as well, so the issuer is what keeps them out
 * of the external IdP path — they must not send the `tokentype` header.
 */
const AWS_TOKEN_ISSUER_DOMAINS = [".amazonaws.com", ".amazonaws.com.cn", ".amazon.com", ".aws.internal"];

interface TokenClaims {
  aud?: unknown;
  iss?: unknown;
  scp?: unknown;
  scope?: unknown;
}

function decodeJwtClaims(accessToken: string): TokenClaims | undefined {
  const segments = accessToken.split(".");
  if (segments.length !== 3) return undefined;
  const payloadSegment = segments[1];
  if (!payloadSegment) return undefined;
  try {
    return JSON.parse(
      Buffer.from(payloadSegment.replace(/-/g, "+").replace(/_/g, "/"), "base64").toString("utf-8"),
    ) as TokenClaims;
  } catch {
    return undefined;
  }
}

function hasKiroScopes(...claims: unknown[]): boolean {
  for (const claim of claims) {
    const values = Array.isArray(claim) ? claim : [claim];
    for (const value of values) {
      if (typeof value !== "string") continue;
      if (value.split(/\s+/).some((scope) => scope.startsWith("codewhisperer:"))) return true;
    }
  }
  return false;
}

function isNonAwsIssuer(issuer: unknown): boolean {
  if (typeof issuer !== "string") return false;
  try {
    const { protocol, hostname } = new URL(issuer);
    if (protocol !== "https:") return false;
    return !AWS_TOKEN_ISSUER_DOMAINS.some((domain) => hostname === domain.slice(1) || hostname.endsWith(domain));
  } catch {
    return false;
  }
}

/**
 * True when the access token is an external IdP (enterprise OIDC) JWT.
 *
 * Enterprise Kiro tenants do not all get the `api://kiro` audience: an app
 * registered directly against the customer's IdP (Entra ID, Okta, …) is issued
 * a token whose `aud` is that app's client id, and Kiro answered `403 Invalid
 * token` to every call made with an otherwise valid token. Recognise those by
 * their claims instead: a three-segment JWT carrying a `codewhisperer:*` scope
 * and coming from a non-AWS issuer can only be an external IdP token, because
 * AWS SSO / Builder ID tokens carry the same scopes but an AWS issuer. Kiro
 * desktop tokens are opaque strings, so they never match.
 */
export function isExternalIdpAccessToken(accessToken: string | undefined): boolean {
  if (typeof accessToken !== "string") return false;
  const claims = decodeJwtClaims(accessToken);
  if (!claims) return false;
  const audiences = Array.isArray(claims.aud) ? claims.aud : [claims.aud];
  if (audiences.includes(EXTERNAL_IDP_AUDIENCE)) return true;
  return isNonAwsIssuer(claims.iss) && hasKiroScopes(claims.scp, claims.scope);
}

/**
 * Extra headers Kiro's management and runtime APIs require for the given token.
 *
 * kiro-cli sends `tokentype: EXTERNAL_IDP` on every request made with an
 * external IdP token (its `TokenTypeInterceptor`); without it both
 * `management.*.kiro.dev` and `runtime.*.kiro.dev` answer 403 "Invalid token".
 * Returns an empty object for AWS SSO and desktop tokens, which must not carry
 * the header.
 */
export function kiroTokenTypeHeaders(accessToken: string | undefined): Record<string, string> {
  return isExternalIdpAccessToken(accessToken) ? { tokentype: "EXTERNAL_IDP" } : {};
}
