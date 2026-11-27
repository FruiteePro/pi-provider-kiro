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
export declare function isExternalIdpAccessToken(accessToken: string | undefined): boolean;
/**
 * Extra headers Kiro's management and runtime APIs require for the given token.
 *
 * kiro-cli sends `tokentype: EXTERNAL_IDP` on every request made with an
 * external IdP token (its `TokenTypeInterceptor`); without it both
 * `management.*.kiro.dev` and `runtime.*.kiro.dev` answer 403 "Invalid token".
 * Returns an empty object for AWS SSO and desktop tokens, which must not carry
 * the header.
 */
export declare function kiroTokenTypeHeaders(accessToken: string | undefined): Record<string, string>;
