## Publication

```text
┌──────────────────────────────────────────────┐
│ hotplace source tree                         │
│ Edition 2 · Revision 1162                    │
│ Source base : Revision 1162                  │
│ Documented with GPT-6                        │
│ — source structure, implementation & tests   │
└──────────────────────────────────────────────┘
```
# HTTP authentication and OAuth 2.0 helpers

## 1. Role

`sdk/net/http/auth` contains credential containers and scheme-specific authentication providers used by HTTP routing. It supplies a pluggable authentication path, not a complete identity provider, user database, token issuer, or authorization-policy engine.

## 2. Data Model

### Credentials and providers are separate

Credential classes hold the data used by a verification path; provider classes recognize the relevant Authorization scheme and coordinate challenge/verification behavior.

| Credential object | Stored representation in the current implementation |
|---|---|
| `basic_credentials` | Set of Base64-encoded `username:password` values |
| `digest_credentials` | Username-to-password map; optional username-hash map for Digest userhash |
| `bearer_credentials` | Access-token-to-client-id map |
| `oauth2_credentials` | OAuth-related credential data used by the OAuth helper path |
| `custom_credentials` | Application-defined credential extension point |

The providers include `basic_authentication_provider`, `digest_access_authentication_provider`, and `bearer_authentication_provider`; OAuth-related support is grouped under `oauth2`. The shared `http_authentication_provider` defines the provider contract: `try_auth()`, `request_auth()`, and `get_challenge()`. The common challenge accessor accepts exactly one `Authorization` field occurrence; repeated Authorization lines are not silently reduced to the first credential.

The `http_authentication_resolver` dispatches a provider to scheme-specific verification. It supports application callbacks through `basic_resolver`, `digest_resolver`, `bearer_resolver`, and custom resolver registration. When a callback is not configured, the current implementation can use the built-in credential containers.

## 3. Behavior Model

### Request-to-provider flow

```text
http_router::route(session, request, response)
  │
  ├─ locate provider registered for the request URI
  │
  └─ http_authentication_resolver::resolve(...)
       │
       ▼
     provider::try_auth(...)
       │ inspect Authorization scheme
       ├─ Basic  -> resolver.basic_authenticate(...)
       ├─ Digest -> resolver.digest_authenticate(...)
       ├─ Bearer -> resolver.bearer_authenticate(...)
       └─ custom/OAuth-specific path
                │
                ▼
        application resolver callback
        or built-in credential verification
                │
        ┌───────┴────────┐
        │ success        │ failure
        ▼                ▼
 continue route     provider::request_auth(...)
 to URI handler     400 / 401 / application-owned 4xx challenge
```

The router owns the high-level decision to resolve the provider before invoking the URI handler. If authentication fails, it calls the provider's `request_auth()` and stops that route dispatch. On success, it proceeds to the matching URI handler or the normal fallback path. Authentication success is not the same as application authorization. Bearer syntax failures produce HTTP 400 / `invalid_request`; missing or rejected credentials produce HTTP 401, with `invalid_token` for a presented but rejected token and no error attribute when credentials are absent. An application callback may instead prepare an HTTP 403 / `insufficient_scope` challenge; the provider preserves application-owned 4xx status/challenge data and appends a Bearer realm challenge when only another authentication scheme is present.

### Scheme-specific details

- **Basic:** the provider checks that the Authorization scheme is `Basic`, then passes the credential to the resolver. The default credential container stores Base64 of `username:password`; Base64 is an encoding, not encryption or password hashing. Use transport protection when credentials cross an untrusted network.
- **Digest:** the provider recognizes `Digest` and delegates challenge/request parsing and verification to the resolver. In the built-in resolver path, Digest auth-parameter names are case-insensitive; the `uri` directive must match the current request-target; the Authorization algorithm must match the challenge algorithm (an omitted algorithm defaults to MD5); and configured algorithms outside MD5, SHA-256, SHA-512-256, and their `-sess` variants are rejected. Unsupported qop-options are rejected, and a `-sess` algorithm cannot be configured with the no-qop compatibility profile. When the challenge advertises qop-options, the response must select one of the advertised supported values (`auth` or `auth-int`) and include a non-empty printable-ASCII `cnonce` plus an eight-hex-digit `nc`; `auth-int` hashes the complete entity-body byte sequence, including embedded NUL octets. The legacy no-qop response is retained only when the challenge itself omits qop-options; that profile forbids `cnonce`/`nc` and cannot use a `-sess` algorithm. For qop-based requests, a successfully verified nonce-count is recorded atomically in the Network Session data, keyed by the challenge nonce, username, and numeric `nc`; a repeated count is rejected. The count is recorded only after the response digest matches, and distinct unseen counts remain acceptable even when requests arrive out of order. The record lives for the Network Session lifetime. A custom `digest_resolver` callback replaces the built-in verification path and must implement its own URI, directive, algorithm, qop, and replay policy.
- **Bearer:** before resolver dispatch, the provider validates exactly one Authorization field using RFC 6750 §2.1: a case-insensitive `Bearer` scheme, one or more SP octets, and a non-empty `b64token` with the defined alphabet and optional trailing `=` padding. Malformed syntax and repeated Authorization fields are rejected as HTTP 400 / `invalid_request` without invoking the resolver. When no application `bearer_resolver` callback is configured, the built-in resolver first checks the OAuth credential store with `oauth2_credentials::isvalid()`, then checks the exact token in the configured realm's `bearer_credentials` map. OAuth-issued opaque access tokens are therefore checked for a registered client and expiry; `oauth2_credentials::revoke()` removes the access-token entry so subsequent Bearer authentication rejects it. A token absent from both stores produces HTTP 401 / `invalid_token`. Realm-map entries are static credentials: they have no expiry or revocation metadata and remain under application-managed lifecycle. A configured `bearer_resolver` replaces the built-in path and owns token validation. The Bearer provider authenticates the token but does not choose route-specific authorization requirements. Applications can use `oauth2_credentials::get_scope()` and `has_scope()` after authentication to enforce their own action/resource policy. The helper does not validate JWT signatures, issuer, audience, or cryptographic token integrity. This Bearer integration behavior was rechecked against hotplace 1.151.17 / Revision 1162. Explicit application Bearer challenges and application-owned 4xx responses are preserved; an application 403 with a different scheme's challenge also receives a Bearer realm challenge without an inferred error.
- **OAuth client authentication:** a registration with a non-empty `client_secret` is a confidential client; an empty secret denotes a public client. The built-in token endpoint verifies HTTP Basic credentials against the OAuth registration itself (client ID and secret are form-urlencoded separately before Base64 encoding), using a constant-time secret comparison. A form-body `client_secret` is also accepted when Basic is absent; sending both methods, duplicate Authorization fields, a mismatching body `client_id`, an unknown client, or a wrong secret is rejected as `invalid_client`. Confidential Authorization Code and Refresh Token exchanges require the registered secret. Public Authorization Code clients may redeem without a secret (with PKCE recommended), while Client Credentials is restricted to confidential clients. A configured route-level authentication provider is an additional application-owned guard; it does not replace the OAuth-store credential check.
- **OAuth/custom:** grant/provider classes and custom resolver hooks are extension points. Their presence does not by itself imply a complete OAuth authorization server, secure token lifecycle, or a configured authorization policy.

### Authorization-code lifecycle

The built-in Authorization Code provider retains the initiating `client_id`, registered `redirect_uri`, and `state` in the Network Session during the authorization request. After successful sign-in it issues a short-lived code bound to the client and redirect URI. The credential store records these values with an expiry time and the approved scope set. The authorization request must explicitly provide a non-empty `scope`; it is validated against the registered client's scope allow-list and retained with the code.

At token exchange, `consume_grant_code(code, client_id, redirect_uri)` validates the stored binding, expiry, current client registration, and that the code's scope is still permitted by the current allow-list under the credentials lock, then returns the stored scope. A mismatch is rejected without consuming the valid code; a successful match removes the code before token issuance, preventing a second successful redemption. The resulting access token carries that same scope set. The legacy unbound `grant_code(code, expire)` overload remains available for custom flows, but the built-in authorization-code redemption path rejects such a code.

Before entering the sign-in flow, the authorization endpoint checks the supplied client identifier and redirect URI against the registered pair. If that check fails, it returns a local HTTP 400 response and does not emit a `Location` header. The Implicit and unsupported-response-type handlers apply the same boundary: an authorization error is redirected only after the exact registered client/redirect pair is confirmed. The sign-in failure path uses the redirect URI retained in the Session only after that successful check.

The built-in authorization-code path also supports RFC 7636 PKCE. The authorization request accepts `code_challenge` and an optional `code_challenge_method`; an omitted method defaults to `plain`, while `S256` is supported as the preferred method. The challenge and method are carried through the Network Session and stored with the issued authorization code. At token exchange, `code_verifier` is validated against the stored challenge before the code is consumed. A missing or incorrect verifier cannot redeem a PKCE-bound code, and a verifier supplied for a code issued without a challenge is rejected to prevent PKCE downgrade. Invalid verifier attempts do not consume the code; a successful redemption remains atomic and single-use. Duplicate challenge/method authorization parameters and duplicate verifier form parameters are rejected.

For `S256`, the server compares the Base64url-encoded SHA-256 digest of the ASCII verifier with the stored challenge. The `plain` method remains only as an RFC 7636 compatibility path; new clients should use `S256`. Authorization-code binding and single-use behavior remain enforced independently of PKCE. This is still a bounded OAuth authorization-server helper, not a complete authorization server; application-specific client-authentication and broader authorization policy remain separate responsibilities. The built-in token endpoint separately enforces POST form-body requests, standard-parameter multiplicity, and OAuth token error serialization.

**Local source audit note:** the PKCE implementation and associated regression scenarios were inspected against hotplace 1.151.17 / Revision 1162. The document-wide Source base remains Revision 1162 because the full document has not been re-audited.

### Scope negotiation and resource authorization boundary

The `scope` values supplied during client registration form an allow-list only; they are not a default grant. The built-in Authorization Code authorization request and Client Credentials token request require an explicit, non-empty `scope`. A request must be a subset of the registered client's allow-list. Scope tokens follow RFC 6749 §3.3: case-sensitive printable tokens separated by single SP characters. Empty, malformed, duplicate, or unregistered tokens are rejected as `invalid_scope`; the server does not silently drop unsupported values or grant the full registration list.

The approved scope is stored with the Authorization Code and copied to its Access Token. Client Credentials tokens carry the validated request scope. A refresh request that omits `scope` retains the previous grant; an explicit scope request must be a subset of the previous grant, so refresh cannot expand privileges. Successful token responses include the granted `scope` when one exists.

`oauth2_credentials::validate_scope(client_id, scope)` checks a request against the registration allow-list. `get_scope(access_token, scope)` retrieves the scope attached to a live token, while `has_scope(access_token, scope)` checks one exact scope token. These APIs expose authorization data; they do not infer which scope a particular HTTP route or business action requires. The application performs that decision after Bearer authentication and may return HTTP 403 with a Bearer `insufficient_scope` challenge when its policy denies the action. Audience/resource binding is separate and remains HTTP-IG-74.

The Resource Owner Password Credentials grant is rejected as `unsupported_grant_type` in accordance with RFC 9700 §2.4. The Implicit provider remains available only through explicit registration for compatibility, but RFC 9700 §2.1.2 says clients SHOULD NOT use it; Authorization Code with PKCE is the preferred flow.
### Successful token response

The built-in Authorization Code and Client Credentials token handlers share the successful-response field builder. It emits a non-empty `access_token`, `token_type: "Bearer"`, `expires_in`, and the granted `scope` when present. Authorization Code responses include the non-empty refresh token returned by the credential store. The Client Credentials response omits `refresh_token`, consistent with RFC 6749 §4.4.3. The Password grant handler does not issue tokens; it returns `unsupported_grant_type`. Successful responses retain `Cache-Control: no-store` and `Pragma: no-cache`.

This describes successful response serialization only. Token-endpoint client authentication and refresh-token storage/rotation remain separate behaviors; request-body validation and OAuth token error/status serialization are described below.

The built-in token endpoint accepts only POST requests with exactly one `Content-Type: application/x-www-form-urlencoded` field. An optional `charset=UTF-8` parameter is accepted; other media types, repeated Content-Type fields, request-target query parameters, empty bodies, missing `grant_type` or grant-specific required fields, malformed form escapes, and decoded components that are not valid UTF-8 are rejected as `invalid_request`. Parameters are decoded from the UTF-8 entity body (`+` becomes a space and `%HH` is decoded) before duplicate standard OAuth parameters are checked. Unknown extension parameters are not rejected by the generic multiplicity rule.

Successful token responses use `access_token`, `token_type: "Bearer"`, and `expires_in`; grants that issue a refresh token include `refresh_token`. Unsupported grant types return `unsupported_grant_type`; failed or expired grants return `invalid_grant`; malformed requests return `invalid_request`. These OAuth errors are serialized as JSON with HTTP status mapping and `Cache-Control: no-store` / `Pragma: no-cache` headers. Unexpected internal failures return `server_error` with HTTP 500.

### Client Credentials authentication

When the Client Credentials grant is registered, the token endpoint must also have a provider configured with `oauth2_provider::set_token_endpoint_authentication()` **before** `apply()` registers the routes. The dispatcher tracks whether the provider was attached to the route; setting the pointer after `apply()` does not silently enable the grant. If the grant is selected without a registered provider, the OAuth dispatcher rejects the request with HTTP 401 and `invalid_client` before invoking the grant handler. A configured provider is resolved by `http_router::route()` before token dispatch; missing or rejected credentials therefore stop the request before token issuance.

The provider's resolver is application-owned. It must validate the presented client credentials and, when the request also supplies `client_id`, ensure that it identifies the same authenticated client. The generic HTTP authentication layer does not infer that relationship from a successful scheme check. For Basic authentication, protect the exchange with TLS. This is the Client Credentials requirement only; other grant-specific client-authentication policy remains separately scoped.

### Client registration, token removal, and expiry cleanup

`oauth2_credentials::insert()` rejects an already registered `client_id` with `already_exist`; a rejected duplicate does not add a second user-to-client index entry or replace the original registration. `remove(client_id)` removes the registration and all matching user-index entries under the credential-store lock. It also removes authorization codes bound to that client and drains every token record owned by the client: active access/refresh pairs are revoked, public-client refresh-family history is retired with the active pair, and expiry-queue references for previously revoked tokens are released. A different client's registration and token state are not affected. Unknown client identifiers return `not_found`.

Authorization-code expiry and access-token expiry have explicit maintenance operations. `expire_grant_codes()` removes expired authorization-code records; `revoke_if_expired()` sweeps the expiry queue and revokes each expired access/refresh pair. The token expiry queue treats `now >= expires_at` as expired, matching the authorization-code boundary. These methods are explicit cleanup calls, not a background scheduler: an application that needs bounded in-memory retention must invoke them from its own maintenance routine. Token and authorization-code state remain in-memory and are not persisted.

### Refresh-token grant and rotation

The built-in token endpoint can register `oauth2_refresh_token_grant_provider` for `grant_type=refresh_token`; grant providers are opt-in and must be added before `apply()`. The refresh request supplies `refresh_token` and `client_id`. Confidential clients must authenticate with their registered secret, using the built-in Basic/form-body verifier. An optional route-level authentication provider can add an application-owned guard before `apply()`; if configured, its resolver must bind the authenticated identity to the request's `client_id` and must not reject public-client refresh requests solely because they have no client secret.

A successful exchange issues a replacement access/refresh pair before revoking the previous pair. For public clients, the credential store retains the refresh-token family relationship across rotations. Reuse of any superseded refresh token revokes the currently active access/refresh pair for that family, as required by RFC 9700 §4.14.2 when public-client refresh tokens use rotation. Confidential clients still authenticate on every refresh; a rejected old token does not trigger public-client family revocation. Unknown, expired, revoked, and wrong-client tokens do not produce replacement credentials. Access-token-only grants (including Client Credentials) do not allocate an undisclosed refresh-token record. The token and replay-family state are in-memory; persistence and cross-process replay detection are not provided. Successful responses retain `Cache-Control: no-store` and `Pragma: no-cache` headers.

### OAuth token revocation (RFC 7009)

`oauth2_provider::apply()` registers the revocation endpoint at `/auth/revoke` by default; applications can change it with `set(oauth2_revocation_endpoint, path)` before `apply()`. The endpoint accepts POST `application/x-www-form-urlencoded` requests with a required `token` and optional `token_type_hint`. The hint is advisory: an unknown hint is ignored and lookup falls back to the other supported token type.

Confidential clients authenticate with their registered secret using HTTP Basic or the form-body method; public clients identify themselves with `client_id` and do not supply a secret. The token is revoked only when it belongs to the authenticated client. A refresh-token request invalidates its associated access/refresh pair; access-token revocation is also supported. Unknown, expired, already-revoked, and other-client tokens receive the same HTTP 200 response so the endpoint does not disclose token validity. Malformed requests receive an OAuth error response. Failed client authentication returns `invalid_client`; an attempted HTTP Authorization-header authentication receives HTTP 401 with a Basic challenge, while other failed client-authentication methods receive HTTP 400, following RFC 6749 §5.2. Successful responses include `Cache-Control: no-store` and `Pragma: no-cache`.

The built-in credential verifier is used by the revocation handler. The optional route-level provider configured by `set_token_endpoint_authentication()` remains attached to the token endpoint; applications that require an additional revocation-route guard should enforce that policy at their router/application boundary. The endpoint URL published to clients MUST use HTTPS, and the deployment MUST provide TLS compliant with RFC 6749 §1.6 / RFC 7009 §2. This helper does not inspect the transport scheme; applications own the public endpoint URL and listener configuration. Applications must also apply appropriate abuse/denial-of-service controls to the revocation route, as required by RFC 7009 §5. The in-process testcase verifies HTTP routing semantics, not TLS deployment or deployment-level rate limiting.

Credential containers use locks around their in-memory maps/sets. This protects those container operations; it does not define persistence, rate limiting, lockout, or application-wide revocation policy.

### Real-code example: authentication before URI dispatch

`test/applet/httpserver1/run_server.cpp` is the application-level entry point: its `mux_read` branch creates a response and calls `http_router::route(session, request, &response)`. Authentication is not a separate check that the applet should duplicate; the router/provider path resolves the registered provider before invoking the URI handler.

```text
consumer_routine(mux_read)
  -> http_router::route(session, request, response)
  -> provider lookup
  -> authentication resolver
  -> success: URI handler
     failure: challenge / 401
```

Use this alongside the focused authentication testcase/source for scheme-specific behavior. The applet demonstrates where authentication participates in a real request; it does not by itself prove every Basic, Digest, Bearer, or custom resolver path.

### Redirect URI response construction

Registered redirect URIs containing a literal fragment delimiter are rejected under RFC 6749 §§3.1.2 and 3.1.2.2. Authorization Code success and denial, unsupported-response-type errors, and their query parameters are appended with `&` when the registered URI already has a query; otherwise they begin with `?`. Implicit responses preserve the registered query and place access-token response parameters in the fragment. Echoed `state` values are percent-encoded as opaque URI component values; literal percent characters are encoded as `%25` and are never decoded or interpreted as pre-encoded data.

## 4. Relationships
- `basic_credentials.hpp/.cpp`, `basic_authentication_provider.hpp/.cpp`
- `digest_credentials.hpp/.cpp`, `digest_access_authentication_provider.hpp/.cpp`, `rfc2617_digest.hpp/.cpp`
- `bearer_credentials.hpp/.cpp`, `bearer_authentication_provider.hpp/.cpp`
- `oauth2_credentials.hpp/.cpp`, `oauth2.hpp/.cpp`, `custom_credentials.hpp/.cpp`
- `../http_authentication_provider.hpp/.cpp` — common provider contract.
- `../http_authentication_resolver.hpp/.cpp` — callback dispatch and built-in credential lookup.
- `../http_router.hpp/.cpp` — associates providers with URI routes and invokes the resolver.
- [HTTP core model](../http-core-model.md) and [server/client flow](../http-server-client.md) — request routing and callback boundary.
- `sdk/crypto/` — cryptographic primitives used by Digest and related code where applicable.

Local audit note: OAuth client registration/removal, token and authorization-code expiry cleanup, scope negotiation, token propagation, refresh narrowing, token-endpoint request/response behavior, and RFC 7009 revocation were reviewed against Source Basis Revision 1162 (hotplace 1.151.17).

## 5. References
- [RFC 7617 — The 'Basic' HTTP Authentication Scheme](https://www.rfc-editor.org/rfc/rfc7617)
- [RFC 7616 — HTTP Digest Access Authentication](https://www.rfc-editor.org/rfc/rfc7616)
- [RFC 6750 — The OAuth 2.0 Authorization Framework: Bearer Token Usage](https://www.rfc-editor.org/rfc/rfc6750)
- [RFC 6749 — The OAuth 2.0 Authorization Framework](https://www.rfc-editor.org/rfc/rfc6749)
- [RFC 7009 — OAuth 2.0 Token Revocation](https://www.rfc-editor.org/rfc/rfc7009)
- [RFC 9700 — Best Current Practice for OAuth 2.0 Security](https://www.rfc-editor.org/rfc/rfc9700)
