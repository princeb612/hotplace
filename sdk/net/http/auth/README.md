## Publication

```text
┌──────────────────────────────────────────────┐
│ hotplace source tree                         │
│ Edition 2 · Revision 1158                    │
│ Source base : Revision 1158                  │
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
- **Digest:** the provider recognizes `Digest` and delegates challenge/request parsing and verification to the resolver. The default resolver prepares Digest parameters, obtains the configured username/password (or resolves userhash), and calls the provider's Digest calculation. The provider maintains nonce/opaque challenge state in the session and returns a challenge response when needed. For qop-based requests, a successfully verified nonce-count is recorded atomically in the Network Session data, keyed by the challenge nonce, username, and numeric `nc`; a repeated count is rejected. The count is recorded only after the response digest matches, and distinct unseen counts remain acceptable even when requests arrive out of order. The record lives for the Network Session lifetime. A custom `digest_resolver` callback replaces the default verification path and must implement its own replay policy. The legacy no-qop compatibility form has no usable nonce-count and is outside this replay check.
- **Bearer:** before resolver dispatch, the provider validates exactly one Authorization field using RFC 6750 §2.1: a case-insensitive `Bearer` scheme, one or more SP octets, and a non-empty `b64token` with the defined alphabet and optional trailing `=` padding. Malformed syntax and repeated Authorization fields are rejected as HTTP 400 / `invalid_request` without invoking the resolver. The built-in `bearer_credentials` implementation checks whether the exact token exists in its configured map; an unknown token produces HTTP 401 / `invalid_token`. A callback rejection without a specific challenge receives the same fallback. Explicit application Bearer challenges and application-owned 4xx responses are preserved; an application 403 with a different scheme's challenge also receives a Bearer realm challenge without an inferred error. The provider does not validate JWT signatures, issuer, expiry, audience, cryptographic token integrity, or scope.
- **OAuth/custom:** grant/provider classes and custom resolver hooks are extension points. Their presence does not by itself imply a complete OAuth authorization server, secure token lifecycle, or a configured authorization policy.

### Authorization-code lifecycle

The built-in Authorization Code provider retains the initiating `client_id`, registered `redirect_uri`, and `state` in the Network Session during the authorization request. After successful sign-in it issues a short-lived code bound to the client and redirect URI. The credential store records these values with an expiry time.

At token exchange, `consume_grant_code(code, client_id, redirect_uri)` validates the stored binding, expiry, and current client registration under the credentials lock. A mismatch is rejected without consuming the valid code; a successful match removes the code before token issuance, preventing a second successful redemption. The legacy unbound `grant_code(code, expire)` overload remains available for custom flows, but the built-in authorization-code redemption path rejects such a code.

Before entering the sign-in flow, the authorization endpoint checks the supplied client identifier and redirect URI against the registered pair. If that check fails, it returns a local HTTP 400 response and does not emit a `Location` header. The Implicit and unsupported-response-type handlers apply the same boundary: an authorization error is redirected only after the exact registered client/redirect pair is confirmed. The sign-in failure path uses the redirect URI retained in the Session only after that successful check.

This is a bounded authorization-code lifecycle helper, not a complete OAuth authorization server. PKCE, token endpoint client authentication and HTTP method/routing policy, duplicate parameter rejection, standardized token error/status mapping, and broader authorization policy are separate responsibilities.

### Successful token response

The built-in Authorization Code, Password, and Client Credentials token handlers share the same successful-response field builder. It emits a non-empty `access_token`, `token_type: "Bearer"`, and `expires_in` using the issued token lifetime. Authorization Code and Password responses include the non-empty refresh token returned by the credential store. The Client Credentials response omits the `refresh_token` field, consistent with RFC 6749 §4.4.3. Successful responses retain `Cache-Control: no-store` and `Pragma: no-cache`.

This describes successful response serialization only. OAuth error values and HTTP status mapping, token-endpoint client authentication, request parameter parsing, and refresh-token storage/rotation remain separate behaviors.

### Client Credentials authentication

When the Client Credentials grant is registered, the token endpoint must also have a provider configured with `oauth2_provider::set_token_endpoint_authentication()` **before** `apply()` registers the routes. The dispatcher tracks whether the provider was attached to the route; setting the pointer after `apply()` does not silently enable the grant. If the grant is selected without a registered provider, the OAuth dispatcher rejects the request with HTTP 401 and `invalid_client` before invoking the grant handler. A configured provider is resolved by `http_router::route()` before token dispatch; missing or rejected credentials therefore stop the request before token issuance.

The provider's resolver is application-owned. It must validate the presented client credentials and, when the request also supplies `client_id`, ensure that it identifies the same authenticated client. The generic HTTP authentication layer does not infer that relationship from a successful scheme check. For Basic authentication, protect the exchange with TLS. This is the Client Credentials requirement only; other grant-specific client-authentication and OAuth error/status rules remain separately scoped.

### Refresh-token grant and rotation

The built-in token endpoint can register `oauth2_refresh_token_grant_provider` for `grant_type=refresh_token`. The refresh request supplies both `refresh_token` and `client_id`; the configured token-endpoint authentication provider is required before `apply()`, and its application resolver must bind the authenticated client identity to that request client identifier. The credential store also checks that the refresh-token record belongs to the supplied client identifier.

A successful exchange issues a replacement access/refresh pair before revoking the previous pair. The previous refresh token is single-use; replay, unknown, expired, revoked, or wrong-client tokens do not produce replacement credentials. Access-token-only grants (Implicit and Client Credentials) do not allocate an undisclosed refresh-token record. Access-token lifetime is stored with the token record and checked during validation and refresh. Successful responses retain `Cache-Control: no-store` and `Pragma: no-cache`. OAuth error/status mapping remains a separate concern.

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

## 5. References
- [RFC 7617 — The 'Basic' HTTP Authentication Scheme](https://www.rfc-editor.org/rfc/rfc7617)
- [RFC 7616 — HTTP Digest Access Authentication](https://www.rfc-editor.org/rfc/rfc7616)
- [RFC 6750 — The OAuth 2.0 Authorization Framework: Bearer Token Usage](https://www.rfc-editor.org/rfc/rfc6750)
- [RFC 6749 — The OAuth 2.0 Authorization Framework](https://www.rfc-editor.org/rfc/rfc6749)
