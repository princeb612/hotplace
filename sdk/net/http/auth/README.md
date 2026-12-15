## Publication

```text
┌──────────────────────────────────────────────┐
│ hotplace source tree                         │
│ Edition 2 · Revision 1107                    │
│ Source base : Revision 1150                  │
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
| `oauth2_credentials` | Registered client metadata, redirect URI, short-lived authorization codes with client/redirect binding, and access/refresh token records |
| `custom_credentials` | Application-defined credential extension point |

The providers include `basic_authentication_provider`, `digest_access_authentication_provider`, and `bearer_authentication_provider`; OAuth-related support is grouped under `oauth2`. The shared `http_authentication_provider` defines the provider contract: `try_auth()`, `request_auth()`, and `get_challenge()`.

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
 to URI handler     challenge / 401 response
```

The router owns the high-level decision to resolve the provider before invoking the URI handler. If authentication fails, it calls the provider's `request_auth()` and stops that route dispatch. On success, it proceeds to the matching URI handler or the normal fallback path. Authentication success is not the same as application authorization. A Bearer resolver callback may add an RFC 6750 `WWW-Authenticate` error challenge; when an authorization-policy callback denies scope, it can prepare an HTTP 403 response with `error="insufficient_scope"` and the required `scope` value before returning false. The provider preserves an explicit 4xx response that already carries a Bearer challenge. If the application response carries only another authentication scheme, the provider retains that response and appends its own Bearer realm challenge without inventing an error reason.

### Authorization-code lifecycle

The built-in Authorization Code provider preserves the client identifier and registered redirect URI from the validated authorization request in the session. After successful resource-owner sign-in, the credential store issues a short-lived code carrying those original values. Token exchange must present the same code, client identifier, and redirect URI.

```text
authorization request
  client_id + redirect_uri
          |
          v
  registered-client check
          |
          v
  session keeps original binding
          |
          v
  successful sign-in
          |
          v
  code store {client_id, redirect_uri, expires_at}
          |
          v
  token exchange
          |
          v
  compare client + redirect + expiry
          |
          v
  atomically erase code
          |
          v
  issue tokens
```

The credential store performs the binding check and successful consume under one lock, so two simultaneous redemption attempts cannot both consume the same code. A wrong client or redirect URI is rejected without consuming the code belonging to the rightful client; an expired code is removed and rejected. The built-in provider cannot redeem a code created through the legacy custom-flow overload without a recorded client/redirect binding.

This is the authorization-code storage and redemption boundary, not a complete authorization-server implementation. The successful token-response field schema is documented and tested separately below. User authentication/consent, token-endpoint POST routing and client authentication, duplicate parameter rejection, PKCE, OAuth error/status mapping (HTTP-IG-14), and safe handling of invalid redirect targets remain distinct concerns.
 
### Successful token response

The built-in token-grant handlers share one successful-response field builder. For the opaque access tokens stored by this helper, the response identifies the token type as `Bearer`.

| Field | Successful response behavior |
|---|---|
| `access_token` | Required; the issued access-token value |
| `token_type` | Required; `Bearer` |
| `expires_in` | Standard optional lifetime field, expressed in seconds |
| `refresh_token` | Included when issued for Authorization Code and Password grants; omitted from Client Credentials responses, consistent with RFC 6749 §4.4.3 |
| `example_parameter` | Not emitted; it was a placeholder, not a configured extension |

The response is serialized as `application/json` and retains `Cache-Control: no-store` and `Pragma: no-cache`. The previous `expire_in` spelling is replaced by the standard `expires_in` name.

```text
successful grant handler
        |
        v
issue access token (+ refresh token when applicable)
        |
        v
shared success-field builder
   +----+---------------------+
   | access_token             |
   | token_type = Bearer      |
   | expires_in = seconds     |
   | refresh_token?           |
   +--------------------------+
        |
        v
application/json
Cache-Control: no-store
Pragma: no-cache
```

The GPT regression group calls each grant handler directly with a fresh router, request, response, and credential store. It verifies the successful JSON schema, cache headers, and grant-specific refresh-token presence. This is handler-level schema coverage, not an end-to-end HTTP route, client-authentication, or network interoperability test. The credential store's internal refresh-token allocation for Client Credentials remains part of the separate refresh-token lifecycle review (HTTP-IG-16); this response change does not claim to redesign that store. OAuth error values and HTTP status mapping remain separate under HTTP-IG-14.
### Scheme-specific details

- **Basic:** the provider checks that the Authorization scheme is `Basic`, then passes the credential to the resolver. The default credential container stores Base64 of `username:password`; Base64 is an encoding, not encryption or password hashing. Use transport protection when credentials cross an untrusted network. The live HTTP loopback regression in `test/testcase/net/gpt/connection/testcase_gpt_http_connection.cpp` verifies the router/provider/credential-store path: missing and incorrect credentials receive a Basic challenge, while the configured credential reaches the protected URI handler. The test sends the retry request explicitly; it does not model automatic client-side challenge negotiation.
- **Digest:** the provider recognizes `Digest` and delegates challenge/request parsing and verification to the resolver. The default resolver prepares Digest parameters, obtains the configured username/password (or resolves userhash), and calls the provider's Digest calculation. The provider maintains nonce/opaque challenge state in the session and returns a challenge response when needed.

For qop-based Digest requests, the preparation stage validates directive presence separately from directive value before credential lookup: `cnonce` must be non-empty, and `nc` must contain exactly eight hexadecimal digits. An explicitly empty field is not treated as an absent field. The cnonce value is restricted to printable ASCII; the GPT cases include a non-ASCII rejection. The no-qop RFC 2069 compatibility calculation is a separate challenge profile: when qop-options are not advertised, both `cnonce` and `nc` are forbidden. A `-sess` algorithm cannot be used with that no-qop challenge profile because its A1 calculation requires cnonce. If qop-options are advertised but a request selects the legacy no-qop response form, a `-sess` algorithm still requires a non-empty cnonce; the GPT regressions verify both acceptance with cnonce and rejection without it. These checks validate syntax and required presence; they do not maintain per-nonce monotonic nonce-count state or detect replay by themselves.
- **Bearer:** the provider validates the complete Authorization value against RFC 6750 §2.1 before calling the resolver: one or more SP octets must separate the case-insensitive `Bearer` scheme from a non-empty `b64token`; only the defined token alphabet and optional trailing `=` padding are accepted. The built-in `bearer_credentials` implementation then checks whether the exact token exists in its configured map; it does not itself validate a JWT signature, issuer, expiry, audience, or scope. An unknown token produces a 401 Bearer challenge with `error="invalid_token"`; if an application resolver rejects a syntactically valid token without preparing a challenge, the provider supplies the same default `invalid_token` challenge. An explicit application Bearer challenge is preserved. If an application 4xx response contains only a different authentication scheme's challenge, the provider preserves the status and existing challenge while appending a Bearer realm challenge without inferring an error reason. Malformed credential syntax produces HTTP 400 with `error="invalid_request"`.
- **OAuth/custom:** grant/provider classes and custom resolver hooks are extension points. Their presence does not by itself imply a complete OAuth authorization server, secure token lifecycle, or a configured authorization policy.

Credential containers use locks around their in-memory maps/sets. This protects those container operations; it does not define credential rotation, persistence, rate limiting, lockout, or revocation policy for an application.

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
